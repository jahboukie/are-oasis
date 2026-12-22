import json
import subprocess
import sys

from oasis.export import export_bundle
from oasis.keys import verify_signature
from oasis.canonical import canonical
from oasis.replay import narrate, replay


def _populate(rt, agent):
    a = rt.memory.remember(agent, "PO 7731 was issued to Acme Ltd", entities=["PO 7731:purchase_order", "Acme Ltd:company"],
                           sources=["library/documents/pdf/po-7731.pdf#p1"])
    rt.memory.relate(agent, "Invoice 1042:invoice", "references", "PO 7731:purchase_order",
                     sources=["library/documents/pdf/inv-1042.pdf#p1"])
    b = rt.memory.supersede(agent, a["id"], "PO 7731 was issued to Acme Ltd for 12 widgets", reason="added quantity")
    rt.memory.retract(agent, b["id"], reason="test")
    rt.memory.recall(agent, "acme purchase order")
    rt.anchorer.anchor(force=True)


def test_replay_reproduces_live_state(rt, agent):
    _populate(rt, agent)
    out = replay(rt.ledger, live=rt.memory)
    assert out["ok"] and out["state_matches_ledger"], out
    assert out["actions"]["memory.supersede"] == 1


def test_replay_detects_projection_drift(rt, agent):
    _populate(rt, agent)
    rt.memory.conn.execute("UPDATE memories SET content = 'tampered' WHERE status = 'superseded'")
    out = replay(rt.ledger, live=rt.memory, check_tsa=False)
    assert out["state_matches_ledger"] is False and out["ok"] is False
    # Rebuilding from the ledger heals the projection.
    rt.memory.rebuild()
    assert replay(rt.ledger, live=rt.memory, check_tsa=False)["state_matches_ledger"]


def test_replay_to_earlier_point(rt, agent):
    rt.memory.remember(agent, "early")
    mid = rt.ledger.head().seq
    rt.memory.remember(agent, "late")
    early = replay(rt.ledger, upto=mid, check_tsa=False)
    full = replay(rt.ledger, check_tsa=False)
    assert early["replay_state_digest"] != full["replay_state_digest"]


def test_narrate_is_human_readable(rt, agent):
    _populate(rt, agent)
    lines = narrate(rt.ledger, agent="Tester")
    assert any("memory.relate" in l and "Invoice 1042 --references--> PO 7731" in l for l in lines)


def test_export_bundle_verifies_standalone(rt, agent, tmp_path):
    _populate(rt, agent)
    m = rt.memory.remember(agent, "personal detail to erase")
    rt.memory.erase(m["id"], reason="test erasure")
    out = export_bundle(rt.ledger, tmp_path / "bundle")
    b = tmp_path / "bundle"
    assert (b / "verify_bundle.py").exists() and (b / "anchors" / "anchors.json").exists()

    # The auditor runs the standalone verifier in a fresh interpreter, isolated from OASIS.
    proc = subprocess.run([sys.executable, "-I", str(b / "verify_bundle.py"), str(b)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    rep = json.loads(proc.stdout)
    assert rep["ok"] and rep["redacted_payloads"] == 1 and rep["anchors"] == 1

    manifest = json.loads((b / "manifest.json").read_text())
    genesis_pub = json.loads((b / "ledger.jsonl").read_text().splitlines()[0])["attrs"]["pubkey"]
    assert verify_signature(genesis_pub, manifest["signature"], canonical(manifest["files"]))
    assert rt.ledger.tail(1)[0].action == "audit.export"

    # Tampering with the exported ledger is caught by the standalone verifier.
    lines = (b / "ledger.jsonl").read_text().splitlines()
    e = json.loads(lines[3])
    e["ts"] = "2020-01-01T00:00:00.000000Z"
    lines[3] = json.dumps(e)
    (b / "ledger.jsonl").write_text("\n".join(lines) + "\n")
    proc = subprocess.run([sys.executable, "-I", str(b / "verify_bundle.py"), str(b)], capture_output=True, text=True)
    assert proc.returncode == 1

import json
import os
import shutil
import sqlite3
import subprocess
import sys

import pytest

from oasis.config import Config
from oasis.ledger import Ledger


def test_genesis_and_chain(rt, agent):
    for i in range(5):
        rt.ledger.append(agent.signer, "test.event", payload={"i": i}, session_id=agent.session_id)
    entries = list(rt.ledger.iter_entries())
    assert entries[0].action == "ledger.genesis" and entries[0].agent == "oasis"
    for prev, cur in zip(entries, entries[1:]):
        assert cur.prev_hash == prev.entry_hash and cur.seq == prev.seq + 1
    rep = rt.ledger.verify(check_tsa=False)
    assert rep.ok, rep.errors
    assert rep.entries == len(entries)


def test_payload_is_salted_hash_not_content(rt, agent):
    e = rt.ledger.append(agent.signer, "test.event", payload={"secret": "yes"})
    row = rt.ledger.conn.execute("SELECT attrs FROM entries WHERE seq = ?", (e.seq,)).fetchone()
    assert "yes" not in row[0]
    assert rt.ledger.payload(e) == {"secret": "yes"}


@pytest.mark.parametrize("sql", [
    "UPDATE entries SET action = 'x' WHERE seq = 1",
    "DELETE FROM entries WHERE seq = 1",
    "DELETE FROM payloads",
    "UPDATE payloads SET body = x'00'",
    "UPDATE anchors SET head_hash = 'x'",
])
def test_triggers_refuse_mutation(rt, agent, sql):
    rt.ledger.append(agent.signer, "test.event", payload={"a": 1})
    rt.anchorer.anchor(force=True)
    with pytest.raises(sqlite3.DatabaseError, match="OASIS"):
        rt.ledger.conn.execute(sql)


def _tampered_copy(cfg: Config, tmp_path, sql: list[str]) -> Ledger:
    dst = tmp_path / "tampered"
    shutil.copytree(cfg.home, dst)
    c = sqlite3.connect(dst / "ledger.db")
    for t in ("entries_no_update", "entries_no_delete", "payloads_erase_only", "payloads_no_delete"):
        c.execute(f"DROP TRIGGER IF EXISTS {t}")
    for s in sql:
        c.execute(s)
    c.commit()
    c.close()
    return Ledger(Config(home=dst))


def test_out_of_band_edit_is_detected(rt, cfg, agent, tmp_path):
    rt.memory.remember(agent, "The invoice total is 100 EUR")
    seq = rt.ledger.head().seq
    rt.ledger.close()
    bad = _tampered_copy(cfg, tmp_path, [f"UPDATE entries SET attrs = '{{\"memory_id\":\"m_x\",\"kind\":\"fact\"}}' WHERE seq = {seq - 0}"])
    rep = bad.verify(check_tsa=False)
    assert not rep.ok
    assert any("entry_hash mismatch" in e for e in rep.errors)


def test_payload_content_edit_is_detected(rt, cfg, agent, tmp_path):
    e = rt.ledger.append(agent.signer, "test.event", payload={"amount": 100})
    rt.ledger.close()
    body = json.dumps({"amount": 999}).replace(" ", "")
    bad = _tampered_copy(cfg, tmp_path, [f"UPDATE payloads SET body = CAST('{body}' AS BLOB) WHERE hash = '{e.payload_hash}'"])
    rep = bad.verify(check_tsa=False)
    assert any("payload content does not match" in m for m in rep.errors)


def test_deleted_entry_is_detected(rt, cfg, agent, tmp_path):
    for i in range(3):
        rt.ledger.append(agent.signer, "test.event", payload={"i": i})
    rt.ledger.close()
    bad = _tampered_copy(cfg, tmp_path, ["DELETE FROM entries WHERE seq = 3"])
    rep = bad.verify(check_tsa=False)
    assert any("gap" in m for m in rep.errors) and any("prev_hash" in m for m in rep.errors)


def test_forged_signature_is_detected(rt, cfg, agent, tmp_path):
    from oasis.keys import KeyStore
    from oasis.verify import compute_entry_hash

    e = rt.ledger.append(agent.signer, "test.event", payload={"i": 1})
    rt.ledger.close()
    # Attacker rewrites the entry and re-hashes it consistently, but cannot sign as Tester.
    forger = KeyStore(tmp_path / "attacker").create("Tester")
    body = e.to_dict()
    body["attrs"] = {"forged": True}
    h = compute_entry_hash(body)
    sig = forger.sign(bytes.fromhex(h)).hex()
    bad = _tampered_copy(cfg, tmp_path, [
        f"UPDATE entries SET attrs = '{{\"forged\":true}}', entry_hash = '{h}', signature = '{sig}' WHERE seq = {e.seq}"
    ])
    rep = bad.verify(check_tsa=False)
    assert any("invalid signature" in m or "fingerprint" in m for m in rep.errors)


def test_concurrent_processes_keep_chain_intact(cfg):
    Ledger(cfg).close()
    script = (
        "import sys; from oasis.config import Config; from oasis.runtime import Oasis\n"
        "rt = Oasis(cfg=Config(home=sys.argv[1]))\n"
        "s = rt.enter(sys.argv[2])\n"
        "for i in range(25): rt.memory.remember(s, f'{sys.argv[2]} note {i}', tags=['load'])\n"
        "rt.close()\n"
    )
    env = dict(os.environ)
    procs = [subprocess.Popen([sys.executable, "-c", script, str(cfg.home), f"Worker{i}"], env=env) for i in range(4)]
    assert all(p.wait(timeout=120) == 0 for p in procs)
    led = Ledger(cfg)
    rep = led.verify(check_tsa=False)
    assert rep.ok, rep.errors
    assert sum(1 for e in led.iter_entries() if e.action == "memory.remember") == 100
    led.close()

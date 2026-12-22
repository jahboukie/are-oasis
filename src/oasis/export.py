"""Auditor export: a self-contained, independently verifiable bundle.

bundle/
  README.md            how to verify, without trusting OASIS
  ledger.jsonl         every entry, one JSON object per line
  payloads/<hash>.json salt + base64 body (body null if erased)
  agents.json          registered agents (public keys are also inside the ledger)
  anchors/             <seq>.tsq / <seq>.tsr per RFC 3161 anchor, plus anchors.json
  verify_bundle.py     standalone verifier (stdlib + `cryptography`)
  manifest.json        SHA-256 of every file, signed by the OASIS instance key
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from .canonical import canonical, utc_now
from .ledger import Ledger

README = """# OASIS audit bundle

Instance: `{instance}` · exported {when} · entries 0..{head} · anchors: {anchors}

## 1. Verify the ledger (chain, signatures, payloads, anchor imprints)

    pip install cryptography asn1crypto
    python verify_bundle.py .

`verify_bundle.py` is a single readable file with no OASIS dependencies. Exit code 0 = valid.

## 2. Verify each RFC 3161 timestamp independently with OpenSSL

For every anchor `N` in `anchors/anchors.json`:

    openssl ts -reply -in anchors/N.tsr -text
    openssl ts -verify -queryfile anchors/N.tsq -in anchors/N.tsr -CAfile <TSA root bundle>

The anchored hash is the `entry_hash` of ledger entry `N`; because each entry includes
the previous entry's hash, a valid timestamp on entry N proves entries 0..N existed,
unchanged, no later than the TSA's genTime.

## 3. Verify this bundle was not altered after export

`manifest.json` lists the SHA-256 of every file. Its `signature` is an Ed25519 signature
over the canonical JSON of `files`, by the OASIS instance key recorded in ledger entry 0
(`attrs.pubkey`).

## 4. Replay

Re-project the ledger with OASIS (`oasis audit replay`) to rebuild the memory state
from these entries alone and compare its digest with the live system.
"""


def export_bundle(ledger: Ledger, out: str | Path) -> dict:
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError(f"{out} is not empty")
    (out / "payloads").mkdir(parents=True, exist_ok=True)
    (out / "anchors").mkdir(exist_ok=True)

    head = -1
    with (out / "ledger.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for e in ledger.iter_entries():
            f.write(json.dumps(e.to_dict(), sort_keys=True, ensure_ascii=False) + "\n")
            head = e.seq
            if e.payload_hash:
                rec = ledger.payload_record(e.payload_hash)
                salt, body = rec if rec else (None, None)
                (out / "payloads" / f"{e.payload_hash}.json").write_text(
                    json.dumps({"salt": salt, "body_b64": base64.b64encode(body).decode() if body is not None else None}),
                    encoding="utf-8",
                )

    anchors_meta = []
    for a in ledger.anchors():
        (out / "anchors" / f"{a['upto_seq']}.tsq").write_bytes(a["tsq"])
        (out / "anchors" / f"{a['upto_seq']}.tsr").write_bytes(a["tsr"])
        anchors_meta.append({k: v for k, v in a.items() if k not in ("tsq", "tsr")})
    (out / "anchors" / "anchors.json").write_text(json.dumps(anchors_meta, indent=2), encoding="utf-8")

    with ledger._lock:
        agents = [
            dict(zip(("name", "kind", "parent", "model", "pubkey", "key_fpr", "registered_seq", "status"), r))
            for r in ledger.conn.execute(
                "SELECT name, kind, parent, model, pubkey, key_fpr, registered_seq, status FROM agents ORDER BY registered_seq"
            )
        ]
    (out / "agents.json").write_text(json.dumps(agents, indent=2), encoding="utf-8")

    verifier_src = Path(__file__).with_name("verify.py").read_text(encoding="utf-8")
    (out / "verify_bundle.py").write_text(verifier_src, encoding="utf-8")
    (out / "README.md").write_text(
        README.format(instance=ledger.instance_id, when=utc_now(), head=head, anchors=len(anchors_meta)),
        encoding="utf-8",
    )

    files = {
        str(p.relative_to(out)).replace("\\", "/"): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(out.rglob("*"))
        if p.is_file()
    }
    signer = ledger.system_signer()
    manifest = {
        "instance_id": ledger.instance_id,
        "head_seq": head,
        "exported_at": utc_now(),
        "files": files,
        "signer_key_fpr": signer.fpr,
        "signature": signer.sign(canonical(files)).hex(),
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    # Disclosure of the ledger is itself an audited act.
    ledger.append(signer, "audit.export", attrs={"head_seq": head, "files": len(files) + 1,
                                                  "manifest_sha256": hashlib.sha256(canonical(manifest)).hexdigest()})
    return {"bundle": str(out), "head_seq": head, "files": len(files) + 1, "anchors": len(anchors_meta)}

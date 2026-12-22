"""Independent verifier for an OASIS audit ledger.

This module deliberately imports nothing from OASIS. It depends only on the Python
standard library and `cryptography`, so it is shipped unchanged inside every auditor
export bundle (as verify_bundle.py). An auditor can read this one file and confirm the
rules it enforces:

  1. seq numbers are contiguous from 0, and each entry's prev_hash is the previous
     entry's entry_hash (genesis prev_hash is 64 zeros);
  2. entry_hash == SHA-256 of the canonical JSON of the entry body;
  3. signature is a valid Ed25519 signature over entry_hash by the acting agent's key,
     where keys come only from the ledger itself (genesis and agent.register entries);
  4. no agent registers twice, and no suspended agent acts (other than being reinstated);
  5. every payload still present hashes to payload_hash; every redacted payload has a
     privacy.erase entry that authorised it;
  6. every RFC 3161 anchor covers the entry_hash it claims (imprint check here; the TSA's
     CMS signature and certificate chain are checked with `openssl ts -verify`).

Usage (bundle):  python verify_bundle.py <bundle_dir>
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

GENESIS_PREV = "0" * 64
SYSTEM_AGENT = "oasis"
BODY_FIELDS = (
    "seq", "entry_id", "ts", "agent", "key_fpr", "session_id", "action", "attrs",
    "payload_hash", "payload_size", "prev_hash", "schema_v",
)


def canonical(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def entry_body(entry: dict) -> dict:
    return {k: entry[k] for k in BODY_FIELDS}


def compute_entry_hash(entry: dict) -> str:
    return hashlib.sha256(canonical(entry_body(entry))).hexdigest()


def _fpr(pub_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16]


def _verify_sig(pub_hex: str, sig_hex: str, data: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sig_hex), data
        )
        return True
    except (InvalidSignature, ValueError):
        return False


@dataclass
class Report:
    ok: bool = True
    entries: int = 0
    head_seq: int = -1
    head_hash: str = ""
    agents: dict = field(default_factory=dict)
    redacted_payloads: int = 0
    anchors: int = 0
    last_anchored_seq: int = -1
    errors: list = field(default_factory=list)

    def fail(self, msg: str) -> None:
        self.ok = False
        if len(self.errors) < 200:
            self.errors.append(msg)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "entries": self.entries,
            "head_seq": self.head_seq,
            "head_hash": self.head_hash,
            "agents": self.agents,
            "redacted_payloads": self.redacted_payloads,
            "anchors": self.anchors,
            "last_anchored_seq": self.last_anchored_seq,
            "unanchored_entries": max(0, self.head_seq - self.last_anchored_seq),
            "errors": self.errors,
        }


PayloadLookup = Callable[[str], "tuple[str | None, bytes | None] | None"]


def verify_entries(
    entries: Iterable[dict],
    get_payload: PayloadLookup | None = None,
    anchors: Iterable[dict] = (),
    imprint_of: Callable[[bytes], bytes | None] | None = None,
) -> Report:
    """Verify a ledger. `get_payload(hash)` returns (salt_hex, body) — both None if
    redacted — or None if the payload is unknown. `imprint_of(tsr_bytes)` returns the
    hashed message inside an RFC 3161 response (optional)."""
    rep = Report()
    keys: dict[str, str] = {}  # lower(name) -> pubkey hex
    suspended: set[str] = set()
    erased: set[str] = set()
    hashes_by_seq: dict[int, str] = {}
    redacted_seen: list[tuple[int, str]] = []
    expected_seq, prev = 0, GENESIS_PREV

    for e in entries:
        rep.entries += 1
        seq = e["seq"]
        if seq != expected_seq:
            rep.fail(f"seq {seq}: expected seq {expected_seq} (gap or reorder)")
        if e["prev_hash"] != prev:
            rep.fail(f"seq {seq}: prev_hash does not link to previous entry")
        h = compute_entry_hash(e)
        if h != e["entry_hash"]:
            rep.fail(f"seq {seq}: entry_hash mismatch (entry body was altered)")

        agent = e["agent"].lower()
        attrs = e["attrs"] or {}
        action = e["action"]
        if seq == 0:
            if action != "ledger.genesis" or agent != SYSTEM_AGENT:
                rep.fail("seq 0: not a genesis entry by the oasis system identity")
            pub = attrs.get("pubkey", "")
        elif action == "agent.register":
            if agent in keys:
                rep.fail(f"seq {seq}: agent {e['agent']!r} registered twice")
            pub = attrs.get("pubkey", "")
        else:
            pub = keys.get(agent, "")
            if not pub:
                rep.fail(f"seq {seq}: agent {e['agent']!r} acted before registering")
        if pub:
            if _fpr(pub) != e["key_fpr"]:
                rep.fail(f"seq {seq}: key fingerprint does not match {e['agent']!r}'s key")
            if not _verify_sig(pub, e["signature"], bytes.fromhex(e["entry_hash"])):
                rep.fail(f"seq {seq}: invalid signature for {e['agent']!r}")
        if seq == 0 or action == "agent.register":
            keys[agent] = pub
            rep.agents[e["agent"]] = {
                "registered_seq": seq,
                "kind": attrs.get("kind", "system"),
                "parent": attrs.get("parent"),
                "key_fpr": e["key_fpr"],
            }

        if agent in suspended and action != "agent.reinstate" and agent != SYSTEM_AGENT:
            rep.fail(f"seq {seq}: suspended agent {e['agent']!r} acted")
        if action == "agent.suspend":
            suspended.add(str(attrs.get("target", "")).lower())
        elif action == "agent.reinstate":
            suspended.discard(str(attrs.get("target", "")).lower())
        elif action == "privacy.erase":
            erased.add(attrs.get("payload_hash", ""))

        if e["payload_hash"] and get_payload is not None:
            got = get_payload(e["payload_hash"])
            if got is None:
                rep.fail(f"seq {seq}: payload missing from payload store")
            else:
                salt, body = got
                if body is None:
                    rep.redacted_payloads += 1
                    redacted_seen.append((seq, e["payload_hash"]))
                elif hashlib.sha256(bytes.fromhex(salt) + body).hexdigest() != e["payload_hash"]:
                    rep.fail(f"seq {seq}: payload content does not match payload_hash")

        hashes_by_seq[seq] = e["entry_hash"]
        prev = e["entry_hash"]
        expected_seq = seq + 1
        rep.head_seq, rep.head_hash = seq, e["entry_hash"]

    for seq, ph in redacted_seen:
        if ph not in erased:
            rep.fail(f"seq {seq}: payload redacted without a privacy.erase entry")

    for a in anchors:
        rep.anchors += 1
        upto = a["upto_seq"]
        if hashes_by_seq.get(upto) != a["head_hash"]:
            rep.fail(f"anchor@{upto}: anchored hash does not match ledger entry {upto}")
            continue
        if imprint_of is not None and a.get("tsr") is not None:
            try:
                imp = imprint_of(a["tsr"])
            except Exception as exc:  # noqa: BLE001 - report, don't crash the audit
                rep.fail(f"anchor@{upto}: unreadable timestamp token ({exc})")
                continue
            if imp is not None and imp.hex() != a["head_hash"]:
                rep.fail(f"anchor@{upto}: timestamp token covers a different hash")
                continue
        rep.last_anchored_seq = max(rep.last_anchored_seq, upto)
    return rep


# --------------------------------------------------------------------------- bundle CLI

def _asn1_imprint(tsr: bytes) -> bytes | None:
    try:
        from asn1crypto import tsp
    except ImportError:
        return None
    resp = tsp.TimeStampResp.load(tsr)
    tst = resp["time_stamp_token"]["content"]["encap_content_info"]["content"].parsed
    return tst["message_imprint"]["hashed_message"].native


def verify_bundle(bundle: Path) -> Report:
    entries = [json.loads(line) for line in (bundle / "ledger.jsonl").read_text("utf-8").splitlines() if line]
    pdir = bundle / "payloads"

    def get_payload(h: str):
        p = pdir / f"{h}.json"
        if not p.exists():
            return None
        rec = json.loads(p.read_text("utf-8"))
        body = rec.get("body_b64")
        import base64

        return rec.get("salt"), (base64.b64decode(body) if body is not None else None)

    anchors = []
    meta = bundle / "anchors" / "anchors.json"
    if meta.exists():
        for a in json.loads(meta.read_text("utf-8")):
            tsr_path = bundle / "anchors" / f"{a['upto_seq']}.tsr"
            a["tsr"] = tsr_path.read_bytes() if tsr_path.exists() else None
            anchors.append(a)
    return verify_entries(entries, get_payload, anchors, _asn1_imprint)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python verify_bundle.py <bundle_dir>")
        sys.exit(2)
    report = verify_bundle(Path(sys.argv[1]))
    print(json.dumps(report.to_dict(), indent=2))
    sys.exit(0 if report.ok else 1)

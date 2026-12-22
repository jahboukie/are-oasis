"""Checkpoint anchoring of the ledger head with RFC 3161 timestamps.

Because every entry links to its predecessor, timestamping the head hash proves that
the head *and every earlier entry* existed, unchanged, at the TSA's genTime.

Policy: anchor when >= N entries are unanchored, or when any are unanchored and T
seconds have passed since the last anchor; also at session end and on demand. If no TSA
answers, nothing is lost: entries stay chained and signed, and the next attempt covers
them all.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from .canonical import parse_ts, utc_now
from .ledger import Entry, Ledger

# tsa (asn1crypto, x509) is imported lazily: hook processes that never anchor stay fast.
Transport = object

ANCHOR_ACTION = "audit.anchor"


@dataclass
class AnchorResult:
    ok: bool
    upto_seq: int | None = None
    head_hash: str | None = None
    tsa_url: str | None = None
    gen_time: str | None = None
    ledger_seq: int | None = None
    errors: list[str] | None = None

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None}


class Anchorer:
    def __init__(self, ledger: Ledger, transport: Transport | None = None):
        self.ledger = ledger
        self.cfg = ledger.cfg
        self.transport = transport

    def _last_anchor(self) -> dict | None:
        anchors = self.ledger.anchors()
        return anchors[-1] if anchors else None

    def _target(self) -> Entry | None:
        """Newest entry that is not itself an anchor record, if it is not yet anchored."""
        head = self.ledger.head()
        last = self._last_anchor()
        last_upto = last["upto_seq"] if last else -1
        # Skip trailing audit.anchor entries: anchoring them would loop forever.
        seq = head.seq
        while seq > last_upto:
            e = self.ledger.entry(seq)
            if e.action != ANCHOR_ACTION:
                return e
            seq -= 1
        return None

    def pending(self) -> int:
        last = self._last_anchor()
        last_upto = last["upto_seq"] if last else -1
        with self.ledger._lock:
            (n,) = self.ledger.conn.execute(
                "SELECT COUNT(*) FROM entries WHERE seq > ? AND action != ?", (last_upto, ANCHOR_ACTION)
            ).fetchone()
        return n

    def due(self) -> bool:
        n = self.pending()
        if n == 0:
            return False
        if n >= self.cfg.anchor_every_entries:
            return True
        last = self._last_anchor()
        since = parse_ts(last["recorded_at"]).timestamp() if last else parse_ts(self.ledger.entry(0).ts).timestamp()
        return time.time() - since >= self.cfg.anchor_every_seconds

    def anchor(self, force: bool = False) -> AnchorResult:
        if not force and not self.due():
            return AnchorResult(ok=True, errors=["not due"])
        target = self._target()
        if target is None:
            return AnchorResult(ok=True, errors=["nothing to anchor"])

        from .tsa import request_timestamp

        digest = bytes.fromhex(target.entry_hash)
        errors: list[str] = []
        for url in self.cfg.tsa_urls:
            try:
                tsq, tsr, info = request_timestamp(url, digest, self.cfg.tsa_timeout, self.transport)
            except Exception as exc:  # noqa: BLE001 - try the next TSA
                errors.append(f"{url}: {type(exc).__name__}: {exc}")
                continue

            recorded = utc_now()

            def _store(c, _e, tsq=tsq, tsr=tsr, info=info, url=url):
                c.execute(
                    "INSERT INTO anchors(upto_seq, head_hash, tsa_url, gen_time, tsq, tsr, tsa_cert_sha256, recorded_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (target.seq, target.entry_hash, url, info.gen_time, tsq, tsr, info.tsa_cert_sha256, recorded),
                )

            entry = self.ledger.append(
                self.ledger.system_signer(),
                ANCHOR_ACTION,
                attrs={
                    "upto_seq": target.seq,
                    "head_hash": target.entry_hash,
                    "tsa_url": url,
                    "gen_time": info.gen_time,
                    "tsa_serial": str(info.serial),
                    "tsa_subject": info.tsa_subject,
                    "tsa_cert_sha256": info.tsa_cert_sha256,
                },
                on_commit=_store,
            )
            d = self.cfg.anchors_dir
            (d / f"{target.seq}.tsq").write_bytes(tsq)
            (d / f"{target.seq}.tsr").write_bytes(tsr)
            return AnchorResult(True, target.seq, target.entry_hash, url, info.gen_time, entry.seq, errors or None)
        return AnchorResult(ok=False, upto_seq=target.seq, errors=errors)

"""The OASIS audit ledger: append-only, hash-chained, Ed25519-signed.

Design rules (see PLAN.md §2, L0):
  * Every agent action becomes one entry. Entries are never updated or deleted; SQLite
    triggers abort any attempt, and the hash chain + signatures make any out-of-band
    edit detectable by `verify`.
  * The ledger stores *hashes* of payloads, never content. Content lives in the payload
    store with a random salt, so short or guessable personal data cannot be recovered
    from the hash. Erasure (GDPR Art. 17) removes body + salt and is itself an entry.
  * `attrs` hold small, non-personal facts needed to verify or index the ledger
    (public keys, ids, kinds, tool names). They are part of the signed body.
  * Appends are serialised with BEGIN IMMEDIATE, so any number of processes (MCP server,
    hook processes, CLI) can write to the same ledger safely, including several processes
    opening a brand-new home at the same moment (WAL switch, system key and genesis are all
    race-safe).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Any, Callable, Iterator

from .canonical import canonical, sha256_hex, utc_now
from .config import Config
from .keys import KeyStore, Signer
from .verify import GENESIS_PREV, SYSTEM_AGENT, Report, compute_entry_hash, verify_entries

SCHEMA_V = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS entries (
    seq          INTEGER PRIMARY KEY,
    entry_id     TEXT NOT NULL UNIQUE,
    ts           TEXT NOT NULL,
    agent        TEXT NOT NULL,
    key_fpr      TEXT NOT NULL,
    session_id   TEXT,
    action       TEXT NOT NULL,
    attrs        TEXT NOT NULL,
    payload_hash TEXT,
    payload_size INTEGER NOT NULL,
    prev_hash    TEXT NOT NULL,
    schema_v     INTEGER NOT NULL,
    entry_hash   TEXT NOT NULL UNIQUE,
    signature    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS entries_agent ON entries(agent COLLATE NOCASE, seq);
CREATE INDEX IF NOT EXISTS entries_action ON entries(action, seq);

CREATE TRIGGER IF NOT EXISTS entries_no_update BEFORE UPDATE ON entries
BEGIN SELECT RAISE(ABORT, 'OASIS ledger is append-only: UPDATE refused'); END;
CREATE TRIGGER IF NOT EXISTS entries_no_delete BEFORE DELETE ON entries
BEGIN SELECT RAISE(ABORT, 'OASIS ledger is append-only: DELETE refused'); END;

CREATE TABLE IF NOT EXISTS payloads (
    hash            TEXT PRIMARY KEY,
    salt            TEXT,
    body            BLOB,
    size            INTEGER NOT NULL,
    redacted_at     TEXT,
    redacted_by_seq INTEGER
);
CREATE TRIGGER IF NOT EXISTS payloads_no_delete BEFORE DELETE ON payloads
BEGIN SELECT RAISE(ABORT, 'OASIS payloads are erased via privacy.erase, never deleted'); END;
CREATE TRIGGER IF NOT EXISTS payloads_erase_only BEFORE UPDATE ON payloads
WHEN OLD.body IS NULL OR NEW.body IS NOT NULL OR NEW.salt IS NOT NULL
     OR NEW.hash IS NOT OLD.hash OR NEW.size IS NOT OLD.size
BEGIN SELECT RAISE(ABORT, 'OASIS payloads may only be erased'); END;

CREATE TABLE IF NOT EXISTS agents (
    name           TEXT PRIMARY KEY COLLATE NOCASE,
    kind           TEXT NOT NULL,
    parent         TEXT,
    model          TEXT,
    pubkey         TEXT NOT NULL,
    key_fpr        TEXT NOT NULL,
    registered_seq INTEGER NOT NULL,
    status         TEXT NOT NULL,
    status_seq     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS anchors (
    upto_seq        INTEGER PRIMARY KEY,
    head_hash       TEXT NOT NULL,
    tsa_url         TEXT NOT NULL,
    gen_time        TEXT NOT NULL,
    tsq             BLOB NOT NULL,
    tsr             BLOB NOT NULL,
    tsa_cert_sha256 TEXT,
    recorded_at     TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS anchors_no_update BEFORE UPDATE ON anchors
BEGIN SELECT RAISE(ABORT, 'OASIS anchors are append-only'); END;
CREATE TRIGGER IF NOT EXISTS anchors_no_delete BEFORE DELETE ON anchors
BEGIN SELECT RAISE(ABORT, 'OASIS anchors are append-only'); END;
"""


class LedgerError(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    seq: int
    entry_id: str
    ts: str
    agent: str
    key_fpr: str
    session_id: str | None
    action: str
    attrs: dict
    payload_hash: str | None
    payload_size: int
    prev_hash: str
    schema_v: int
    entry_hash: str
    signature: str

    def to_dict(self) -> dict:
        return asdict(self)


_COLS = (
    "seq, entry_id, ts, agent, key_fpr, session_id, action, attrs, payload_hash, "
    "payload_size, prev_hash, schema_v, entry_hash, signature"
)


def _row_to_entry(r: tuple) -> Entry:
    return Entry(r[0], r[1], r[2], r[3], r[4], r[5], r[6], json.loads(r[7]), r[8], r[9], r[10], r[11], r[12], r[13])


LOCK_TIMEOUT_S = 30  # how long any OASIS connection waits for another process's lock


def _busy(exc: sqlite3.OperationalError) -> bool:
    return (getattr(exc, "sqlite_errorcode", 0) & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


def _use_wal(conn: sqlite3.Connection, timeout_s: float) -> None:
    """Switch to WAL, waiting for other processes. Turning a brand-new database into WAL needs
    an exclusive lock, and SQLite does not use the busy timeout for it: when several processes
    open a new OASIS home at once, the losers get 'database is locked' at once, or SQLite just
    keeps the old journal mode. So retry, with backoff, until the database is in WAL mode."""
    deadline = time.monotonic() + timeout_s
    pause = 0.005
    while True:
        try:
            if str(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower() == "wal":
                return
        except sqlite3.OperationalError as exc:
            if not _busy(exc):
                raise
        if time.monotonic() >= deadline:
            raise LedgerError(f"could not switch the database to WAL mode within {timeout_s} s")
        time.sleep(pause)
        pause = min(pause * 2, 0.1)


def connect(path, synchronous: str = "FULL", timeout_s: float = LOCK_TIMEOUT_S) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=timeout_s, isolation_level=None, check_same_thread=False)
    try:
        _use_wal(conn, timeout_s)
        conn.execute(f"PRAGMA synchronous={synchronous}")
        conn.execute(f"PRAGMA busy_timeout={int(timeout_s * 1000)}")
    except BaseException:
        conn.close()
        raise
    return conn


class Ledger:
    def __init__(self, cfg: Config, keystore: KeyStore | None = None):
        cfg.ensure_dirs()
        self.cfg = cfg
        self.keystore = keystore or KeyStore(cfg.keys_dir)
        self._lock = threading.RLock()
        self.conn = connect(cfg.ledger_path)
        self.conn.executescript(_SCHEMA)
        self._ensure_genesis()

    # ------------------------------------------------------------------ setup
    def _ensure_genesis(self) -> None:
        with self._lock:
            if self.conn.execute("SELECT 1 FROM entries WHERE seq = 0").fetchone():
                return
            # Several processes may open a new home at once: all must sign with the one key.
            signer = self.keystore.load_or_create(SYSTEM_AGENT)
            instance_id = uuid.uuid4().hex
            try:
                self.append(
                    signer,
                    "ledger.genesis",
                    attrs={"instance_id": instance_id, "pubkey": signer.pubkey_hex, "schema_v": SCHEMA_V},
                    _genesis=True,
                )
            except LedgerError:
                # Another process created genesis concurrently.
                if not self.conn.execute("SELECT 1 FROM entries WHERE seq = 0").fetchone():
                    raise

    def system_signer(self) -> Signer:
        return self.keystore.load(SYSTEM_AGENT)

    @property
    def instance_id(self) -> str:
        return self.entry(0).attrs["instance_id"]

    # ------------------------------------------------------------------ append
    def append(
        self,
        signer: Signer,
        action: str,
        payload: Any = None,
        attrs: dict | None = None,
        session_id: str | None = None,
        on_commit: Callable[[sqlite3.Connection, Entry], None] | None = None,
        _genesis: bool = False,
    ) -> Entry:
        """Append one signed entry. `on_commit(conn, entry)` runs inside the same
        transaction, so side tables (agents, payload erasure) change atomically with it."""
        attrs = dict(attrs or {})
        body_bytes = canonical(payload) if payload is not None else None
        salt = os.urandom(16) if body_bytes is not None else None
        payload_hash = sha256_hex(salt + body_bytes) if body_bytes is not None else None

        with self._lock:
            c = self.conn
            c.execute("BEGIN IMMEDIATE")
            try:
                last = c.execute("SELECT seq, entry_hash FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
                if _genesis:
                    if last is not None:
                        raise LedgerError("genesis already exists")
                    seq, prev = 0, GENESIS_PREV
                else:
                    if last is None:
                        raise LedgerError("ledger has no genesis entry")
                    seq, prev = last[0] + 1, last[1]
                    self._check_actor(c, signer, action)

                body = {
                    "seq": seq,
                    "entry_id": uuid.uuid4().hex,
                    "ts": utc_now(),
                    "agent": signer.name,
                    "key_fpr": signer.fpr,
                    "session_id": session_id,
                    "action": action,
                    "attrs": attrs,
                    "payload_hash": payload_hash,
                    "payload_size": len(body_bytes) if body_bytes is not None else 0,
                    "prev_hash": prev,
                    "schema_v": SCHEMA_V,
                }
                entry_hash = compute_entry_hash(body)
                signature = signer.sign(bytes.fromhex(entry_hash)).hex()
                entry = Entry(**body, entry_hash=entry_hash, signature=signature)

                if body_bytes is not None:
                    c.execute(
                        "INSERT INTO payloads(hash, salt, body, size) VALUES (?,?,?,?)",
                        (payload_hash, salt.hex(), body_bytes, len(body_bytes)),
                    )
                c.execute(
                    f"INSERT INTO entries({_COLS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        entry.seq, entry.entry_id, entry.ts, entry.agent, entry.key_fpr,
                        entry.session_id, entry.action, json.dumps(entry.attrs, sort_keys=True),
                        entry.payload_hash, entry.payload_size, entry.prev_hash, entry.schema_v,
                        entry.entry_hash, entry.signature,
                    ),
                )
                if on_commit is not None:
                    on_commit(c, entry)
                c.execute("COMMIT")
                return entry
            except BaseException:
                c.execute("ROLLBACK")
                raise

    def _check_actor(self, c: sqlite3.Connection, signer: Signer, action: str) -> None:
        if signer.name.lower() == SYSTEM_AGENT:
            return
        row = c.execute("SELECT key_fpr, status FROM agents WHERE name = ?", (signer.name,)).fetchone()
        if action == "agent.register":
            if row is not None:
                raise LedgerError(f"agent name {signer.name!r} is already taken")
            return
        if row is None:
            raise LedgerError(f"agent {signer.name!r} is not registered in this OASIS")
        if row[0] != signer.fpr:
            raise LedgerError(f"key for {signer.name!r} does not match its registered key")
        if row[1] == "suspended" and action != "agent.reinstate":
            raise LedgerError(f"agent {signer.name!r} is suspended")

    # ------------------------------------------------------------------ read
    def entry(self, seq: int) -> Entry:
        with self._lock:
            r = self.conn.execute(f"SELECT {_COLS} FROM entries WHERE seq = ?", (seq,)).fetchone()
        if r is None:
            raise LedgerError(f"no entry {seq}")
        return _row_to_entry(r)

    def head(self) -> Entry:
        with self._lock:
            r = self.conn.execute(f"SELECT {_COLS} FROM entries ORDER BY seq DESC LIMIT 1").fetchone()
        return _row_to_entry(r)

    def iter_entries(self, start: int = 0, end: int | None = None, batch: int = 500) -> Iterator[Entry]:
        seq = start
        while True:
            with self._lock:
                q = f"SELECT {_COLS} FROM entries WHERE seq >= ?"
                args: list = [seq]
                if end is not None:
                    q += " AND seq <= ?"
                    args.append(end)
                rows = self.conn.execute(q + " ORDER BY seq LIMIT ?", (*args, batch)).fetchall()
            if not rows:
                return
            for r in rows:
                yield _row_to_entry(r)
            seq = rows[-1][0] + 1

    def tail(self, n: int = 20, agent: str | None = None, action: str | None = None) -> list[Entry]:
        q, args = f"SELECT {_COLS} FROM entries WHERE 1=1", []
        if agent:
            q += " AND agent = ? COLLATE NOCASE"
            args.append(agent)
        if action:
            q += " AND action LIKE ?"
            args.append(action.replace("*", "%"))
        with self._lock:
            rows = self.conn.execute(q + " ORDER BY seq DESC LIMIT ?", (*args, n)).fetchall()
        return [_row_to_entry(r) for r in reversed(rows)]

    def find(self, action: str, limit: int | None = None, **attrs: Any) -> list[Entry]:
        """Entries with exactly this action whose attrs have these top-level values, oldest first."""
        q, args = f"SELECT {_COLS} FROM entries WHERE action = ?", [action]
        for k, v in attrs.items():
            if not k.isidentifier():
                raise LedgerError(f"invalid attribute name {k!r}")
            q += f" AND json_extract(attrs, '$.{k}') = ?"
            args.append(v)
        q += " ORDER BY seq"
        if limit is not None:
            q += " LIMIT ?"
            args.append(int(limit))
        with self._lock:
            rows = self.conn.execute(q, args).fetchall()
        return [_row_to_entry(r) for r in rows]

    def payload_record(self, payload_hash: str) -> tuple[str | None, bytes | None] | None:
        with self._lock:
            r = self.conn.execute("SELECT salt, body FROM payloads WHERE hash = ?", (payload_hash,)).fetchone()
        return None if r is None else (r[0], r[1])

    def payload(self, entry: Entry) -> Any:
        """Decoded payload of an entry, or None if it has none or it was erased."""
        if not entry.payload_hash:
            return None
        rec = self.payload_record(entry.payload_hash)
        if rec is None or rec[1] is None:
            return None
        return json.loads(rec[1])

    def is_redacted(self, entry: Entry) -> bool:
        if not entry.payload_hash:
            return False
        rec = self.payload_record(entry.payload_hash)
        return rec is not None and rec[1] is None

    # ------------------------------------------------------------------ erasure
    def erase(self, signer: Signer, target_seq: int, reason: str, session_id: str | None = None) -> Entry:
        """Erase the payload of entry `target_seq` (GDPR Art. 17). The ledger entry and
        its hash stay; content and salt are destroyed; the erasure is itself audited."""
        target = self.entry(target_seq)
        if not target.payload_hash:
            raise LedgerError(f"entry {target_seq} has no payload to erase")
        if self.is_redacted(target):
            raise LedgerError(f"payload of entry {target_seq} is already erased")

        def _erase(c: sqlite3.Connection, e: Entry) -> None:
            c.execute(
                "UPDATE payloads SET body = NULL, salt = NULL, redacted_at = ?, redacted_by_seq = ? WHERE hash = ?",
                (e.ts, e.seq, target.payload_hash),
            )

        return self.append(
            signer,
            "privacy.erase",
            attrs={
                "target_seq": target_seq,
                "target_action": target.action,
                "payload_hash": target.payload_hash,
                "reason": reason,
            },
            session_id=session_id,
            on_commit=_erase,
        )

    # ------------------------------------------------------------------ anchors
    def anchors(self) -> list[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT upto_seq, head_hash, tsa_url, gen_time, tsq, tsr, tsa_cert_sha256, recorded_at "
                "FROM anchors ORDER BY upto_seq"
            ).fetchall()
        keys = ("upto_seq", "head_hash", "tsa_url", "gen_time", "tsq", "tsr", "tsa_cert_sha256", "recorded_at")
        return [dict(zip(keys, r)) for r in rows]

    # ------------------------------------------------------------------ verify
    def verify(self, check_tsa: bool = True) -> Report:
        anchors = self.anchors()
        imprint_of = None
        if check_tsa:
            from .tsa import imprint_of as _imprint

            imprint_of = _imprint
        report = verify_entries(
            (e.to_dict() for e in self.iter_entries()),
            self.payload_record,
            anchors,
            imprint_of,
        )
        if check_tsa:
            from .tsa import TSAError, verify_response

            for a in anchors:
                try:
                    verify_response(a["tsr"], bytes.fromhex(a["head_hash"]))
                except (TSAError, ValueError) as exc:
                    report.fail(f"anchor@{a['upto_seq']}: {exc}")
        return report

    def close(self) -> None:
        with self._lock:
            self.conn.close()

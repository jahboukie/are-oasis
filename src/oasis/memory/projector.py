"""Event sourcing: turn ledger entries into memory state.

`apply` is the *only* code that changes memory state. The live engine and the auditor's
replay both call it, entry by entry, in ledger order — so if replay produces the same
state digest as the live database, the live state is exactly what the ledger records.

Payloads may have been erased (GDPR). Such entries still project, using only their
non-personal `attrs`: a memory becomes an `erased` placeholder, a relation is dropped.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Callable, Iterable

from ..ledger import Entry

HANDLED = frozenset({"memory.remember", "memory.supersede", "memory.retract", "memory.relate"})
ERASED_TEXT = "[erased]"


def entity_key(name: str) -> str:
    return " ".join(name.split()).casefold()


def _upsert_entity(c: sqlite3.Connection, name: str, etype: str, seq: int) -> str:
    key = entity_key(name)
    row = c.execute("SELECT type FROM entities WHERE key = ?", (key,)).fetchone()
    if row is None:
        c.execute("INSERT INTO entities(key, name, type, first_seq) VALUES (?,?,?,?)", (key, " ".join(name.split()), etype, seq))
    elif row[0] == "thing" and etype != "thing":
        c.execute("UPDATE entities SET type = ? WHERE key = ?", (etype, key))
    return key


def _insert_memory(c: sqlite3.Connection, e: Entry, mid: str, kind: str, p: dict | None, supersedes: str | None) -> None:
    if p is None:
        c.execute(
            "INSERT INTO memories(id, kind, content, tags, confidence, agent, session_id, created_seq, created_ts, "
            "status, supersedes, superseded_by, status_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (mid, kind, ERASED_TEXT, "[]", 0.0, e.agent, e.session_id, e.seq, e.ts, "erased", supersedes, None, e.seq),
        )
        return
    tags = sorted(set(p.get("tags") or []))
    c.execute(
        "INSERT INTO memories(id, kind, content, tags, confidence, agent, session_id, created_seq, created_ts, "
        "status, supersedes, superseded_by, status_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (mid, kind, p["content"], json.dumps(tags), float(p.get("confidence", 1.0)), e.agent, e.session_id,
         e.seq, e.ts, "active", supersedes, None, e.seq),
    )
    c.execute("INSERT INTO memories_fts(id, content, tags) VALUES (?,?,?)", (mid, p["content"], " ".join(tags)))
    sources = p.get("sources") or []
    if not sources:
        # Provenance is mandatory: an unsourced memory is sourced to the act of asserting it.
        sources = [{"uri": f"oasis-ledger:seq/{e.seq}", "note": f"asserted by agent {e.agent}"}]
    for i, s in enumerate(sources):
        c.execute(
            "INSERT INTO sources(memory_id, ord, uri, sha256, locator, retrieved_at, note) VALUES (?,?,?,?,?,?,?)",
            (mid, i, s["uri"], s.get("sha256"), s.get("locator"), s.get("retrieved_at"), s.get("note")),
        )
    for ent in p.get("entities") or []:
        key = _upsert_entity(c, ent["name"], ent.get("type") or "thing", e.seq)
        c.execute("INSERT OR IGNORE INTO mentions(memory_id, entity_key) VALUES (?,?)", (mid, key))


def _set_status(c: sqlite3.Connection, mid: str, status: str, seq: int, superseded_by: str | None = None) -> None:
    # Erasure is final: an erased memory stays erased whatever happens to it later.
    c.execute(
        "UPDATE memories SET status = ?, status_seq = ?, superseded_by = COALESCE(?, superseded_by) "
        "WHERE id = ? AND status != 'erased'",
        (status, seq, superseded_by, mid),
    )


def apply(c: sqlite3.Connection, e: Entry, payload: Any) -> None:
    a = e.attrs
    if e.action == "memory.remember":
        _insert_memory(c, e, a["memory_id"], a["kind"], payload, None)
    elif e.action == "memory.supersede":
        new = payload["new"] if payload is not None else None
        _insert_memory(c, e, a["memory_id"], a["kind"], new, a["old_id"])
        _set_status(c, a["old_id"], "superseded", e.seq, a["memory_id"])
    elif e.action == "memory.retract":
        _set_status(c, a["memory_id"], "retracted", e.seq)
    elif e.action == "memory.relate":
        if payload is None:
            return
        s, o = payload["subject"], payload["object"]
        sk = _upsert_entity(c, s["name"], s.get("type") or "thing", e.seq)
        ok = _upsert_entity(c, o["name"], o.get("type") or "thing", e.seq)
        sources = payload.get("sources") or [{"uri": f"oasis-ledger:seq/{e.seq}", "note": f"asserted by agent {e.agent}"}]
        c.execute(
            "INSERT INTO relations(id, subj, pred, obj, confidence, agent, created_seq, created_ts, sources) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (a["relation_id"], sk, payload["predicate"], ok, float(payload.get("confidence", 1.0)), e.agent,
             e.seq, e.ts, json.dumps(sources, sort_keys=True)),
        )


def project(
    c: sqlite3.Connection,
    entries: Iterable[Entry],
    payload_of: Callable[[Entry], Any],
) -> int:
    """Apply entries in order; returns the last seq seen (-1 if none). Caller manages the transaction."""
    last = -1
    for e in entries:
        if e.action in HANDLED:
            apply(c, e, payload_of(e))
        last = e.seq
    return last

"""Memory Engine (L1): persistent, sourced, audited memory for agents.

Write path:  validate -> append signed ledger event -> sync projection from the ledger.
Read path:   sync projection -> query -> append a ledger event recording the read.

Because the projection is synced *from the ledger* (never written directly), several
processes can share one OASIS home and always converge on the same state.
"""

from __future__ import annotations

import uuid
from typing import Any, Iterable, Sequence

from ..identity import Session
from ..ledger import Entry, Ledger
from . import projector, retrieval, store

KINDS = ("fact", "episode", "decision", "procedure", "observation")
MAX_CONTENT = 64 * 1024


class MemoryError_(Exception):
    pass


def _norm_sources(sources: Iterable[Any] | None) -> list[dict]:
    out = []
    for s in sources or []:
        if isinstance(s, str):
            uri, _, locator = s.partition("#")
            s = {"uri": uri, "locator": locator or None}
        if not isinstance(s, dict) or not s.get("uri"):
            raise MemoryError_("each source needs a 'uri' (file path, URL, or document id)")
        out.append({k: s[k] for k in ("uri", "sha256", "locator", "retrieved_at", "note") if s.get(k) is not None})
    return out


def _norm_entities(entities: Iterable[Any] | None) -> list[dict]:
    out = []
    for e in entities or []:
        if isinstance(e, str):
            name, _, etype = e.partition(":")
            e = {"name": name, "type": etype or "thing"}
        if not isinstance(e, dict) or not str(e.get("name", "")).strip():
            raise MemoryError_("each entity needs a 'name'")
        out.append({"name": " ".join(str(e["name"]).split()), "type": e.get("type") or "thing"})
    return out


def _norm_entity(e: Any) -> dict:
    return _norm_entities([e])[0]


class MemoryEngine:
    def __init__(self, ledger: Ledger, path=None):
        self.ledger = ledger
        self.conn = store.open_store(path or ledger.cfg.memory_path)
        self.sync()

    # ------------------------------------------------------------------ projection
    def sync(self) -> int:
        """Apply any ledger entries not yet projected. Returns how many were scanned."""
        head = self.ledger.head().seq
        if store.last_seq(self.conn) >= head:
            return 0
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            start = store.last_seq(c) + 1  # re-read under the lock: another process may have synced
            last = projector.project(c, self.ledger.iter_entries(start, head), self.ledger.payload)
            if last >= 0:
                store.set_last_seq(c, last)
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        return max(0, last - start + 1)

    def rebuild(self) -> str:
        """Discard the projection and rebuild it from the ledger. Returns the state digest."""
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            store.clear(c)
            c.execute("COMMIT")
        except BaseException:
            c.execute("ROLLBACK")
            raise
        self.sync()
        return self.digest()

    def digest(self) -> str:
        return store.state_digest(self.conn)

    # ------------------------------------------------------------------ helpers
    def _append(self, s: Session, action: str, payload: Any = None, attrs: dict | None = None) -> Entry:
        return self.ledger.append(s.signer, action, payload=payload, attrs=attrs, session_id=s.session_id)

    def _require(self, mid: str, statuses: Sequence[str] = ("active",)) -> dict:
        self.sync()
        m = retrieval.memory_row(self.conn, mid)
        if m is None:
            raise MemoryError_(f"no memory {mid!r}")
        if m["status"] not in statuses:
            raise MemoryError_(f"memory {mid!r} is {m['status']}")
        return m

    @staticmethod
    def _validate(content: str, kind: str, confidence: float) -> None:
        if not isinstance(content, str) or not content.strip():
            raise MemoryError_("content must be non-empty text")
        if len(content.encode("utf-8")) > MAX_CONTENT:
            raise MemoryError_(f"content exceeds {MAX_CONTENT} bytes; store the document in the library and cite it")
        if kind not in KINDS:
            raise MemoryError_(f"kind must be one of {KINDS}")
        if not (0.0 <= float(confidence) <= 1.0):
            raise MemoryError_("confidence must be between 0 and 1")

    # ------------------------------------------------------------------ writes
    def remember(
        self,
        s: Session,
        content: str,
        kind: str = "fact",
        tags: Sequence[str] = (),
        sources: Iterable[Any] | None = None,
        entities: Iterable[Any] | None = None,
        confidence: float = 1.0,
    ) -> dict:
        self._validate(content, kind, confidence)
        mid = f"m_{uuid.uuid4().hex[:16]}"
        payload = {
            "content": content.strip(),
            "tags": sorted({t.strip() for t in tags if t and t.strip()}),
            "confidence": float(confidence),
            "sources": _norm_sources(sources),
            "entities": _norm_entities(entities),
        }
        self._append(s, "memory.remember", payload, {"memory_id": mid, "kind": kind})
        self.sync()
        return retrieval.memory_row(self.conn, mid)  # type: ignore[return-value]

    def supersede(
        self,
        s: Session,
        old_id: str,
        content: str,
        reason: str,
        kind: str | None = None,
        tags: Sequence[str] | None = None,
        sources: Iterable[Any] | None = None,
        entities: Iterable[Any] | None = None,
        confidence: float | None = None,
    ) -> dict:
        old = self._require(old_id)
        kind = kind or old["kind"]
        confidence = old["confidence"] if confidence is None else confidence
        self._validate(content, kind, confidence)
        mid = f"m_{uuid.uuid4().hex[:16]}"
        new = {
            "content": content.strip(),
            "tags": sorted(set(old["tags"] if tags is None else tags)),
            "confidence": float(confidence),
            "sources": _norm_sources(sources) if sources is not None else [
                src for src in old["sources"] if not src["uri"].startswith("oasis-ledger:")
            ],
            "entities": _norm_entities(entities) if entities is not None else old["entities"],
        }
        self._append(s, "memory.supersede", {"new": new, "reason": reason},
                     {"memory_id": mid, "old_id": old_id, "kind": kind})
        self.sync()
        return retrieval.memory_row(self.conn, mid)  # type: ignore[return-value]

    def retract(self, s: Session, memory_id: str, reason: str) -> dict:
        self._require(memory_id, ("active", "superseded"))
        self._append(s, "memory.retract", {"reason": reason}, {"memory_id": memory_id})
        self.sync()
        return retrieval.memory_row(self.conn, memory_id)  # type: ignore[return-value]

    def relate(
        self,
        s: Session,
        subject: Any,
        predicate: str,
        obj: Any,
        sources: Iterable[Any] | None = None,
        confidence: float = 1.0,
    ) -> dict:
        if not predicate or not predicate.strip():
            raise MemoryError_("predicate must be non-empty")
        if not (0.0 <= float(confidence) <= 1.0):
            raise MemoryError_("confidence must be between 0 and 1")
        rid = f"r_{uuid.uuid4().hex[:16]}"
        payload = {
            "subject": _norm_entity(subject),
            "predicate": " ".join(predicate.split()),
            "object": _norm_entity(obj),
            "confidence": float(confidence),
            "sources": _norm_sources(sources),
        }
        e = self._append(s, "memory.relate", payload, {"relation_id": rid})
        self.sync()
        return {"id": rid, **payload, "agent": s.agent, "created_seq": e.seq}

    def erase(self, memory_id: str, reason: str, signer=None, session_id: str | None = None) -> dict:
        """GDPR erasure of a memory's content. Done by the system/operator identity by default."""
        m = self._require(memory_id, ("active", "superseded", "retracted"))
        e = self.ledger.erase(signer or self.ledger.system_signer(), m["created_seq"], reason, session_id)
        digest = self.rebuild()
        return {"memory_id": memory_id, "erase_seq": e.seq, "state_digest": digest}

    # ------------------------------------------------------------------ reads (audited)
    def recall(
        self,
        s: Session,
        query: str,
        kinds: Sequence[str] | None = None,
        tags: Sequence[str] | None = None,
        limit: int = 10,
        include_inactive: bool = False,
    ) -> list[dict]:
        self.sync()
        limit = max(1, min(int(limit), 100))
        results = retrieval.recall(self.conn, query, kinds, tags, limit, include_inactive)
        self._append(
            s, "memory.recall",
            {"query": query, "kinds": list(kinds or []), "tags": list(tags or []), "limit": limit,
             "result_ids": [r["id"] for r in results]},
            {"n_results": len(results)},
        )
        return results

    def get(self, s: Session, memory_id: str) -> dict | None:
        self.sync()
        m = retrieval.memory_row(self.conn, memory_id)
        self._append(s, "memory.get", {"memory_id": memory_id}, {"found": m is not None})
        return m

    def graph(self, s: Session, entity: str, depth: int = 1) -> dict:
        self.sync()
        out = retrieval.neighbourhood(self.conn, entity, depth)
        self._append(s, "memory.graph", {"entity": entity, "depth": depth},
                     {"n_relations": len(out["relations"]), "n_memories": len(out["memories"])})
        return out

    def stats(self) -> dict:
        self.sync()
        c = self.conn
        by_status = dict(c.execute("SELECT status, COUNT(*) FROM memories GROUP BY status").fetchall())
        by_kind = dict(c.execute("SELECT kind, COUNT(*) FROM memories WHERE status='active' GROUP BY kind").fetchall())
        (ents,) = c.execute("SELECT COUNT(*) FROM entities").fetchone()
        (rels,) = c.execute("SELECT COUNT(*) FROM relations").fetchone()
        return {"memories": by_status, "active_by_kind": by_kind, "entities": ents, "relations": rels,
                "projected_seq": store.last_seq(c)}

    def close(self) -> None:
        self.conn.close()

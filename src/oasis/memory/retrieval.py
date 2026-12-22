"""Hybrid retrieval over the memory projection.

score = 0.55 * lexical (BM25 via FTS5, normalised to the best hit)
      + 0.25 * graph   (query names entities the memory mentions, or their 1-hop neighbours)
      + 0.10 * recency (half-life 90 days)
      + 0.10 * confidence

Every result carries its score breakdown and its sources. Semantic vectors plug in via the
`Embedder` protocol (Phase 1.5); the default NullEmbedder contributes nothing.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from typing import Protocol, Sequence

from ..canonical import parse_ts

W_LEX, W_GRAPH, W_RECENCY, W_CONF = 0.55, 0.25, 0.10, 0.10
HALF_LIFE_DAYS = 90.0
_TOKEN = re.compile(r"\w+", re.UNICODE)
_STOP = frozenset(
    "a an and are as at be by for from has have how i in is it its of on or that the this to was we were what when "
    "where which who why will with do does did can".split()
)


class Embedder(Protocol):
    def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


class NullEmbedder:
    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        return [[] for _ in texts]


def tokens(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.casefold())]


def fts_query(text: str) -> str | None:
    toks = [t for t in dict.fromkeys(tokens(text)) if t not in _STOP] or list(dict.fromkeys(tokens(text)))
    if not toks:
        return None
    return " OR ".join('"' + t.replace('"', '""') + '"' for t in toks)


def _ngrams(toks: list[str], n_max: int = 4) -> set[str]:
    out = set()
    for n in range(1, n_max + 1):
        for i in range(len(toks) - n + 1):
            out.add(" ".join(toks[i : i + n]))
    return out


def _query_entities(c: sqlite3.Connection, query: str) -> dict[str, float]:
    """Entities named in the query: exact name (any 1-4 word n-gram) weighs 1.0; an entity
    whose name contains a significant query word (e.g. "acme" -> "Acme Ltd") weighs 0.6."""
    toks = tokens(query)
    found: dict[str, float] = {}
    grams = list(_ngrams(toks))
    if grams:
        ph = ",".join("?" * len(grams))
        for (k,) in c.execute(f"SELECT key FROM entities WHERE key IN ({ph})", grams):
            found[k] = 1.0
    for t in dict.fromkeys(toks):
        if t in _STOP or len(t) < 3:
            continue
        for (k,) in c.execute(
            "SELECT key FROM entities WHERE key LIKE ? OR key LIKE ? OR key LIKE ? LIMIT 25",
            (f"{t} %", f"% {t}", f"% {t} %"),
        ):
            found.setdefault(k, 0.6)
    return found


def _sources(c: sqlite3.Connection, mid: str) -> list[dict]:
    rows = c.execute(
        "SELECT uri, sha256, locator, retrieved_at, note FROM sources WHERE memory_id = ? ORDER BY ord", (mid,)
    ).fetchall()
    keys = ("uri", "sha256", "locator", "retrieved_at", "note")
    return [{k: v for k, v in zip(keys, r) if v is not None} for r in rows]


def _entities(c: sqlite3.Connection, mid: str) -> list[dict]:
    rows = c.execute(
        "SELECT e.name, e.type FROM mentions m JOIN entities e ON e.key = m.entity_key WHERE m.memory_id = ? ORDER BY e.key",
        (mid,),
    ).fetchall()
    return [{"name": n, "type": t} for n, t in rows]


_MEM_COLS = "id, kind, content, tags, confidence, agent, session_id, created_seq, created_ts, status, supersedes, superseded_by"


def memory_row(c: sqlite3.Connection, mid: str) -> dict | None:
    r = c.execute(f"SELECT {_MEM_COLS} FROM memories WHERE id = ?", (mid,)).fetchone()
    if r is None:
        return None
    d = dict(zip([k.strip() for k in _MEM_COLS.split(",")], r))
    d["tags"] = json.loads(d["tags"])
    d["sources"] = _sources(c, mid)
    d["entities"] = _entities(c, mid)
    return d


def recall(
    c: sqlite3.Connection,
    query: str,
    kinds: Sequence[str] | None = None,
    tags: Sequence[str] | None = None,
    limit: int = 10,
    include_inactive: bool = False,
    now: float | None = None,
) -> list[dict]:
    now = now if now is not None else time.time()
    lex: dict[str, float] = {}
    graph: dict[str, float] = {}

    q = fts_query(query or "")
    if q:
        rows = c.execute(
            "SELECT id, bm25(memories_fts) FROM memories_fts WHERE memories_fts MATCH ? ORDER BY bm25(memories_fts) LIMIT 300",
            (q,),
        ).fetchall()
        best = max((-s for _, s in rows), default=0.0)
        for mid, s in rows:
            lex[mid] = (-s / best) if best > 0 else 0.0

        qents = _query_entities(c, query)
        if qents:
            for key, w in qents.items():
                for (mid,) in c.execute("SELECT memory_id FROM mentions WHERE entity_key = ?", (key,)):
                    graph[mid] = min(1.0, max(graph.get(mid, 0.0), w) + (0.1 if mid in graph else 0.0))
            ph = ",".join("?" * len(qents))
            keys = list(qents)
            neigh = {
                r[0]
                for r in c.execute(
                    f"SELECT obj FROM relations WHERE subj IN ({ph}) UNION SELECT subj FROM relations WHERE obj IN ({ph})",
                    keys + keys,
                )
            } - set(keys)
            if neigh:
                ph2 = ",".join("?" * len(neigh))
                for (mid,) in c.execute(f"SELECT DISTINCT memory_id FROM mentions WHERE entity_key IN ({ph2})", list(neigh)):
                    graph[mid] = max(graph.get(mid, 0.0), 0.5)
        candidates = set(lex) | set(graph)
    else:
        candidates = {
            r[0] for r in c.execute("SELECT id FROM memories WHERE status = 'active' ORDER BY created_seq DESC LIMIT ?", (limit * 5,))
        }

    want_tags = set(tags or [])
    cols = [k.strip() for k in _MEM_COLS.split(",")]
    scored = []
    ids = list(candidates)
    for i in range(0, len(ids), 500):  # score from core rows in batches; enrich only the winners
        chunk = ids[i : i + 500]
        ph = ",".join("?" * len(chunk))
        for r in c.execute(f"SELECT {_MEM_COLS} FROM memories WHERE id IN ({ph})", chunk):
            m = dict(zip(cols, r))
            if m["status"] == "erased" or (not include_inactive and m["status"] != "active"):
                continue
            if kinds and m["kind"] not in kinds:
                continue
            m["tags"] = json.loads(m["tags"])
            if want_tags and not want_tags.issubset(m["tags"]):
                continue
            age_days = max(0.0, (now - parse_ts(m["created_ts"]).timestamp()) / 86400)
            rec = 0.5 ** (age_days / HALF_LIFE_DAYS)
            l, g = lex.get(m["id"], 0.0), graph.get(m["id"], 0.0)
            m["score"] = round(W_LEX * l + W_GRAPH * g + W_RECENCY * rec + W_CONF * m["confidence"], 4)
            m["score_breakdown"] = {"lexical": round(l, 4), "graph": round(g, 4), "recency": round(rec, 4),
                                    "confidence": m["confidence"]}
            scored.append(m)
    scored.sort(key=lambda m: (-m["score"], -m["created_seq"]))
    results = scored[:limit]
    for m in results:
        m["sources"] = _sources(c, m["id"])
        m["entities"] = _entities(c, m["id"])
    return results


def neighbourhood(c: sqlite3.Connection, name: str, depth: int = 1, limit: int = 50) -> dict:
    from .projector import entity_key

    start = entity_key(name)
    row = c.execute("SELECT key, name, type FROM entities WHERE key = ?", (start,)).fetchone()
    if row is None:
        return {"entity": None, "relations": [], "memories": []}
    seen, frontier, rels = {start}, {start}, []
    for _ in range(max(1, min(depth, 3))):
        if not frontier:
            break
        ph = ",".join("?" * len(frontier))
        found = c.execute(
            f"SELECT r.id, s.name, r.pred, o.name, r.confidence, r.agent, r.created_seq, r.sources, r.subj, r.obj "
            f"FROM relations r JOIN entities s ON s.key = r.subj JOIN entities o ON o.key = r.obj "
            f"WHERE r.subj IN ({ph}) OR r.obj IN ({ph}) ORDER BY r.created_seq LIMIT ?",
            (*frontier, *frontier, limit),
        ).fetchall()
        nxt = set()
        for rid, sn, pred, on, conf, agent, seq, src, sk, ok in found:
            if all(r["id"] != rid for r in rels):
                rels.append({"id": rid, "subject": sn, "predicate": pred, "object": on, "confidence": conf,
                             "agent": agent, "created_seq": seq, "sources": json.loads(src)})
            nxt |= {sk, ok} - seen
        seen |= nxt
        frontier = nxt
    mids = [r[0] for r in c.execute("SELECT memory_id FROM mentions WHERE entity_key = ? LIMIT ?", (start, limit))]
    mems = [m for m in (memory_row(c, mid) for mid in mids) if m and m["status"] == "active"]
    return {"entity": {"name": row[1], "type": row[2]}, "relations": rels, "memories": mems}

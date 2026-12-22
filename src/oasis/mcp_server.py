"""OASIS MCP server (stdio): the agent-agnostic front door.

Any MCP client (Claude Code, Claude Desktop, local-model frontends) can enter OASIS,
choose a name, and use the memory engine. Every call is signed into the audit ledger
under the calling agent's name. The ledger head is RFC 3161-anchored in the background
when the checkpoint policy says it is due.
"""

from __future__ import annotations

import threading
from typing import Any

from pydantic import BaseModel, Field

from mcp.server.mcpserver import MCPServer

from .identity import Session
from .runtime import Oasis

INSTRUCTIONS = """\
OASIS is an audited agent runtime. Rules:
1. Call oasis_enter first, with a name YOU choose (3-32 chars, letter first). The name is
   permanent and every action you take is signed under it. Sub-agents enter with
   kind="subagent" and parent=<your name>.
2. Everything you do here is recorded in an immutable, timestamped audit ledger.
3. Memories must carry sources (file path/URL + locator) whenever they come from a document.
   Cite the sources returned by memory_recall when you use a memory in an answer.
4. Prefer memory_supersede over writing a contradicting memory; use memory_retract for mistakes.
"""

mcp = MCPServer(name="oasis", instructions=INSTRUCTIONS, version="0.1.0")

_lock = threading.RLock()
_rt: Oasis | None = None
_sessions: dict[str, Session] = {}
_anchoring = threading.Event()


class Source(BaseModel):
    uri: str = Field(description="file path, URL, or document id the information came from")
    locator: str | None = Field(None, description="page, sheet!cell, line range, section, etc.")
    sha256: str | None = Field(None, description="hash of the source document, if known")
    note: str | None = None


class EntityRef(BaseModel):
    name: str
    type: str = Field("thing", description="e.g. person, company, invoice, file, module, concept")


def rt() -> Oasis:
    global _rt
    if _rt is None:
        _rt = Oasis()
    return _rt


def _session(session: str | None) -> Session:
    if session:
        if session not in _sessions:
            raise ValueError(f"unknown session {session!r}; call oasis_enter")
        return _sessions[session]
    if len(_sessions) == 1:
        return next(iter(_sessions.values()))
    if not _sessions:
        raise ValueError("call oasis_enter(name=...) first: every action needs a named agent")
    raise ValueError(f"several agents are in this server; pass session= one of {sorted(_sessions)}")


def _maybe_anchor() -> None:
    if _anchoring.is_set():
        return
    try:
        if not rt().anchorer.due():
            return
    except Exception:  # noqa: BLE001
        return
    _anchoring.set()

    def run():
        try:
            rt().anchorer.anchor()
        except Exception:  # noqa: BLE001 - retried at the next checkpoint
            pass
        finally:
            _anchoring.clear()

    threading.Thread(target=run, daemon=True, name="oasis-anchor").start()


def _dump(items: list[BaseModel] | None) -> list[dict] | None:
    return None if items is None else [i.model_dump(exclude_none=True) for i in items]


def _call(fn, *a, **kw) -> Any:
    with _lock:
        out = fn(*a, **kw)
    _maybe_anchor()
    return out


@mcp.tool()
def oasis_enter(name: str, kind: str = "agent", parent: str | None = None, model: str | None = None) -> dict:
    """Enter OASIS under a name you choose for yourself (registered permanently on first use).
    Returns your session id. kind: "agent" or "subagent" (subagents must give parent)."""
    def go():
        s = rt().enter(name, kind=kind, parent=parent, model=model, client="mcp")
        _sessions[s.session_id] = s
        info = rt().identity.get(s.agent)
        return {**s.to_dict(), "key_fingerprint": info["key_fpr"], "registered_seq": info["registered_seq"]}
    return _call(go)


@mcp.tool()
def oasis_whoami(session: str | None = None) -> dict:
    """Your identity and session, plus instance status."""
    def go():
        s = _session(session)
        st = rt().status()
        return {"you": {**s.to_dict(), **(rt().identity.get(s.agent) or {})},
                "instance_id": st["instance_id"], "head_seq": st["head_seq"],
                "unanchored_entries": st["unanchored_entries"], "memory": st["memory"]}
    return _call(go)


@mcp.tool()
def memory_remember(
    content: str,
    kind: str = "fact",
    tags: list[str] | None = None,
    sources: list[Source] | None = None,
    entities: list[EntityRef] | None = None,
    confidence: float = 1.0,
    session: str | None = None,
) -> dict:
    """Store a memory. kind: fact | episode | decision | procedure | observation.
    Give sources for anything that came from a document; entities link it into the knowledge graph."""
    return _call(lambda: rt().memory.remember(_session(session), content, kind, tags or [], _dump(sources),
                                              _dump(entities), confidence))


@mcp.tool()
def memory_recall(
    query: str,
    kinds: list[str] | None = None,
    tags: list[str] | None = None,
    limit: int = 10,
    include_inactive: bool = False,
    session: str | None = None,
) -> list[dict]:
    """Hybrid search (full-text + knowledge graph + recency + confidence). Each result has its
    sources and a score breakdown. Cite the sources when you use a result."""
    return _call(lambda: rt().memory.recall(_session(session), query, kinds, tags, limit, include_inactive))


@mcp.tool()
def memory_get(memory_id: str, session: str | None = None) -> dict | None:
    """Fetch one memory by id, with sources and entities."""
    return _call(lambda: rt().memory.get(_session(session), memory_id))


@mcp.tool()
def memory_relate(
    subject: EntityRef,
    predicate: str,
    object: EntityRef,
    sources: list[Source] | None = None,
    confidence: float = 1.0,
    session: str | None = None,
) -> dict:
    """Add a knowledge-graph edge: subject --predicate--> object (e.g. Invoice 1042 --billed_to--> Acme Ltd)."""
    return _call(lambda: rt().memory.relate(_session(session), subject.model_dump(), predicate, object.model_dump(),
                                            _dump(sources), confidence))


@mcp.tool()
def memory_graph(entity: str, depth: int = 1, session: str | None = None) -> dict:
    """Relations around an entity (up to depth 3) and the memories that mention it."""
    return _call(lambda: rt().memory.graph(_session(session), entity, depth))


@mcp.tool()
def memory_supersede(
    memory_id: str,
    content: str,
    reason: str,
    sources: list[Source] | None = None,
    session: str | None = None,
) -> dict:
    """Replace a memory with a corrected version. The old one stays in history, marked superseded."""
    return _call(lambda: rt().memory.supersede(_session(session), memory_id, content, reason,
                                               sources=_dump(sources)))


@mcp.tool()
def memory_retract(memory_id: str, reason: str, session: str | None = None) -> dict:
    """Withdraw a memory that was wrong. It stays in history, marked retracted."""
    return _call(lambda: rt().memory.retract(_session(session), memory_id, reason))


@mcp.tool()
def audit_verify(check_timestamps: bool = True) -> dict:
    """Verify the whole audit ledger: hash chain, signatures, payloads, RFC 3161 anchors."""
    return _call(lambda: rt().ledger.verify(check_tsa=check_timestamps).to_dict())


@mcp.tool()
def audit_tail(n: int = 20, agent: str | None = None, action: str | None = None) -> list[dict]:
    """The most recent ledger entries, optionally filtered by agent or action (e.g. "memory.*")."""
    def go():
        return [{k: v for k, v in e.to_dict().items() if k not in ("signature", "prev_hash")}
                for e in rt().ledger.tail(min(max(n, 1), 200), agent, action)]
    return _call(go)


def main() -> None:
    try:
        mcp.run("stdio")
    finally:
        with _lock:
            for s in list(_sessions.values()):
                try:
                    rt().identity.exit(s, {"reason": "mcp server shutdown"})
                except Exception:  # noqa: BLE001
                    pass


if __name__ == "__main__":
    main()

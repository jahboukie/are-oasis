"""OASIS MCP server (stdio): the agent-agnostic front door.

Any MCP client (Claude Code, Claude Desktop, local-model frontends) can enter OASIS,
choose a name, and use the memory engine. Every call is signed into the audit ledger
under the calling agent's name. The ledger head is RFC 3161-anchored in the background
when the checkpoint policy says it is due.

L2 tools: `sandbox_run` (Python in the WASM sandbox, in a throwaway /work) and the changeset
lifecycle `changeset_submit` -> `changeset_score` (the 90 % gate, in the background) ->
`changeset_status` -> `changeset_promote`. Approval of high-risk changesets is deliberately not
an MCP tool: it is a human act, done with `oasis change approve` in an interactive terminal.
"""

from __future__ import annotations

import functools
import hashlib
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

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
5. Changes to the repository go changeset_submit -> changeset_score -> changeset_status(wait_s=...)
   -> changeset_promote. Nothing touches the working tree before promotion. High-risk changesets
   stop at pending_approval: ask a human to approve them; never try to approve your own.
"""

mcp = MCPServer(name="oasis", instructions=INSTRUCTIONS, version="0.2.0")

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


def _is_refusal(exc: Exception) -> bool:
    """OASIS's own errors (and ValueError) are deliberate refusals whose reason the agent needs;
    anything else is a crash, and MCPServer keeps a crash's text on the server."""
    return isinstance(exc, ValueError) or type(exc).__module__.split(".")[0] == "oasis"


def _refusing(fn):
    """Re-raise refusals as ToolError so their message reaches the agent."""
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except ToolError:
            raise
        except Exception as exc:
            if _is_refusal(exc):
                raise ToolError(str(exc)) from exc
            raise
    return wrapper


def _call(fn, *a, **kw) -> Any:
    with _lock:
        out = _refusing(fn)(*a, **kw)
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


# ---------------------------------------------------------------------------- L2: sandbox
MAX_SEED_FILES = 100
MAX_SEED_BYTES = 4 * 1024 * 1024
MAX_READBACK_BYTES = 256 * 1024
MAX_DIFF_CHARS = 64 * 1024


class SeedFile(BaseModel):
    path: str = Field(description="relative POSIX path inside /work, e.g. data/input.csv")
    content: str


def _collect_outputs(work: Path, seeded: dict[str, str]) -> list[dict]:
    """Files the guest created or changed in /work. Links are never followed: the guest may have
    planted a symlink to a host path."""
    from .exec.paths import is_link

    out, budget = [], MAX_READBACK_BYTES
    for dirpath, dirnames, filenames in os.walk(work, followlinks=False):
        d = Path(dirpath)
        dirnames[:] = sorted(n for n in dirnames if not is_link(d / n))
        for name in sorted(filenames):
            f = d / name
            rel = f.relative_to(work).as_posix()
            if is_link(f):
                out.append({"path": rel, "link": True})
                continue
            data = f.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            if seeded.get(rel) == sha:
                continue
            item: dict[str, Any] = {"path": rel, "size": len(data), "sha256": sha}
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                item["binary"] = True
            else:
                if len(data) <= budget:
                    item["content"] = text
                    budget -= len(data)
                else:
                    item["content_omitted"] = "over the read-back budget"
            out.append(item)
    return out


@mcp.tool()
@_refusing
def sandbox_run(
    code: str | None = None,
    script: str | None = None,
    args: list[str] | None = None,
    files: list[SeedFile] | None = None,
    timeout_s: float = 10.0,
    memory_mb: int = 256,
    fuel: int | None = None,
    purpose: str | None = None,
    session: str | None = None,
) -> dict:
    """Run Python (CPython 3.15 WASI) in the WASM sandbox: no network, no host files, empty
    environment. /work is a fresh temporary folder seeded with `files` and deleted afterwards.
    Give exactly one of `code` (python -c) or `script` (a path among `files`), plus optional `args`.
    Returns status, exit code, fuel used, stdout/stderr and the files the run created or changed
    in /work (text content included up to 256 KiB in total). Both ends are in the audit ledger."""
    from .exec.paths import PathError, safe_relpath
    from .exec.sandbox import Limits

    with _lock:
        s = _session(session)
        sandbox = rt().sandbox
    seeds = files or []
    if len(seeds) > MAX_SEED_FILES:
        raise ValueError(f"at most {MAX_SEED_FILES} seed files")
    limits = Limits(fuel=fuel or Limits.fuel, timeout_s=timeout_s, memory_bytes=memory_mb * 1024 * 1024)
    work = Path(tempfile.mkdtemp(prefix="oasis-sbx-"))
    try:
        seeded: dict[str, str] = {}
        total = 0
        for f in seeds:
            try:
                rel = safe_relpath(f.path)
            except PathError as exc:
                raise ValueError(f"seed file: {exc}") from exc
            if rel.casefold() in {k.casefold() for k in seeded}:
                raise ValueError(f"seed file {rel!r} given twice")
            data = f.content.encode("utf-8")
            total += len(data)
            if total > MAX_SEED_BYTES:
                raise ValueError(f"seed files larger than {MAX_SEED_BYTES} bytes in total")
            (work / rel).parent.mkdir(parents=True, exist_ok=True)
            (work / rel).write_bytes(data)
            seeded[rel] = hashlib.sha256(data).hexdigest()
        res = sandbox.run(s, work, code=code, script=script, args=args or (), limits=limits, purpose=purpose)
        out = res.to_dict()
        out["files"] = _collect_outputs(work, seeded)
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _maybe_anchor()


# ---------------------------------------------------------------------------- L2: changesets
class FileChange(BaseModel):
    path: str = Field(description="repository-relative POSIX path, e.g. src/oasis/x.py")
    content: str | None = Field(description="the complete new file text; null deletes the file")
    base_sha256: str | None = Field(
        None, description="sha256 of the version you edited (optional); refused if the repository moved on")


class _GateJob:
    def __init__(self, cs_id: str, agent: str):
        self.cs_id = cs_id
        self.agent = agent
        self.started = time.time()
        self.done = threading.Event()
        self.error: str | None = None


_jobs: dict[str, _GateJob] = {}


def _gate_running() -> _GateJob | None:
    return next((j for j in _jobs.values() if not j.done.is_set()), None)


@mcp.tool()
def changeset_submit(
    title: str,
    changes: list[FileChange],
    description: str | None = None,
    high_risk: bool = False,
    session: str | None = None,
) -> dict:
    """Propose a change to the repository this OASIS instance governs, as full-file replacements
    (content null = delete). It is stored as an overlay; the working tree is untouched until
    changeset_promote. Risk is classified from the repository's gate.toml; new behaviour should
    come with new tests in the same changeset. Next: changeset_score."""
    def go():
        raw = []
        for c in changes:
            d: dict[str, Any] = {"path": c.path, "content": c.content}
            if c.base_sha256 is not None:
                d["base_sha256"] = c.base_sha256
            raw.append(d)
        cs = rt().changesets.submit(_session(session), raw, title, description, high_risk=high_risk)
        return {**cs.summary(), "diff_truncated": cs.diff_truncated,
                "next": f"changeset_score(changeset_id={cs.id!r})"}
    return _call(go)


@mcp.tool()
@_refusing
def changeset_score(changeset_id: str, session: str | None = None) -> dict:
    """Run the 90 % gate on a changeset: the baseline suites on the current repository and on the
    repository with the change applied, in throwaway copies. Runs in the background (minutes on a
    real repository) and returns at once; follow with changeset_status(changeset_id, wait_s=...).
    One gate run at a time per server."""
    with _lock:
        s = _session(session)
        rt().changesets.get(changeset_id)  # exists and its overlay is intact
        busy = _gate_running()
        if busy:
            raise ValueError(f"the gate is already scoring {busy.cs_id} (started by {busy.agent}); "
                             "one run at a time")
        job = _jobs[changeset_id] = _GateJob(changeset_id, s.agent)
        gate = rt().gate

    def run():
        try:
            gate.score(s, changeset_id)
        except BaseException as exc:  # noqa: BLE001 - reported by changeset_status
            job.error = f"{type(exc).__name__}: {exc}"
        finally:
            job.done.set()
            _maybe_anchor()

    threading.Thread(target=run, daemon=True, name=f"oasis-gate-{changeset_id}").start()
    return {"changeset_id": changeset_id, "state": "scoring", "started_by": s.agent,
            "next": f"changeset_status(changeset_id={changeset_id!r}, wait_s=300)"}


def _gate_view(g: dict | None) -> dict | None:
    """The latest gate verdict plus, for a rejection, what failed (from the ledger payload)."""
    if g is None:
        return None
    view = {k: g[k] for k in ("seq", "ts", "agent", "verdict", "score", "passed", "required", "threshold",
                              "hard_failures", "baseline_cached", "duration_ms") if k in g}
    if g.get("verdict") != "accepted":
        e = rt().ledger.entry(g["seq"])
        p = rt().ledger.payload(e) or {}
        detail = p.get("detail", {})
        view["not_passed"] = p.get("not_passed", [])[:50]
        view["regressions"] = p.get("regressions", [])[:50]
        for k in ("change_output_tail", "change_import", "base_import", "stale_base", "error"):
            if detail.get(k):
                view[k] = str(detail[k])[-4000:]
    return view


@mcp.tool()
@_refusing
def changeset_status(
    changeset_id: str,
    wait_s: float = 0,
    include_diff: bool = False,
    session: str | None = None,
) -> dict:
    """Where a changeset stands: submitted -> scoring -> scored_accepted | scored_rejected ->
    pending_approval -> approved -> promoted (or promote_failed, rolled_back), with the latest gate
    verdict. wait_s (up to 600) blocks while this server is still scoring it."""
    with _lock:
        _session(session)
    job = _jobs.get(changeset_id)
    if job is not None and wait_s > 0:
        job.done.wait(min(float(wait_s), 600.0))

    def go():
        cs = rt().changesets.get(changeset_id)
        st = rt().promoter.status(changeset_id)
        out = {**cs.summary(), "state": st["state"], "last_seq": st["last_seq"],
               "gate": _gate_view(st["gate"])}
        if job is not None and not job.done.is_set():
            out["state"] = "scoring"
            out["scoring_for_s"] = round(time.time() - job.started)
        elif job is not None and job.error:
            out["scoring_error"] = job.error
        if include_diff:
            out["diff"] = cs.diff[:MAX_DIFF_CHARS]
            out["diff_truncated"] = cs.diff_truncated or len(cs.diff) > MAX_DIFF_CHARS
        return out
    return _call(go)


@mcp.tool()
def changeset_promote(changeset_id: str, session: str | None = None) -> dict:
    """Apply a gate-accepted changeset to the repository, all or nothing (journalled, verified,
    rolled back on failure). Refused if the repository changed since the gate scored it.
    High-risk changesets stop at pending_approval until a human other than the author approves
    them with `oasis change approve` in an interactive terminal; call this again afterwards."""
    def go():
        busy = _gate_running()
        if busy:
            raise ValueError(f"the gate is scoring {busy.cs_id}; promoting now would invalidate that run")
        return rt().promoter.promote(_session(session), changeset_id)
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

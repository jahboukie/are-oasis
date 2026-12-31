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
import stat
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


class Refused(Exception):
    """A deliberate refusal raised in this module; its message is written for the agent."""


def rt() -> Oasis:
    global _rt
    if _rt is None:
        _rt = Oasis()
    return _rt


def _session(session: str | None) -> Session:
    if session:
        if session not in _sessions:
            raise Refused(f"unknown session {session!r}; call oasis_enter")
        return _sessions[session]
    if len(_sessions) == 1:
        return next(iter(_sessions.values()))
    if not _sessions:
        raise Refused("call oasis_enter(name=...) first: every action needs a named agent")
    raise Refused(f"several agents are in this server; pass session= one of {sorted(_sessions)}")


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


def _is_refusal(exc: BaseException) -> bool:
    """Refused, and the exception classes OASIS itself defines (IdentityError, PathError,
    ChangesetError, GateError, PromotionError, SandboxError, ...), are deliberate refusals whose
    reason the agent needs. Anything else is a crash, including ValueErrors raised by Python or a
    library (UnicodeDecodeError, JSONDecodeError, ...), and MCPServer keeps a crash's text on the
    server. (isinstance, not the module name: run as `-m oasis.mcp_server` this module is __main__.)"""
    if isinstance(exc, Refused):
        return True
    mod = type(exc).__module__
    return mod == "oasis" or mod.startswith("oasis.")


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
MAX_READBACK_BYTES = 256 * 1024     # text content returned, in total
MAX_HASH_BYTES = 256 * 1024 * 1024  # bytes hashed for files too large to return, in total
MAX_OUTPUT_FILES = 200              # entries listed in a result
MAX_WALK_ENTRIES = 10_000           # names looked at in /work before the listing gives up
MAX_DIFF_CHARS = 64 * 1024
_CHUNK = 1024 * 1024


class SeedFile(BaseModel):
    path: str = Field(description="relative POSIX path inside /work, e.g. data/input.csv")
    content: str


class _Outputs(list):
    """The listed files; `truncated` is True when a limit cut the listing short."""
    truncated = False


def _sha256_file(f: Path) -> str:
    h = hashlib.sha256()
    with open(f, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _collect_outputs(work: Path, seeded: dict[str, str]) -> _Outputs:
    """Files the guest created or changed in /work, sorted by path. Links (to files or folders)
    are listed as {path, link: true} and never followed: the guest may have planted a symlink to a
    host path. /work has no filesystem quota, so everything here is bounded: a file is read whole
    only if it fits what is left of the read-back budget, otherwise it is hashed in chunks (while
    the hash budget lasts), and the walk stops at MAX_WALK_ENTRIES names or MAX_OUTPUT_FILES
    entries, setting `truncated`."""
    from .exec.paths import is_link

    out = _Outputs()
    budget, hash_budget, seen = MAX_READBACK_BYTES, MAX_HASH_BYTES, 0
    stack = [work]
    while stack and not out.truncated:
        d = stack.pop()
        entries = []
        with os.scandir(d) as it:
            for e in it:
                seen += 1
                if seen > MAX_WALK_ENTRIES:
                    out.truncated = True
                    break
                entries.append(e)
        subdirs = []
        for e in sorted(entries, key=lambda e: e.name):
            if len(out) >= MAX_OUTPUT_FILES:
                out.truncated = True
                break
            f = Path(e.path)
            rel = f.relative_to(work).as_posix()
            if is_link(f):
                out.append({"path": rel, "link": True})
                continue
            st = f.lstat()
            if stat.S_ISDIR(st.st_mode):
                subdirs.append(f)
                continue
            if not stat.S_ISREG(st.st_mode):
                out.append({"path": rel, "special": True})
                continue
            size = st.st_size
            item: dict[str, Any] = {"path": rel, "size": size}
            if size <= budget:
                data = f.read_bytes()
                sha = hashlib.sha256(data).hexdigest()
                if seeded.get(rel) == sha:
                    continue
                item["sha256"] = sha
                try:
                    item["content"] = data.decode("utf-8")
                except UnicodeDecodeError:
                    item["binary"] = True
                else:
                    budget -= len(data)
            else:
                if size <= hash_budget:
                    hash_budget -= size
                    item["sha256"] = sha = _sha256_file(f)
                    if seeded.get(rel) == sha:
                        continue
                else:
                    item["hash_omitted"] = "over the hash budget"
                item["content_omitted"] = "over the read-back budget"
            out.append(item)
        stack.extend(reversed(subdirs))
    out.sort(key=lambda i: i["path"])
    return out


def _limits(fuel: int | None, timeout_s: float, memory_mb: int):
    """Sandbox limits from the tool arguments; out-of-range values are refused (SandboxError),
    and only an omitted fuel takes the default (0 is refused, not replaced)."""
    from .exec.sandbox import Limits

    return Limits(fuel=Limits.fuel if fuel is None else fuel, timeout_s=timeout_s,
                  memory_bytes=memory_mb * 1024 * 1024).validate()


def _seed(work: Path, seeds: list[SeedFile]) -> dict[str, str]:
    """Write the seed files into /work; returns {path: sha256}. Refuses bad paths, duplicates
    (case-insensitive), a path that is both a file and a folder of another seed, and oversize input."""
    from .exec.paths import PathError, safe_relpath

    if len(seeds) > MAX_SEED_FILES:
        raise Refused(f"at most {MAX_SEED_FILES} seed files")
    seeded: dict[str, str] = {}
    files: set[str] = set()
    dirs: set[str] = set()
    total = 0
    for f in seeds:
        try:
            rel = safe_relpath(f.path)
        except PathError as exc:
            raise Refused(f"seed file: {exc}") from exc
        key = rel.casefold()
        parts = key.split("/")
        parents = {"/".join(parts[:i]) for i in range(1, len(parts))}
        if key in files:
            raise Refused(f"seed file {rel!r} given twice")
        if key in dirs or parents & files:
            raise Refused(f"seed file {rel!r} clashes with another seed: one path would be both a file "
                          "and a folder")
        files.add(key)
        dirs |= parents
        data = f.content.encode("utf-8")
        total += len(data)
        if total > MAX_SEED_BYTES:
            raise Refused(f"seed files larger than {MAX_SEED_BYTES} bytes in total")
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
        (work / rel).write_bytes(data)
        seeded[rel] = hashlib.sha256(data).hexdigest()
    return seeded


def _public_result(res) -> dict:
    """The RunResult for the agent. `detail` is kept for guest traps only: for host-side errors it
    is host exception text that may hold host paths, and it stays in the ledger payload."""
    out = res.to_dict()
    if out.get("detail") is not None and out.get("status") != "trap":
        out["detail"] = "host-side error; the details are in the audit ledger (exec.run payload)"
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
    in /work (text content included up to 256 KiB in total; at most 200 entries, with
    files_truncated set when the listing was cut short). Both ends are in the audit ledger."""
    with _lock:
        s = _session(session)
        sandbox = rt().sandbox
    limits = _limits(fuel, timeout_s, memory_mb)
    work = Path(tempfile.mkdtemp(prefix="oasis-sbx-"))
    try:
        seeded = _seed(work, files or [])
        res = sandbox.run(s, work, code=code, script=script, args=args or (), limits=limits, purpose=purpose)
        out = _public_result(res)
        listing = _collect_outputs(work, seeded)
        out["files"] = list(listing)
        out["files_truncated"] = listing.truncated
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _maybe_anchor()



# ---------------------------------------------------------------------------- L3: ingestion & file library
class IngestFileRequest(BaseModel):
    path: str = Field(description="absolute path to the file to ingest")

class IngestDirectoryRequest(BaseModel):
    path: str = Field(description="absolute path to the directory to ingest")
    recursive: bool = Field(True, description="recurse into subdirectories")

class LibraryListRequest(BaseModel):
    family: str | None = Field(None, description="filter by family (e.g. documents, spreadsheets)")
    subfolder: str | None = Field(None, description="filter by subfolder (e.g. pdf, csv)")

class LibraryGetRequest(BaseModel):
    sha256: str = Field(description="SHA-256 hash of the file to locate")

@mcp.tool()
@_refusing
def ingest_file(
    path: str,
    session: str | None = None,
) -> dict:
    """Ingest a single file into the content-addressed library. The file is hashed (SHA-256),
    stored once read-only under library/<family>/<ext>/<sha256[:2]>/<sha256>, and an
    `ingest.file` ledger event is recorded. Archives (ZIP) are unpacked recursively; each
    extracted entry becomes its own ingested file. Returns the ingestion result."""
    with _lock:
        s = _session(session)
        ingestor = rt().ingest
    path_obj = Path(path)
    if not path_obj.is_absolute():
        raise Refused(f"path must be absolute: {path}")
    if not path_obj.exists():
        raise Refused(f"file not found: {path}")
    res = ingestor.ingest_file(s, path_obj)
    return {
        "sha256": res.sha256,
        "size": res.size,
        "family": res.family,
        "subfolder": res.subfolder,
        "library_path": str(res.library_path),
        "is_archive": res.is_archive,
        "extracted": [
            {
                "sha256": r.sha256,
                "size": r.size,
                "family": r.family,
                "subfolder": r.subfolder,
                "library_path": str(r.library_path),
                "is_archive": r.is_archive,
            }
            for r in res.extracted
        ],
    }

@mcp.tool()
@_refusing
def ingest_directory(
    path: str,
    recursive: bool = True,
    session: str | None = None,
) -> dict:
    """Ingest all files in a directory into the content-addressed library. Each file is
    hashed, deduplicated, and stored with an `ingest.file` ledger event. Archives are
    unpacked recursively. Returns a summary of all ingested files."""
    with _lock:
        s = _session(session)
        ingestor = rt().ingest
    path_obj = Path(path)
    if not path_obj.is_absolute():
        raise Refused(f"path must be absolute: {path}")
    if not path_obj.exists():
        raise Refused(f"directory not found: {path}")
    results = ingestor.ingest_directory(s, path_obj, recursive=recursive)
    return {
        "ingested": len(results),
        "files": [
            {
                "sha256": r.sha256,
                "size": r.size,
                "family": r.family,
                "subfolder": r.subfolder,
                "library_path": str(r.library_path),
                "is_archive": r.is_archive,
                "extracted_count": len(r.extracted),
            }
            for r in results
        ],
    }

@mcp.tool()
def library_list(
    family: str | None = None,
    subfolder: str | None = None,
    session: str | None = None,
) -> dict:
    """List files in the content-addressed library, optionally filtered by family and subfolder.
    Returns files with their SHA-256, size, family, subfolder, and library path."""
    with _lock:
        _session(session)
        ingestor = rt().ingest
    files = ingestor.list_library(family, subfolder)
    return {"count": len(files), "files": files}

@mcp.tool()
def library_get(
    sha256: str,
    session: str | None = None,
) -> dict:
    """Get the absolute path to a file in the library by its SHA-256 hash."""
    with _lock:
        _session(session)
        ingestor = rt().ingest
    path = ingestor.get_file_path(sha256)
    if path:
        return {"sha256": sha256, "path": str(path)}
    raise Refused(f"file not found in library: {sha256}")


# ---------------------------------------------------------------------------- L3: parsing
class ParseFileRequest(BaseModel):
    sha256: str = Field(description="SHA-256 hash of the file to parse")
    parser: str | None = Field(None, description="parser name (csv, pdf, docx, xlsx, eml); auto-detected if omitted")
    engine: str = Field("wasm", description="execution engine: wasm (sandbox) or host")


class ParseLibraryRequest(BaseModel):
    library_path: str = Field(description="library path, e.g. documents/pdf/ab/abc123")
    parser: str | None = Field(None, description="parser name (auto-detected if omitted)")
    engine: str = Field("wasm", description="execution engine: wasm (sandbox) or host")


@mcp.tool()
@_refusing
def parse_file(
    sha256: str,
    parser: str | None = None,
    engine: str = "wasm",
    session: str | None = None,
) -> dict:
    """Parse a file from the content-addressed library. Runs the document parser
    (PDF, DOCX, XLSX, CSV, EML) in the WASM sandbox by default; use engine="host"
    for in-process parsing. Records a `parse.file` ledger event. Returns the
    ParseResult with extracted text, structure, and locators."""
    with _lock:
        s = _session(session)
        parse_engine = rt().parse
    if engine not in ("wasm", "host"):
        raise Refused(f"engine must be 'wasm' or 'host', got {engine!r}")
    result = parse_engine.parse(s, sha256, parser=parser, engine=engine)
    return result.to_dict()


@mcp.tool()
@_refusing
def parse_library(
    library_path: str,
    parser: str | None = None,
    engine: str = "wasm",
    session: str | None = None,
) -> dict:
    """Parse a file from the library by its library path
    (e.g. documents/pdf/ab/abc123). See parse_file for details."""
    with _lock:
        s = _session(session)
        parse_engine = rt().parse
    if engine not in ("wasm", "host"):
        raise Refused(f"engine must be 'wasm' or 'host', got {engine!r}")
    result = parse_engine.parse_library_path(s, library_path, parser=parser, engine=engine)
    return result.to_dict()


@mcp.tool()
def parse_parsers(session: str | None = None) -> dict:
    """List available document parsers with their supported extensions."""
    with _lock:
        _session(session)
        from .parsers import list_parsers
    return {"parsers": list_parsers()}


# ---------------------------------------------------------------------------- L3: training ground
class TrainingDefineRequest(BaseModel):
    exercise_id: str = Field(description="exercise id, e.g. csv-total-001")
    file_sha256: str = Field(description="SHA-256 of the library file to work on")
    task: str = Field(description="task description, e.g. 'Total the Amount column'")
    ground_truth: str = Field(description="expected answer")
    scoring: str = Field("exact", description="scoring method: exact, contains, fuzzy, numeric")
    threshold: float = Field(0.90, description="pass threshold (0-1)")
    parser: str | None = Field(None, description="parser name (auto-detected if omitted)")


class TrainingAnswerRequest(BaseModel):
    exercise_id: str = Field(description="exercise id")
    answer: str = Field(description="the agent's answer")


class TrainingListRequest(BaseModel):
    pass


class TrainingShowRequest(BaseModel):
    exercise_id: str = Field(description="exercise id")


class TrainingScoresRequest(BaseModel):
    exercise_id: str = Field(description="exercise id")


class TrainingAgentScoresRequest(BaseModel):
    agent: str | None = Field(None, description="agent name (default: acting agent)")


@mcp.tool()
@_refusing
def training_define(
    exercise_id: str,
    file_sha256: str,
    task: str,
    ground_truth: str,
    scoring: str = "exact",
    threshold: float = 0.90,
    parser: str | None = None,
    session: str | None = None,
) -> dict:
    """Define a new training exercise. The exercise references a file already
    in the content-addressed library, a task description, ground truth answer,
    a scoring method (exact/contains/fuzzy/numeric) and a pass threshold.
    Records a `training.define` ledger event."""
    with _lock:
        s = _session(session)
        training_engine = rt().training
    if scoring not in ("exact", "contains", "fuzzy", "numeric"):
        raise Refused(f"scoring must be one of exact/contains/fuzzy/numeric, got {scoring!r}")
    if not (0.0 <= threshold <= 1.0):
        raise Refused("threshold must be between 0 and 1")
    result = training_engine.define_exercise(
        s, exercise_id, file_sha256, task, ground_truth,
        scoring=scoring, threshold=threshold, parser=parser,
    )
    return {
        "exercise_id": result.exercise_id,
        "file_sha256": result.file_sha256,
        "family": result.family,
        "subfolder": result.subfolder,
        "task": result.task,
        "ground_truth": result.ground_truth,
        "scoring": result.scoring,
        "threshold": result.threshold,
        "parser": result.parser,
        "defined_by": result.defined_by,
        "defined_seq": result.defined_seq,
    }


@mcp.tool()
@_refusing
def training_answer(
    exercise_id: str,
    answer: str,
    session: str | None = None,
) -> dict:
    """Submit an answer to a training exercise. The answer is scored against
    the ground truth and a `training.score` ledger event is recorded. If the
    score meets the threshold, the approach is stored as a `procedure` memory.
    Returns the score result."""
    with _lock:
        s = _session(session)
        training_engine = rt().training
    result = training_engine.submit_answer(s, exercise_id, answer)
    return {
        "exercise_id": result.exercise_id,
        "answer": result.answer,
        "score": result.score,
        "passed": result.passed,
        "threshold": result.threshold,
        "scoring": result.scoring,
        "ground_truth": result.ground_truth,
        "detail": result.detail,
    }


@mcp.tool()
def training_list(session: str | None = None) -> dict:
    """List all defined training exercises."""
    with _lock:
        _session(session)
        training_engine = rt().training
    exercises = training_engine.list_exercises()
    return {
        "count": len(exercises),
        "exercises": [
            {
                "exercise_id": e.exercise_id,
                "file_sha256": e.file_sha256,
                "family": e.family,
                "subfolder": e.subfolder,
                "task": e.task,
                "scoring": e.scoring,
                "threshold": e.threshold,
                "parser": e.parser,
                "defined_by": e.defined_by,
                "defined_seq": e.defined_seq,
            }
            for e in exercises
        ],
    }


@mcp.tool()
def training_show(exercise_id: str, session: str | None = None) -> dict:
    """Show one training exercise by id."""
    with _lock:
        _session(session)
        training_engine = rt().training
    e = training_engine.get_exercise(exercise_id)
    if e is None:
        raise Refused(f"no such exercise: {exercise_id}")
    return {
        "exercise_id": e.exercise_id,
        "file_sha256": e.file_sha256,
        "family": e.family,
        "subfolder": e.subfolder,
        "task": e.task,
        "ground_truth": e.ground_truth,
        "scoring": e.scoring,
        "threshold": e.threshold,
        "parser": e.parser,
        "defined_by": e.defined_by,
        "defined_seq": e.defined_seq,
    }


@mcp.tool()
def training_scores(exercise_id: str, session: str | None = None) -> dict:
    """All scores for an exercise, most recent first."""
    with _lock:
        _session(session)
        training_engine = rt().training
    scores = training_engine.scores_for_exercise(exercise_id)
    return {"exercise_id": exercise_id, "scores": scores}


@mcp.tool()
def training_agent_scores(
    agent: str | None = None,
    session: str | None = None,
) -> dict:
    """All scores by an agent, most recent first. Defaults to the acting agent."""
    with _lock:
        s = _session(session)
        training_engine = rt().training
    if agent is None:
        agent = s.agent
    scores = training_engine.scores_by_agent(agent)
    return {"agent": agent, "scores": scores}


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
        self.cancel = threading.Event()  # set at server shutdown: the gate stops and records it
        self.error: str | None = None


_jobs: dict[str, _GateJob] = {}
SHUTDOWN_WAIT_S = 30.0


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
        gate = rt().gate
        gate.check_scorable(changeset_id)  # exists, intact, and never promoted or rolled back
        busy = _gate_running()
        if busy:
            raise Refused(f"the gate is already scoring {busy.cs_id} (started by {busy.agent}); "
                          "one run at a time")
        job = _GateJob(changeset_id, s.agent)

        def run():
            try:
                gate.score(s, changeset_id, cancel=job.cancel)
            except BaseException as exc:  # noqa: BLE001 - reported by changeset_status
                job.error = f"{type(exc).__name__}: {exc}"
            finally:
                job.done.set()
                _maybe_anchor()

        previous = _jobs.get(changeset_id)
        _jobs[changeset_id] = job
        try:
            threading.Thread(target=run, daemon=True, name=f"oasis-gate-{changeset_id}").start()
        except BaseException:
            job.done.set()  # never leave a job that blocks every later score and promote
            if previous is None:
                _jobs.pop(changeset_id, None)
            else:
                _jobs[changeset_id] = previous
            raise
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
            raise Refused(f"the gate is scoring {busy.cs_id}; promoting now would invalidate that run")
        return rt().promoter.promote(_session(session), changeset_id)
    return _call(go)


def _shutdown(wait_s: float = SHUTDOWN_WAIT_S) -> None:
    """Stop running gate jobs (each records its gate.score as interrupted and removes its workdir),
    wait for them up to wait_s, then exit the sessions they were signing with."""
    jobs = [j for j in _jobs.values() if not j.done.is_set()]
    for j in jobs:
        j.cancel.set()
    deadline = time.monotonic() + wait_s
    for j in jobs:
        j.done.wait(max(0.0, deadline - time.monotonic()))
    with _lock:
        for s in list(_sessions.values()):
            try:
                rt().identity.exit(s, {"reason": "mcp server shutdown"})
            except Exception:  # noqa: BLE001
                pass


def main() -> None:
    try:
        mcp.run("stdio")
    finally:
        _shutdown()


if __name__ == "__main__":
    main()

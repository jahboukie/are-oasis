"""`oasis` command line. Every command that acts as an agent signs as that agent."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def _sources(items):
    return [s for s in (items or [])]


def _rt(args):
    from .runtime import Oasis

    return Oasis(home=args.home)


def _session(rt, args):
    agent = args.agent or os.environ.get("OASIS_AGENT")
    if not agent:
        sys.exit("error: --agent NAME (or $OASIS_AGENT) is required: every action is attributed to a named agent")
    sid = args.session or os.environ.get("OASIS_SESSION") or "cli"
    if rt.identity.get(agent) is None:
        return rt.enter(agent, session_id=sid, client="cli")
    return rt.identity.resume(agent, sid)


def cmd_init(args):
    with _rt(args) as rt:
        _print({"home": str(rt.cfg.home), "instance_id": rt.ledger.instance_id, "head_seq": rt.ledger.head().seq})


def cmd_status(args):
    with _rt(args) as rt:
        _print(rt.status())


def cmd_agent(args):
    with _rt(args) as rt:
        if args.agent_cmd == "register":
            _print(rt.identity.register(args.name, args.kind, args.parent, args.model))
        elif args.agent_cmd == "enter":
            _print(rt.enter(args.name, kind=args.kind, parent=args.parent, model=args.model, client="cli").to_dict())
        elif args.agent_cmd == "list":
            _print(rt.identity.list())
        elif args.agent_cmd == "suspend":
            _print(rt.identity.suspend(args.name, args.reason).to_dict())
        elif args.agent_cmd == "reinstate":
            _print(rt.identity.reinstate(args.name, args.reason).to_dict())


def cmd_mem(args):
    with _rt(args) as rt:
        m = rt.memory
        c = args.mem_cmd
        if c == "erase":
            _print(m.erase(args.id, args.reason))
            return
        s = _session(rt, args)
        if c == "remember":
            _print(m.remember(s, args.content, args.kind, args.tag, _sources(args.source), args.entity, args.confidence))
        elif c == "recall":
            _print(m.recall(s, args.query, args.kind, args.tag, args.limit, args.all))
        elif c == "get":
            _print(m.get(s, args.id))
        elif c == "relate":
            _print(m.relate(s, args.subject, args.predicate, args.object, _sources(args.source), args.confidence))
        elif c == "graph":
            _print(m.graph(s, args.entity, args.depth))
        elif c == "supersede":
            _print(m.supersede(s, args.id, args.content, args.reason,
                               sources=_sources(args.source) if args.source else None))
        elif c == "retract":
            _print(m.retract(s, args.id, args.reason))
        elif c == "stats":
            _print(m.stats())


def cmd_audit(args):
    with _rt(args) as rt:
        c = args.audit_cmd
        if c == "verify":
            rep = rt.ledger.verify(check_tsa=not args.no_tsa)
            _print(rep.to_dict())
            sys.exit(0 if rep.ok else 1)
        elif c == "tail":
            for e in rt.ledger.tail(args.n, args.agent, args.action):
                d = e.to_dict()
                if args.brief:
                    d = {k: d[k] for k in ("seq", "ts", "agent", "session_id", "action", "attrs")}
                print(json.dumps(d, ensure_ascii=False, default=str))
        elif c == "replay":
            from .replay import narrate, replay

            if args.narrate:
                for line in narrate(rt.ledger, args.start, args.upto, args.agent):
                    print(line)
                return
            out = replay(rt.ledger, args.upto, live=rt.memory, check_tsa=not args.no_tsa,
                         exec_live=rt.promoter)
            _print(out)
            sys.exit(0 if out["ok"] else 1)
        elif c == "anchor":
            if args.if_due and not rt.anchorer.due():
                _print({"ok": True, "skipped": "not due", "pending": rt.anchorer.pending()})
                return
            res = rt.anchorer.anchor(force=True)
            _print(res.to_dict())
            sys.exit(0 if res.ok else 1)
        elif c == "export":
            from .export import export_bundle

            _print(export_bundle(rt.ledger, args.out))


def cmd_runtime(args):
    with _rt(args) as rt:
        s = _session(rt, args)  # every runtime command is attributed to an agent
        c = args.runtime_cmd
        if c == "fetch":
            _print(rt.runtimes.fetch(s, args.name))
        elif c == "list":
            _print(rt.runtimes.list())
        elif c == "verify":
            _print(rt.runtimes.verify(s, args.name))
        elif c == "install":
            _print(rt.runtimes.install(s, args.archive, args.name))
        elif c == "prune":
            _print(rt.runtimes.prune(s, dry_run=args.dry_run))


def cmd_ingest(args):
    with _rt(args) as rt:
        s = _session(rt, args)
        c = args.ingest_cmd
        if c == "file":
            res = rt.ingest.ingest_file(s, Path(args.path).resolve())
            _print({
                "sha256": res.sha256,
                "size": res.size,
                "family": res.family,
                "subfolder": res.subfolder,
                "library_path": str(res.library_path),
                "is_archive": res.is_archive,
                "extracted_count": len(res.extracted),
            })
        elif c == "dir":
            results = rt.ingest.ingest_directory(s, Path(args.path).resolve(), recursive=args.recursive)
            _print({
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
            })
        elif c == "list":
            files = rt.ingest.list_library(args.family, args.subfolder)
            _print({"count": len(files), "files": files})
        elif c == "get":
            path = rt.ingest.get_file_path(args.sha256)
            if path:
                _print({"sha256": args.sha256, "path": str(path)})
            else:
                _print({"error": "not found"})
                sys.exit(1)


def cmd_parse(args):
    with _rt(args) as rt:
        s = _session(rt, args)
        if args.parse_cmd == "file":
            res = rt.parse.parse(s, args.sha256, parser=args.parser, engine=args.engine)
            _print(res.to_dict())
        elif args.parse_cmd == "library":
            res = rt.parse.parse_library_path(s, args.library_path, parser=args.parser, engine=args.engine)
            _print(res.to_dict())
        elif args.parse_cmd == "parsers":
            _print({"parsers": rt.parse._all_parsers() if hasattr(rt.parse, '_all_parsers') else []})
        elif args.parse_cmd == "list":
            from .parsers import list_parsers
            _print({"parsers": list_parsers()})


def cmd_training(args):
    with _rt(args) as rt:
        s = _session(rt, args)
        t = rt.training
        c = args.training_cmd
        if c == "define":
            res = t.define_exercise(
                s, args.exercise_id, args.file_sha256, args.task, args.ground_truth,
                scoring=args.scoring, threshold=args.threshold, parser=args.parser,
            )
            _print({
                "exercise_id": res.exercise_id,
                "file_sha256": res.file_sha256,
                "family": res.family,
                "subfolder": res.subfolder,
                "task": res.task,
                "scoring": res.scoring,
                "threshold": res.threshold,
                "defined_by": res.defined_by,
                "defined_seq": res.defined_seq,
            })
        elif c == "answer":
            res = t.submit_answer(s, args.exercise_id, args.answer)
            _print({
                "exercise_id": res.exercise_id,
                "score": res.score,
                "passed": res.passed,
                "threshold": res.threshold,
                "scoring": res.scoring,
                "detail": res.detail,
            })
        elif c == "list":
            exs = t.list_exercises()
            _print({
                "count": len(exs),
                "exercises": [
                    {
                        "exercise_id": e.exercise_id,
                        "file_sha256": e.file_sha256,
                        "family": e.family,
                        "subfolder": e.subfolder,
                        "task": e.task,
                        "scoring": e.scoring,
                        "threshold": e.threshold,
                        "defined_by": e.defined_by,
                        "defined_seq": e.defined_seq,
                    }
                    for e in exs
                ],
            })
        elif c == "show":
            e = t.get_exercise(args.exercise_id)
            if e is None:
                _print({"error": f"no such exercise: {args.exercise_id}"})
                sys.exit(1)
            _print({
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
            })
        elif c == "scores":
            scores = t.scores_for_exercise(args.exercise_id)
            _print({"exercise_id": args.exercise_id, "scores": scores})
        elif c == "agent-scores":
            agent = args.agent or s.agent
            scores = t.scores_by_agent(agent)
            _print({"agent": agent, "scores": scores})


def cmd_exec(args):
    from .exec.sandbox import Limits

    with _rt(args) as rt:
        s = _session(rt, args)
        limits = Limits(fuel=args.fuel, timeout_s=args.timeout, memory_bytes=args.memory_mb * 1024 * 1024)
        res = rt.sandbox.run(s, args.work, code=args.code, script=args.script, args=args.args,
                             limits=limits, runtime=args.runtime, purpose=args.purpose)
        _print(res.to_dict())
        sys.exit(0 if res.ok else 2)


def _stage_changes(stage: str | None, deletes: list[str] | None) -> list[dict]:
    """A staging directory mirrors repository paths: every file in it is an add or modify."""
    from pathlib import Path

    changes = []
    if stage:
        root = Path(stage)
        if not root.is_dir():
            sys.exit(f"error: --stage {stage} is not a directory")
        for p in sorted(root.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                changes.append({"path": p.relative_to(root).as_posix(), "content": p.read_bytes()})
    for d in deletes or []:
        changes.append({"path": d.replace("\\", "/"), "content": None})
    return changes


def _interactive_console() -> bool:
    """True only for a real interactive terminal. On Windows, isatty() is also True for the NUL
    device (`< /dev/null`, `< NUL`), so additionally require a console handle."""
    if not sys.stdin.isatty():
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes
        import msvcrt

        mode = ctypes.c_uint32()
        handle = msvcrt.get_osfhandle(sys.stdin.fileno())
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
    except (OSError, ValueError, AttributeError):
        return False


def cmd_change(args):
    with _rt(args) as rt:
        s = _session(rt, args)
        cs = rt.changesets
        c = args.change_cmd
        if c == "submit":
            changes = _stage_changes(args.stage, args.delete)
            if not changes:
                sys.exit("error: nothing to submit: give --stage DIR and/or --delete PATH")
            res = cs.submit(s, changes, args.title, args.description, repo=args.repo, high_risk=args.high_risk)
            _print(res.summary())
        elif c == "show":
            d = cs.get(args.id).to_dict()
            if not args.diff:
                d.pop("diff")
            _print(d)
        elif c == "list":
            _print(cs.list(args.n))
        elif c == "materialize":
            _print(cs.materialize(s, args.id, args.dest))
        elif c == "score":
            res = rt.gate.score(s, args.id, keep=args.keep, fresh_baseline=args.fresh_baseline,
                                timeout_s=args.timeout)
            d = res.to_dict()
            if not args.verbose:
                d["detail"] = {k: v for k, v in d["detail"].items() if k not in ("results", "change_output_tail")}
            _print(d)
            sys.exit(0 if res.accepted else 3)
        elif c == "status":
            summary = cs.get(args.id).summary()
            _print({**summary, **rt.promoter.status(args.id)})
        elif c == "promote":
            res = rt.promoter.promote(s, args.id)
            _print(res)
            sys.exit(0 if res["state"] == "promoted" else 4)
        elif c == "approve":
            # L6 stub for human oversight: only from an interactive terminal, typed confirmation.
            if not _interactive_console():
                sys.exit("error: approval needs a person at an interactive terminal")
            summary = cs.get(args.id).summary()
            _print({**summary, **rt.promoter.status(args.id)})
            try:
                typed = input(f"Approving as {s.agent}. Type the changeset id to approve it: ").strip()
            except EOFError:
                sys.exit("error: no confirmation typed; nothing approved")
            if typed != args.id:
                sys.exit("error: confirmation did not match; nothing approved")
            _print(rt.promoter.approve(s, args.id, args.reason))
        elif c == "rollback":
            _print(rt.promoter.rollback(s, args.id, args.reason))
        elif c == "recover":
            _print(rt.promoter.recover(s))


def cmd_hook(args):
    from .hooks import main as hook_main

    sys.exit(hook_main(args.event, args.agent, args.home))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="oasis", description="OASIS agent runtime environment")
    p.add_argument("--home", help="OASIS_HOME directory (default: $OASIS_HOME or nearest .oasis)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def agent_opts(sp):
        sp.add_argument("--agent", help="acting agent's name (or $OASIS_AGENT)")
        sp.add_argument("--session", help="session id (or $OASIS_SESSION; default 'cli')")

    sp = sub.add_parser("init", help="create (or open) an OASIS instance")
    sp.set_defaults(fn=cmd_init)
    sp = sub.add_parser("status", help="instance summary")
    sp.set_defaults(fn=cmd_status)

    ag = sub.add_parser("agent", help="identities").add_subparsers(dest="agent_cmd", required=True)
    for name in ("register", "enter"):
        sp = ag.add_parser(name)
        sp.add_argument("name")
        sp.add_argument("--kind", default="agent", choices=["agent", "subagent"])
        sp.add_argument("--parent")
        sp.add_argument("--model")
        sp.set_defaults(fn=cmd_agent)
    ag.add_parser("list").set_defaults(fn=cmd_agent)
    for name in ("suspend", "reinstate"):
        sp = ag.add_parser(name)
        sp.add_argument("name")
        sp.add_argument("--reason", required=True)
        sp.set_defaults(fn=cmd_agent)

    mem = sub.add_parser("mem", help="memory engine").add_subparsers(dest="mem_cmd", required=True)
    sp = mem.add_parser("remember")
    sp.add_argument("content")
    sp.add_argument("--kind", default="fact")
    sp.add_argument("--tag", action="append", default=[])
    sp.add_argument("--source", action="append", help="uri[#locator]; repeatable")
    sp.add_argument("--entity", action="append", help="name[:type]; repeatable")
    sp.add_argument("--confidence", type=float, default=1.0)
    sp = mem.add_parser("recall")
    sp.add_argument("query")
    sp.add_argument("--kind", action="append")
    sp.add_argument("--tag", action="append")
    sp.add_argument("--limit", type=int, default=10)
    sp.add_argument("--all", action="store_true", help="include superseded/retracted")
    sp = mem.add_parser("get")
    sp.add_argument("id")
    sp = mem.add_parser("relate")
    sp.add_argument("subject")
    sp.add_argument("predicate")
    sp.add_argument("object")
    sp.add_argument("--source", action="append")
    sp.add_argument("--confidence", type=float, default=1.0)
    sp = mem.add_parser("graph")
    sp.add_argument("entity")
    sp.add_argument("--depth", type=int, default=1)
    sp = mem.add_parser("supersede")
    sp.add_argument("id")
    sp.add_argument("content")
    sp.add_argument("--reason", required=True)
    sp.add_argument("--source", action="append")
    sp = mem.add_parser("retract")
    sp.add_argument("id")
    sp.add_argument("--reason", required=True)
    mem.add_parser("stats")
    sp = mem.add_parser("erase", help="GDPR erasure (operator)")
    sp.add_argument("id")
    sp.add_argument("--reason", required=True)
    for sp in mem.choices.values():
        if sp.prog.split()[-1] not in ("erase", "stats"):
            agent_opts(sp)
        sp.set_defaults(fn=cmd_mem)

    au = sub.add_parser("audit", help="ledger verification and export").add_subparsers(dest="audit_cmd", required=True)
    sp = au.add_parser("verify")
    sp.add_argument("--no-tsa", action="store_true")
    sp = au.add_parser("tail")
    sp.add_argument("-n", type=int, default=20)
    sp.add_argument("--agent")
    sp.add_argument("--action", help="e.g. memory.* or tool.use")
    sp.add_argument("--brief", action="store_true")
    sp = au.add_parser("replay")
    sp.add_argument("--upto", type=int)
    sp.add_argument("--start", type=int, default=0)
    sp.add_argument("--agent")
    sp.add_argument("--narrate", action="store_true", help="print a human-readable timeline")
    sp.add_argument("--no-tsa", action="store_true")
    sp = au.add_parser("anchor")
    sp.add_argument("--if-due", action="store_true")
    sp = au.add_parser("export")
    sp.add_argument("out")
    for sp in au.choices.values():
        sp.set_defaults(fn=cmd_audit)

    from .exec.runtimes import DEFAULT_RUNTIME

    ru = sub.add_parser("runtime", help="sandbox runtimes (pinned CPython WASI builds)").add_subparsers(
        dest="runtime_cmd", required=True)
    for name in ("fetch", "install", "list", "verify"):
        sp = ru.add_parser(name)
        sp.add_argument("--name", default=DEFAULT_RUNTIME)
        if name == "install":
            sp.add_argument("--archive", help="local archive (default: download into the cache)")
        agent_opts(sp)
        sp.set_defaults(fn=cmd_runtime)
    sp = ru.add_parser("prune", help="delete quarantined (.q-*) and abandoned temp (.t-*) runtime trees; audited")
    sp.add_argument("--dry-run", action="store_true", help="only list what would be removed")
    agent_opts(sp)
    sp.set_defaults(fn=cmd_runtime)

    ig = sub.add_parser("ingest", help="file ingestion and library (L3)").add_subparsers(
        dest="ingest_cmd", required=True)
    sp = ig.add_parser("file", help="ingest a single file")
    sp.add_argument("path", help="path to the file")
    sp = ig.add_parser("dir", help="ingest all files in a directory")
    sp.add_argument("path", help="path to the directory")
    sp.add_argument("--recursive", action="store_true", default=True, help="recurse into subdirectories")
    sp.add_argument("--no-recursive", dest="recursive", action="store_false", help="do not recurse")
    sp = ig.add_parser("list", help="list files in the library")
    sp.add_argument("--family", help="filter by family (e.g. documents, spreadsheets)")
    sp.add_argument("--subfolder", help="filter by subfolder (e.g. pdf, csv)")
    sp = ig.add_parser("get", help="get the absolute path to a file by its SHA-256")
    sp.add_argument("sha256", help="SHA-256 hash of the file")
    for sp in ig.choices.values():
        agent_opts(sp)
    ig.choices["list"].set_defaults(fn=cmd_ingest)
    ig.choices["get"].set_defaults(fn=cmd_ingest)
    ig.choices["file"].set_defaults(fn=cmd_ingest)
    ig.choices["dir"].set_defaults(fn=cmd_ingest)

    pa = sub.add_parser("parse", help="document parsing (L3): run parsers in sandbox or host").add_subparsers(
        dest="parse_cmd", required=True)
    sp = pa.add_parser("file", help="parse a file from the library by its SHA-256")
    sp.add_argument("sha256", help="SHA-256 hash of the file")
    sp.add_argument("--parser", help="parser name (e.g. csv, pdf, docx, xlsx, eml); auto-detected if omitted")
    sp.add_argument("--engine", default="wasm", choices=["wasm", "host"], help="execution engine")
    sp = pa.add_parser("library", help="parse a file by its library path")
    sp.add_argument("library_path", help="library path, e.g. documents/pdf/ab/abc123")
    sp.add_argument("--parser", help="parser name (auto-detected if omitted)")
    sp.add_argument("--engine", default="wasm", choices=["wasm", "host"], help="execution engine")
    sp = pa.add_parser("list", help="list available parsers")
    sp = pa.add_parser("parsers", help="alias for list")
    for sp in pa.choices.values():
        agent_opts(sp)
    pa.choices["file"].set_defaults(fn=cmd_parse)
    pa.choices["library"].set_defaults(fn=cmd_parse)
    pa.choices["list"].set_defaults(fn=cmd_parse)
    pa.choices["parsers"].set_defaults(fn=cmd_parse)

    tr = sub.add_parser("training", help="training ground (L3): graded exercises with ground truth").add_subparsers(
        dest="training_cmd", required=True)
    sp = tr.add_parser("define", help="define a new training exercise")
    sp.add_argument("exercise_id", help="exercise id, e.g. csv-total-001")
    sp.add_argument("file_sha256", help="SHA-256 of the library file to work on")
    sp.add_argument("task", help="task description, e.g. 'Total the Amount column'")
    sp.add_argument("ground_truth", help="expected answer")
    sp.add_argument("--scoring", default="exact", choices=["exact", "contains", "fuzzy", "numeric"],
                    help="scoring method")
    sp.add_argument("--threshold", type=float, default=0.90, help="pass threshold (0-1)")
    sp.add_argument("--parser", help="parser name (auto-detected if omitted)")
    sp = tr.add_parser("answer", help="submit an answer to an exercise")
    sp.add_argument("exercise_id", help="exercise id")
    sp.add_argument("answer", help="the agent's answer")
    sp = tr.add_parser("list", help="list all defined exercises")
    sp = tr.add_parser("show", help="show one exercise")
    sp.add_argument("exercise_id")
    sp = tr.add_parser("scores", help="all scores for an exercise")
    sp.add_argument("exercise_id")
    sp = tr.add_parser("agent-scores", help="all scores by an agent")
    sp.add_argument("--agent", help="agent name (default: acting agent)")
    sp.set_defaults(fn=cmd_training)
    # agent_opts is NOT applied to agent-scores: it already has its own --agent
    for sp in tr.choices.values():
        if sp.prog.split()[-1] == "agent-scores":
            continue  # already has its own --agent
        agent_opts(sp)
    tr.choices["define"].set_defaults(fn=cmd_training)
    tr.choices["answer"].set_defaults(fn=cmd_training)
    tr.choices["list"].set_defaults(fn=cmd_training)
    tr.choices["show"].set_defaults(fn=cmd_training)
    tr.choices["scores"].set_defaults(fn=cmd_training)
    tr.choices["agent-scores"].set_defaults(fn=cmd_training)

    ex = sub.add_parser("exec", help="sandboxed execution (L2)").add_subparsers(dest="exec_cmd", required=True)
    sp = ex.add_parser("run", help="run Python in the WASM sandbox; every run is audited")
    sp.add_argument("--work", required=True, help="host directory mounted read-write at /work")
    g = sp.add_mutually_exclusive_group(required=True)
    g.add_argument("-c", "--code", help="program text (python -c)")
    g.add_argument("--script", help="script path relative to --work")
    sp.add_argument("args", nargs="*", help="arguments passed to the program")
    sp.add_argument("--fuel", type=int, default=2_000_000_000)
    sp.add_argument("--timeout", type=float, default=10.0, help="wall-clock seconds")
    sp.add_argument("--memory-mb", type=int, default=256)
    sp.add_argument("--runtime", default=DEFAULT_RUNTIME)
    sp.add_argument("--purpose", help="why this run is happening (recorded)")
    agent_opts(sp)
    sp.set_defaults(fn=cmd_exec)

    ch = sub.add_parser("change", help="changesets (L2): propose, inspect and test-build changes").add_subparsers(
        dest="change_cmd", required=True)
    sp = ch.add_parser("submit", help="propose changes; nothing in the repository is modified")
    sp.add_argument("--title", required=True)
    sp.add_argument("--description")
    sp.add_argument("--stage", help="directory mirroring repo paths; each file in it is an add or modify")
    sp.add_argument("--delete", action="append", help="repo path to delete; repeatable")
    sp.add_argument("--repo", help="repository root (default: the folder holding OASIS_HOME)")
    sp.add_argument("--high-risk", action="store_true", help="ask for human approval regardless of rules")
    sp = ch.add_parser("show")
    sp.add_argument("id")
    sp.add_argument("--diff", action="store_true", help="include the unified diff")
    sp = ch.add_parser("list")
    sp.add_argument("-n", type=int, default=50)
    sp = ch.add_parser("materialize", help="build repository snapshot + changes in a new directory")
    sp.add_argument("id")
    sp.add_argument("dest")
    sp = ch.add_parser("score", help="run the 90 %% gate on a changeset (exit 0 accepted, 3 rejected)")
    sp.add_argument("id")
    sp.add_argument("--timeout", type=float, help="seconds per test run (default: gate.toml)")
    sp.add_argument("--fresh-baseline", action="store_true", help="re-run the base suite even if cached")
    sp.add_argument("--keep", action="store_true", help="keep the temporary trees for inspection")
    sp.add_argument("--verbose", action="store_true", help="include per-test results and output tail")
    sp = ch.add_parser("status", help="changeset summary, lifecycle state and latest gate verdict")
    sp.add_argument("id")
    sp = ch.add_parser("promote", help="apply a gate-accepted changeset to the real files (exit 4 if parked)")
    sp.add_argument("id")
    sp = ch.add_parser("approve", help="human approval of a high-risk changeset (interactive terminal only)")
    sp.add_argument("id")
    sp.add_argument("--reason", required=True)
    sp = ch.add_parser("rollback", help="restore the files a promotion replaced")
    sp.add_argument("id")
    sp.add_argument("--reason", required=True)
    sp = ch.add_parser("recover", help="undo an interrupted promotion and release the lock")
    sp.set_defaults(id=None)
    for sp in ch.choices.values():
        agent_opts(sp)
        sp.set_defaults(fn=cmd_change)

    sp = sub.add_parser("hook", help="Claude Code hook entry point (reads hook JSON on stdin)")
    sp.add_argument("event", choices=["session-start", "prompt", "post-tool", "session-end"])
    sp.add_argument("--agent", required=True)
    sp.set_defaults(fn=cmd_hook)
    return p


def main(argv=None) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        args.fn(args)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

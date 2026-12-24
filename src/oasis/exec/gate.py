"""The 90 % gate (L2): test a changeset against the repository it targets, then accept or reject.

How a changeset is scored (decisions m_72691ac1826e466f, m_508b5da6a59f4fa6, m_311a7c83d9094309):
  1. Snapshot the REAL repository into a base tree (overlay.materialize with no changes), and
     build the change tree from that same base tree plus the changeset, so both runs see
     identical unchanged files.
  2. Run the baseline suites (gate.toml [baseline].suites) on the base tree, and again on the
     change tree. The base run is cached in the ledger (`gate.baseline`) by the base tree's
     digest, so later changesets against the same code reuse it.
  3. Score = passed / required, where required = every test collected in the change run except
     tests that were also skipped in the base run (environmental skips). A test the change
     skips, or a skipped agent-written test, counts as not passed. Compared exactly
     (fractions), so 0.89 is below a 0.90 threshold and 0.90 meets it.
  4. Hard gates reject regardless of score:
       baseline_regression  a test that passed on base does not pass with the change (failed,
                            error, skipped or missing), unless it lives in a file the changeset
                            itself modifies or deletes (that is high-risk anyway)
       timeout / runner_error   a run exceeded its limit or produced no results
       wrong_code           the configured package was not imported from the tree under test
       repo_modified        the real repository changed while the gate ran
       stale_base           the changeset no longer applies to the repository
       no_tests             nothing was collected
       interrupted          the run was stopped (Ctrl-C, or `cancel` set, e.g. by a shutting-down
                            MCP server); gate.score is still recorded and the error re-raised
  5. Verdict: accepted (score >= threshold and no hard failure) or rejected. Risk is carried
     through; promotion sends accepted high-risk changesets to human approval.

A changeset that was promoted or rolled back is not scored again (GateError): a fresh gate.score
would replace its lifecycle state, letting a rolled-back changeset be promoted a second time or
stranding a promoted one so it can no longer be rolled back.

Audit: `gate.start` before anything runs and `gate.score` after (also on errors), signed by the
agent that asked for the score. attrs: changeset_id, runner, verdict, score, counts, hard failure
codes, risk. Payload: per-test outcomes, regressions, runner output tails.

The host runner is NOT isolation: it runs the repository's tests as a normal subprocess with a
clean environment and a timeout. Untrusted code belongs in the WASM sandbox (sandbox.py).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Protocol

from ..canonical import canonical, sha256_hex
from ..identity import Session
from ..ledger import Ledger
from . import overlay
from .changeset import Changeset, ChangesetError, Changesets, load_rules

OUTCOMES = ("passed", "failed", "error", "skipped")
_KEEP_ENV = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "USERPROFILE",
             "HOMEDRIVE", "HOMEPATH", "HOME", "LOCALAPPDATA", "APPDATA", "NUMBER_OF_PROCESSORS",
             "PROCESSOR_ARCHITECTURE", "LANG", "LC_ALL")
TAIL = 4000
CANCEL_POLL_S = 0.5


class GateError(Exception):
    pass


class GateCancelled(Exception):
    """The run was cancelled through its `cancel` event (the runner's subprocess is killed)."""


# ---------------------------------------------------------------------------- runners
@dataclass
class RunReport:
    results: dict[str, str]            # test id -> passed | failed | error | skipped
    returncode: int | None
    duration_ms: int
    timed_out: bool = False
    import_ok: bool = True
    import_detail: str | None = None
    output_tail: str = ""


class Runner(Protocol):
    """Gate.score passes `cancel=` only when it was given one; a runner that supports it raises
    GateCancelled soon after the event is set."""
    name: str

    def run(self, tree: Path, suites: list[str], package: str | None, workdir: Path,
            timeout_s: float, *, cancel: threading.Event | None = None) -> RunReport: ...


def _communicate(cmd: list[str], cwd: Path, env: dict, timeout_s: float,
                 cancel: threading.Event | None) -> tuple[int | None, str, str, bool]:
    """Run cmd to completion: (returncode or None, stdout, stderr, timed_out). The child is
    killed on timeout, on cancel (GateCancelled) and on any exception here, e.g. Ctrl-C."""
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    deadline = time.monotonic() + timeout_s
    try:
        while True:
            left = max(0.0, deadline - time.monotonic())
            try:
                out, err = proc.communicate(timeout=left if cancel is None else min(left, CANCEL_POLL_S))
                return proc.returncode, out or "", err or "", False
            except subprocess.TimeoutExpired:
                if cancel is not None and cancel.is_set():
                    raise GateCancelled("the gate run was cancelled") from None
                if time.monotonic() >= deadline:
                    proc.kill()
                    out, err = proc.communicate()
                    return None, out or "", err or "", True
    except BaseException:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        raise


def parse_junit(path: Path) -> dict[str, str]:
    results: dict[str, str] = {}
    root = ET.parse(path).getroot()
    for tc in root.iter("testcase"):
        cls, name = tc.get("classname", ""), tc.get("name", "")
        tid = f"{cls}::{name}" if cls else name
        outcome = "passed"
        for child in tc:
            if child.tag in ("failure", "error", "skipped"):
                outcome = {"failure": "failed"}.get(child.tag, child.tag)
                break
        # a test that fails and then errors in teardown appears twice: keep the worst
        if results.get(tid) in ("failed", "error") and outcome == "passed":
            continue
        results[tid] = outcome
    return results


class HostRunner:
    """pytest in a subprocess of this interpreter, on the given tree. Not isolation."""

    name = "host"

    def __init__(self, python: str | None = None):
        self.python = python or sys.executable

    def _env(self, tree: Path, workdir: Path) -> dict:
        env = {k: os.environ[k] for k in _KEEP_ENV if k in os.environ}
        src = tree / "src"
        tmp = workdir / "tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        from .runtimes import cache_dir

        env.update({
            "PYTHONPATH": str(src if src.is_dir() else tree),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PYTHONIOENCODING": "utf-8",
            "OASIS_HOME": str(workdir / "home"),
            "OASIS_CACHE": str(cache_dir()),
            "TEMP": str(tmp), "TMP": str(tmp), "TMPDIR": str(tmp),
        })
        return env

    def _import_check(self, tree: Path, package: str, env: dict,
                      cancel: threading.Event | None = None) -> tuple[bool, str]:
        code = f"import {package}, os; print(os.path.abspath({package}.__file__))"
        rc, stdout, stderr, timed_out = _communicate([self.python, "-c", code], tree, env, 120, cancel)
        if timed_out:
            return False, "import check timed out"
        where = stdout.strip()
        if rc != 0 or not where:
            return False, (stderr or stdout)[-TAIL:]
        ok = Path(where).resolve().is_relative_to(tree.resolve())
        return ok, where

    def run(self, tree: Path, suites: list[str], package: str | None, workdir: Path,
            timeout_s: float, *, cancel: threading.Event | None = None) -> RunReport:
        tree, workdir = Path(tree), Path(workdir)
        env = self._env(tree, workdir)
        t0 = time.perf_counter()
        if package:
            ok, detail = self._import_check(tree, package, env, cancel)
            if not ok:
                return RunReport({}, None, int((time.perf_counter() - t0) * 1000), import_ok=False,
                                 import_detail=detail)
        junit = workdir / f"junit-{uuid.uuid4().hex[:8]}.xml"
        cmd = [self.python, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--junitxml", str(junit),
               "--basetemp", str(workdir / "pt"), *suites]
        rc, stdout, stderr, timed_out = _communicate(cmd, tree, env, timeout_s, cancel)
        out = stdout + stderr
        results = parse_junit(junit) if junit.is_file() else {}
        return RunReport(results, rc, int((time.perf_counter() - t0) * 1000), timed_out,
                         output_tail=out[-TAIL:])


# ---------------------------------------------------------------------------- scoring
@dataclass
class GateResult:
    changeset_id: str
    verdict: str                      # accepted | rejected
    score: float
    passed: int
    required: int
    threshold: float
    hard_failures: list[str]
    risk: str
    runner: str
    regressions: list[str] = field(default_factory=list)
    removed_by_change: list[str] = field(default_factory=list)
    not_passed: list[str] = field(default_factory=list)
    baseline_seq: int | None = None
    baseline_cached: bool = False
    duration_ms: int = 0
    start_seq: int | None = None
    end_seq: int | None = None
    detail: dict = field(default_factory=dict)

    @property
    def accepted(self) -> bool:
        return self.verdict == "accepted"

    def to_dict(self) -> dict:
        return asdict(self)


def _module_file(test_id: str) -> str:
    """'tests.test_x::test_y[1]' -> 'tests/test_x.py' (junit classname is the dotted module,
    possibly followed by a class name; good enough to match changeset paths)."""
    cls = test_id.split("::", 1)[0]
    return cls.replace(".", "/") + ".py"


def compute_score(base: dict[str, str], change: dict[str, str], threshold: float,
                  touched_tests: set[str]) -> dict:
    """Pure scoring: see the module docstring."""
    env_skips = {t for t, o in base.items() if o == "skipped"}
    required = [t for t in change if not (change[t] == "skipped" and t in env_skips)]
    passed = [t for t in required if change[t] == "passed"]
    not_passed = sorted(t for t in required if change[t] != "passed")

    def touched(t: str) -> bool:
        mf = _module_file(t)
        return any(mf == p or mf.startswith(p.rsplit(".py", 1)[0] + "/") for p in touched_tests)

    regressions, removed = [], []
    for t, o in base.items():
        if o != "passed" or change.get(t) == "passed":
            continue
        (removed if touched(t) else regressions).append(t)
    n, d = len(passed), len(required)
    meets = d > 0 and Fraction(n, d) >= Fraction(str(threshold))
    return {"passed": n, "required": d, "score": (n / d) if d else 0.0, "meets_threshold": meets,
            "not_passed": not_passed, "regressions": sorted(regressions), "removed_by_change": sorted(removed)}


def tree_digest(tree: Path) -> str:
    files = {}
    for dirpath, _dirs, filenames in os.walk(tree):
        for fn in filenames:
            p = Path(dirpath, fn)
            files[p.relative_to(tree).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return sha256_hex(canonical(files))


def repo_digest(repo: Path) -> str:
    files = {r: hashlib.sha256((Path(repo) / r).read_bytes()).hexdigest()
             for r in overlay.repo_files(repo) if (Path(repo) / r).is_file()}
    return sha256_hex(canonical(files))


class Gate:
    def __init__(self, ledger: Ledger, changesets: Changesets, runner: Runner | None = None):
        self.ledger = ledger
        self.changesets = changesets
        self.runner = runner or HostRunner()

    def check_scorable(self, cs_id: str) -> Changeset:
        """The changeset exists, is intact, and was never promoted or rolled back."""
        cs = self.changesets.get(cs_id)
        if self.ledger.find("change.rollback", changeset_id=cs_id):
            raise GateError(f"{cs_id} was rolled back; submit a new changeset instead")
        if self.ledger.find("change.promote", changeset_id=cs_id):
            raise GateError(f"{cs_id} is already promoted; submit a new changeset for further changes")
        return cs

    def _run(self, tree: Path, suites: list[str], package: str | None, workdir: Path, timeout_s: float,
             cancel: threading.Event | None) -> RunReport:
        if cancel is None:
            return self.runner.run(tree, suites, package, workdir, timeout_s)
        if cancel.is_set():
            raise GateCancelled("the gate run was cancelled")
        return self.runner.run(tree, suites, package, workdir, timeout_s, cancel=cancel)

    def _baseline(self, session: Session, digest: str, suites: list[str], base_tree: Path,
                  package: str | None, workdir: Path, timeout_s: float, fresh: bool,
                  cancel: threading.Event | None = None) -> tuple[dict, int, bool, RunReport | None]:
        key = sha256_hex(canonical({"tree": digest, "suites": suites, "runner": self.runner.name,
                                    "package": package}))
        if not fresh:
            for e in reversed(self.ledger.find("gate.baseline", baseline_key=key)):
                p = self.ledger.payload(e)
                if p is not None and e.attrs.get("usable"):
                    return p["results"], e.seq, True, None
        rep = self._run(base_tree, suites, package, workdir / "base-run", timeout_s, cancel)
        usable = bool(rep.results) and not rep.timed_out and rep.import_ok
        e = self.ledger.append(
            session.signer, "gate.baseline",
            payload={"results": rep.results, "output_tail": rep.output_tail, "import_detail": rep.import_detail},
            attrs={"baseline_key": key, "runner": self.runner.name, "tests": len(rep.results),
                   "passed": sum(1 for o in rep.results.values() if o == "passed"),
                   "timed_out": rep.timed_out, "import_ok": rep.import_ok, "usable": usable,
                   "duration_ms": rep.duration_ms},
            session_id=session.session_id,
        )
        return rep.results, e.seq, False, rep

    def score(self, session: Session, cs_id: str, keep: bool = False, fresh_baseline: bool = False,
              timeout_s: float | None = None, cancel: threading.Event | None = None) -> GateResult:
        """Score a changeset (see the module docstring). Setting `cancel` stops the run: the runner's
        subprocess is killed, gate.score is recorded as `interrupted`, and GateCancelled is raised."""
        cs: Changeset = self.check_scorable(cs_id)
        repo = Path(cs.repo)
        rules, rules_source = load_rules(repo)
        suites = list(rules["baseline"]["suites"])
        package = rules["runner"]["package"]
        timeout = float(timeout_s or rules["runner"]["timeout_s"])
        threshold = float(rules["threshold"])

        start = self.ledger.append(
            session.signer, "gate.start",
            attrs={"changeset_id": cs_id, "runner": self.runner.name, "threshold": threshold,
                   "suites": suites, "rules_source": rules_source, "timeout_s": timeout},
            session_id=session.session_id,
        )
        workdir = Path(tempfile.mkdtemp(prefix="oasis-gate-"))
        t0 = time.perf_counter()
        hard: list[str] = []
        detail: dict = {"workdir": str(workdir)}
        sc = {"passed": 0, "required": 0, "score": 0.0, "meets_threshold": False, "not_passed": [],
              "regressions": [], "removed_by_change": []}
        base_seq, cached = None, False
        interrupted: BaseException | None = None
        try:
            before = repo_digest(repo)
            base_tree, change_tree = workdir / "base", workdir / "change"
            overlay.materialize(repo, {"changeset_id": "base", "changes": []}, self.changesets.overlays_root,
                                base_tree)
            digest = tree_digest(base_tree)
            detail["base_digest"] = digest
            try:
                overlay.materialize(base_tree, {"changeset_id": cs.id, "changes": cs.changes},
                                    self.changesets.overlays_root, change_tree)
            except overlay.OverlayError as exc:
                hard.append("stale_base")
                detail["stale_base"] = str(exc)
            if not hard:
                base_results, base_seq, cached, base_rep = self._baseline(
                    session, digest, suites, base_tree, package, workdir, timeout, fresh_baseline, cancel)
                if base_rep is not None and not base_rep.import_ok:
                    hard.append("wrong_code")
                    detail["base_import"] = base_rep.import_detail
                rep = self._run(change_tree, suites, package, workdir / "change-run", timeout, cancel)
                detail["change_output_tail"] = rep.output_tail
                if not rep.import_ok:
                    hard.append("wrong_code")
                    detail["change_import"] = rep.import_detail
                if rep.timed_out:
                    hard.append("timeout")
                elif rep.import_ok and not rep.results:
                    hard.append("runner_error" if rep.returncode not in (5,) else "no_tests")
                touched = {c["path"] for c in cs.changes if c["op"] in ("modify", "delete")}
                sc = compute_score(base_results, rep.results, threshold, touched)
                detail["results"] = rep.results
                if sc["regressions"]:
                    hard.append("baseline_regression")
                if sc["required"] == 0 and "no_tests" not in hard and not rep.timed_out and rep.import_ok:
                    hard.append("no_tests")
            if repo_digest(repo) != before:
                hard.append("repo_modified")
        except GateCancelled as exc:
            hard.append("interrupted")
            detail["error"] = "cancelled"
            interrupted = exc
        except ChangesetError as exc:
            hard.append("stale_base")
            detail["error"] = str(exc)
        except Exception as exc:  # noqa: BLE001 - recorded, then the verdict is a rejection
            hard.append("runner_error")
            detail["error"] = f"{type(exc).__name__}: {exc}"
        except BaseException as exc:  # Ctrl-C etc.: still close gate.start, then re-raise below
            hard.append("interrupted")
            detail["error"] = type(exc).__name__
            interrupted = exc
        finally:
            if not keep:
                shutil.rmtree(workdir, ignore_errors=True)

        hard = sorted(set(hard))
        verdict = "accepted" if (sc["meets_threshold"] and not hard) else "rejected"
        res = GateResult(
            changeset_id=cs_id, verdict=verdict, score=sc["score"], passed=sc["passed"],
            required=sc["required"], threshold=threshold, hard_failures=hard, risk=cs.risk,
            runner=self.runner.name, regressions=sc["regressions"], removed_by_change=sc["removed_by_change"],
            not_passed=sc["not_passed"], baseline_seq=base_seq, baseline_cached=cached,
            duration_ms=int((time.perf_counter() - t0) * 1000), start_seq=start.seq, detail=detail,
        )
        end = self.ledger.append(
            session.signer, "gate.score",
            payload={"not_passed": res.not_passed, "regressions": res.regressions,
                     "removed_by_change": res.removed_by_change, "detail": detail},
            attrs={"changeset_id": cs_id, "start_seq": start.seq, "runner": res.runner, "verdict": verdict,
                   "score": round(res.score, 6), "passed": res.passed, "required": res.required,
                   "threshold": threshold, "hard_failures": hard, "risk": cs.risk,
                   "baseline_seq": base_seq, "baseline_cached": cached, "duration_ms": res.duration_ms},
            session_id=session.session_id,
        )
        res.end_seq = end.seq
        if interrupted is not None:
            raise interrupted
        return res

    def latest(self, cs_id: str) -> dict | None:
        found = self.ledger.find("gate.score", changeset_id=cs_id)
        if not found:
            return None
        e = found[-1]
        return {"seq": e.seq, "ts": e.ts, "agent": e.agent, **e.attrs}

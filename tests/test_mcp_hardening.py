"""Hardening of the L2 MCP tools (review of commit 8e87519): bounded sandbox read-back, seed
clashes, fuel=0, refusal classification, host error detail, the gate lifecycle guard, gate
cancellation at server shutdown, and a failed gate-thread start."""

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from mcp.server.mcpserver.exceptions import ToolError

from oasis import mcp_server as ms
from oasis.exec.changeset import Changesets
from oasis.exec.gate import Gate, GateCancelled, GateError, HostRunner, RunReport
from oasis.exec.paths import PathError
from oasis.exec.promote import PromotionError, Promoter
from oasis.exec.sandbox import Limits, RunResult, SandboxError

TOML = """threshold = 0.90
[baseline]
suites = ["tests"]
[high_risk]
modify_existing = ["tests/**"]
any_change = ["gate.toml"]
"""


class FakeRunner:
    name = "fake"

    def run(self, tree, suites, package, workdir, timeout_s, *, cancel=None):
        return RunReport(json.loads((Path(tree) / "results.json").read_text()), 0, 1)


class BlockingRunner(FakeRunner):
    """Blocks until cancelled, like a long pytest run."""

    def __init__(self):
        self.started = threading.Event()

    def run(self, tree, suites, package, workdir, timeout_s, *, cancel=None):
        self.started.set()
        assert cancel is not None and cancel.wait(60), "never cancelled"
        raise GateCancelled("the gate run was cancelled")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    for rel, text in {"gate.toml": TOML, "src/app.py": "X = 1\n", "tests/test_base.py": "# baseline\n",
                      "results.json": json.dumps({f"tests.test_base::t{i}": "passed" for i in range(10)})}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, newline="\n")
    return root


@pytest.fixture
def server(monkeypatch, agent):
    """The MCP server's module state, pointed at the test runtime; returns a setter for the gate."""
    monkeypatch.setattr(ms, "_sessions", {agent.session_id: agent})
    monkeypatch.setattr(ms, "_jobs", {})
    monkeypatch.setattr(ms, "_maybe_anchor", lambda: None)

    def use(rt, gate):
        monkeypatch.setattr(ms, "_rt", SimpleNamespace(gate=gate, identity=rt.identity, ledger=rt.ledger))
    return use


# ---------------------------------------------------------------- gate lifecycle guard
def test_promoted_or_rolled_back_changesets_are_not_rescored(rt, agent, repo, server):
    cs = Changesets(rt.ledger, default_repo=repo)
    gate = Gate(rt.ledger, cs, FakeRunner())
    P = Promoter(rt.ledger, cs, gate)
    c = cs.submit(agent, [{"path": "src/app.py", "content": "X = 2\n"}], title="t")
    assert gate.score(agent, c.id).verdict == "accepted"
    P.promote(agent, c.id)

    with pytest.raises(GateError, match="already promoted"):
        gate.score(agent, c.id)
    assert P.status(c.id)["state"] == "promoted"  # so it can still be rolled back
    P.rollback(agent, c.id, "undo")

    with pytest.raises(GateError, match="rolled back"):
        gate.score(agent, c.id)
    server(rt, gate)
    with pytest.raises(ToolError, match="rolled back"):
        ms.changeset_score(c.id)
    assert ms._jobs == {}
    with pytest.raises(PromotionError, match="rolled back"):
        P.promote(agent, c.id)
    assert P.status(c.id)["state"] == "rolled_back"
    assert len(rt.ledger.find("gate.score", changeset_id=c.id)) == 1
    assert not rt.ledger.find("gate.start", changeset_id=c.id)[1:]


# ---------------------------------------------------------------- gate cancellation
def test_cancelled_gate_run_is_closed_out(rt, agent, repo):
    cs = Changesets(rt.ledger, default_repo=repo)
    runner = BlockingRunner()
    gate = Gate(rt.ledger, cs, runner)
    c = cs.submit(agent, [{"path": "src/app.py", "content": "X = 2\n"}], title="t")
    cancel = threading.Event()
    threading.Thread(target=lambda: runner.started.wait(30) and cancel.set(), daemon=True).start()
    with pytest.raises(GateCancelled):
        gate.score(agent, c.id, cancel=cancel)
    e = rt.ledger.find("gate.score", changeset_id=c.id)[-1]
    assert e.attrs["verdict"] == "rejected" and e.attrs["hard_failures"] == ["interrupted"]
    assert not Path(rt.ledger.payload(e)["detail"]["workdir"]).exists()

    with pytest.raises(GateCancelled):  # already cancelled: no runner call at all
        gate.score(agent, c.id, cancel=cancel)
    assert len(rt.ledger.find("gate.start", changeset_id=c.id)) == len(rt.ledger.find("gate.score", changeset_id=c.id)) == 2


def test_host_runner_cancel_kills_the_test_run(tmp_path):
    tree = tmp_path / "tree"
    (tree / "tests").mkdir(parents=True)
    (tree / "tests" / "test_slow.py").write_text("import time\n\n\ndef test_slow():\n    time.sleep(120)\n")
    cancel = threading.Event()
    threading.Timer(1.5, cancel.set).start()
    t0 = time.monotonic()
    with pytest.raises(GateCancelled):
        HostRunner().run(tree, ["tests"], None, tmp_path / "work", 300, cancel=cancel)
    assert time.monotonic() - t0 < 30


def test_server_shutdown_cancels_and_records_a_running_gate(rt, agent, repo, server):
    cs = Changesets(rt.ledger, default_repo=repo)
    runner = BlockingRunner()
    gate = Gate(rt.ledger, cs, runner)
    server(rt, gate)
    c = cs.submit(agent, [{"path": "src/app.py", "content": "X = 2\n"}], title="t")
    assert ms.changeset_score(c.id)["state"] == "scoring"
    assert runner.started.wait(30)
    job = ms._jobs[c.id]

    ms._shutdown(wait_s=30)
    assert job.done.is_set() and "GateCancelled" in job.error
    starts = rt.ledger.find("gate.start", changeset_id=c.id)
    scores = rt.ledger.find("gate.score", changeset_id=c.id)
    assert len(starts) == len(scores) == 1 and scores[0].attrs["hard_failures"] == ["interrupted"]
    assert not Path(rt.ledger.payload(scores[0])["detail"]["workdir"]).exists()
    exits = rt.ledger.find("agent.exit")
    assert exits and exits[-1].seq > scores[0].seq  # the session outlived the gate run


def test_failed_gate_thread_start_does_not_block_later_runs(rt, agent, repo, server, monkeypatch):
    cs = Changesets(rt.ledger, default_repo=repo)
    gate = Gate(rt.ledger, cs, FakeRunner())
    server(rt, gate)
    c = cs.submit(agent, [{"path": "src/app.py", "content": "X = 2\n"}], title="t")

    class NoThreads:
        def __init__(self, *a, **kw):
            pass

        def start(self):
            raise RuntimeError("can't start new thread")

    with monkeypatch.context() as m:
        m.setattr(ms.threading, "Thread", NoThreads)
        with pytest.raises(RuntimeError):
            ms.changeset_score(c.id)
    assert ms._gate_running() is None and ms._jobs == {}


# ---------------------------------------------------------------- sandbox read-back limits
def test_outputs_never_read_large_files_whole(tmp_path, monkeypatch):
    monkeypatch.setattr(ms, "MAX_READBACK_BYTES", 10)
    monkeypatch.setattr(ms, "MAX_HASH_BYTES", 100)
    work = tmp_path / "work"
    work.mkdir()
    (work / "small.txt").write_bytes(b"hi")
    (work / "mid.bin").write_bytes(b"m" * 50)
    (work / "big.bin").write_bytes(b"b" * 200)
    (work / "seed.txt").write_bytes(b"s" * 40)  # an unchanged seed over the budget: still omitted

    reads = []
    real = Path.read_bytes
    monkeypatch.setattr(Path, "read_bytes", lambda self: reads.append(self.stat().st_size) or real(self))
    out = ms._collect_outputs(work, {"seed.txt": hashlib.sha256(b"s" * 40).hexdigest()})
    assert max(reads) <= 10  # only what fits the read-back budget is read in one go
    by = {o["path"]: o for o in out}
    assert set(by) == {"big.bin", "mid.bin", "small.txt"} and not out.truncated
    assert by["small.txt"]["content"] == "hi"
    assert by["mid.bin"]["sha256"] == hashlib.sha256(b"m" * 50).hexdigest()
    assert "content" not in by["mid.bin"] and by["mid.bin"]["size"] == 50
    assert "sha256" not in by["big.bin"] and by["big.bin"]["hash_omitted"] and by["big.bin"]["size"] == 200


def test_outputs_listing_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(ms, "MAX_OUTPUT_FILES", 5)
    work = tmp_path / "many"
    work.mkdir()
    for i in range(12):
        (work / f"f{i:02}.txt").write_text("x")
    out = ms._collect_outputs(work, {})
    assert len(out) == 5 and out.truncated

    monkeypatch.setattr(ms, "MAX_WALK_ENTRIES", 20)
    work = tmp_path / "dirs"
    for i in range(50):
        (work / f"d{i:02}").mkdir(parents=True)
    out = ms._collect_outputs(work, {})
    assert out == [] and out.truncated


def test_outputs_list_linked_folders(tmp_path):
    work = tmp_path / "work"
    (work / "sub").mkdir(parents=True)
    (work / "sub" / "a.txt").write_text("a")
    try:
        os.symlink(work / "sub", work / "alias", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not permitted here")
    out = ms._collect_outputs(work, {})
    assert {"path": "alias", "link": True} in out
    assert [o["path"] for o in out if not o.get("link")] == ["sub/a.txt"]


# ---------------------------------------------------------------- sandbox arguments
@pytest.mark.parametrize("paths", [("a", "a/b"), ("a/b", "a"), ("A", "a/b/c"), ("x/y", "X/Y/z")])
def test_seed_file_and_folder_clash_is_refused(tmp_path, paths):
    with pytest.raises(ms.Refused, match="both a file and a folder"):
        ms._seed(tmp_path, [ms.SeedFile(path=p, content="x") for p in paths])


def test_seeds_that_share_a_folder_are_fine(tmp_path):
    seeded = ms._seed(tmp_path, [ms.SeedFile(path=p, content=p) for p in ("a/b", "a/c", "ab")])
    assert set(seeded) == {"a/b", "a/c", "ab"} and (tmp_path / "a" / "c").read_text() == "a/c"
    with pytest.raises(ms.Refused, match="twice"):
        ms._seed(tmp_path / "w2", [ms.SeedFile(path="q", content="1"), ms.SeedFile(path="Q", content="2")])


def test_fuel_zero_is_refused_not_defaulted():
    with pytest.raises(SandboxError, match="fuel"):
        ms._limits(0, 10.0, 256)
    assert ms._limits(None, 10.0, 256).fuel == Limits.fuel
    assert ms._limits(5, 10.0, 256).fuel == 5


def test_only_oasis_errors_are_shown_to_the_agent():
    try:
        json.loads("{")
    except ValueError as exc:
        decode_error = exc
    for crash in (decode_error, UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"), ValueError("x"), KeyError("k")):
        assert not ms._is_refusal(crash), crash
    for refusal in (ms.Refused("r"), PathError("p"), GateError("g"), SandboxError("s"), PromotionError("p")):
        assert ms._is_refusal(refusal), refusal
    with pytest.raises(json.JSONDecodeError):  # a crash: MCPServer keeps its text on the server
        ms._refusing(lambda: json.loads("{"))()
    with pytest.raises(ToolError, match="no"):
        ms._refusing(lambda: (_ for _ in ()).throw(ms.Refused("no")))()


def _result(status, detail):
    return RunResult(run_id="r", status=status, exit_code=None, trap="X", fuel_used=None, duration_ms=1,
                     memory_peak_bytes=None, stdout="", stderr="", stdout_size=0, stderr_size=0,
                     stdout_truncated=False, stderr_truncated=False, stdout_sha256="", stderr_sha256="",
                     detail=detail)


def test_host_error_detail_stays_on_the_server():
    host = r"OSError: C:\Users\someone\AppData\Local\Temp\oasis-sbx-1: denied"
    out = ms._public_result(_result("error", host))
    assert "someone" not in json.dumps(out) and "ledger" in out["detail"]
    assert ms._public_result(_result("trap", "wasm trap: unreachable"))["detail"] == "wasm trap: unreachable"
    assert ms._public_result(_result("ok", None))["detail"] is None

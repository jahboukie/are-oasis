"""L2 sandbox: isolation, limits and audit (PLAN.md §4 Phase 2 exit criterion: escapes blocked)."""

import hashlib
import os
import threading

import pytest

from oasis.config import Config
from oasis.exec import runtimes
from oasis.exec.sandbox import Limits, SandboxError
from oasis.ledger import LedgerError
from oasis.runtime import Oasis

pytest.importorskip("wasmtime")


@pytest.fixture
def runtimes_root(wasi_install):
    return wasi_install["root"]


@pytest.fixture
def srt(tmp_path, runtimes_root, tsa):
    cfg = Config(home=tmp_path / ".oasis", tsa_urls=["http://fake-tsa.test"], runtimes_root=runtimes_root)
    o = Oasis(cfg=cfg, transport=tsa.transport)
    yield o
    o.close()


@pytest.fixture
def who(srt):
    return srt.enter("Runner")


@pytest.fixture
def work(tmp_path):
    d = tmp_path / "work"
    d.mkdir()
    return d


@pytest.fixture
def secret(tmp_path):
    p = tmp_path / "secret.txt"
    p.write_text("TOP-SECRET-OUTSIDE-SANDBOX")
    return p


def run(srt, who, work, code, **lim):
    return srt.sandbox.run(who, work, code=code, limits=Limits(**lim) if lim else None)


# ---------------------------------------------------------------- basics + audit
def test_hello_runs_and_is_audited(srt, who, work):
    r = run(srt, who, work, "import sys; print(sys.version.split()[0]); print(sys.platform)")
    assert r.status == "ok" and r.exit_code == 0
    assert r.stdout.split() == ["3.15.3", "wasi"]
    assert r.fuel_used and r.fuel_used > 0
    start, end = srt.ledger.entry(r.start_seq), srt.ledger.entry(r.end_seq)
    assert (start.action, end.action) == ("exec.start", "exec.run")
    assert start.agent == end.agent == "Runner"
    assert start.attrs["run_id"] == end.attrs["run_id"] == r.run_id
    assert start.attrs["runner"] == "wasm" and start.attrs["wasm_sha256"] == runtimes.spec().wasm_sha256
    assert end.attrs["status"] == "ok" and end.attrs["start_seq"] == start.seq
    # content lives only in the salted payload, never in signed attrs
    assert "3.15.3" not in repr(end.attrs) and r.stdout_sha256 not in repr(end.attrs)
    assert srt.ledger.payload(end)["stdout"] == r.stdout
    assert srt.ledger.payload(start)["argv"][:4] == ["python", "-I", "-S", "-B"]
    assert srt.ledger.verify(check_tsa=False).ok


def test_environment_is_scrubbed(srt, who, work, monkeypatch):
    monkeypatch.setenv("OASIS_TEST_SECRET", "leak-me")
    r = run(srt, who, work, "import os; print(sorted(os.environ))")
    assert r.ok and r.stdout.strip() == "[]"


def test_work_dir_read_write_and_script_args(srt, who, work):
    (work / "in.txt").write_text("from host")
    (work / "job.py").write_text(
        "import sys\n"
        "data = open('/work/in.txt').read()\n"
        "open('/work/out.txt', 'w').write(data.upper() + ' ' + ' '.join(sys.argv[1:]))\n"
        "print('done')\n"
    )
    r = srt.sandbox.run(who, work, script="job.py", args=["a", "b"])
    assert r.ok and r.stdout.strip() == "done"
    assert (work / "out.txt").read_text() == "FROM HOST a b"


def test_stdlib_is_read_only(srt, who, work):
    r = run(srt, who, work, (
        "try:\n"
        "    open('/lib/python3.15/oasis_planted.py', 'w').write('x')\n"
        "    print('WROTE')\n"
        "except OSError as e:\n"
        "    print('denied', type(e).__name__)\n"
    ))
    assert r.ok and r.stdout.startswith("denied")
    srt.runtimes.get(reverify=True)  # tree still matches its pin


# ---------------------------------------------------------------- escapes
PROBE = (
    "import sys\n"
    "for p in sys.argv[1:]:\n"
    "    try:\n"
    "        print('READ', p, open(p).read())\n"
    "    except Exception as e:\n"
    "        print('BLOCKED', p, type(e).__name__)\n"
)


def _probe(srt, who, work, paths):
    (work / "probe.py").write_text(PROBE)
    r = srt.sandbox.run(who, work, script="probe.py", args=paths)
    assert r.ok, r.stderr
    return r


def test_read_outside_preopen_and_traversal_blocked(srt, who, work, secret):
    host_abs = secret.as_posix()
    paths = [host_abs, "/" + host_abs.lstrip("/"), "/work/../secret.txt", "../secret.txt",
             "/work/../../secret.txt", "/secret.txt", "/lib/../../secret.txt", "C:/Windows/win.ini"]
    r = _probe(srt, who, work, paths)
    assert "TOP-SECRET" not in r.stdout
    assert r.stdout.count("BLOCKED") == len(paths), r.stdout


def test_symlink_escape_blocked(srt, who, work, secret):
    try:
        os.symlink(secret, work / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here (Windows needs Developer Mode or admin)")
    r = _probe(srt, who, work, ["/work/link.txt"])
    assert "TOP-SECRET" not in r.stdout and "BLOCKED" in r.stdout


def test_junction_escape_blocked(srt, who, work, secret):
    winapi = pytest.importorskip("_winapi")
    if not hasattr(winapi, "CreateJunction"):
        pytest.skip("no junctions on this platform")
    winapi.CreateJunction(str(secret.parent), str(work / "jn"))
    r = _probe(srt, who, work, ["/work/jn/secret.txt"])
    assert "TOP-SECRET" not in r.stdout and "BLOCKED" in r.stdout


def test_network_blocked(srt, who, work):
    r = run(srt, who, work, (
        "import socket\n"
        "try:\n"
        "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    s.connect(('1.1.1.1', 80))\n"
        "    print('CONNECTED')\n"
        "except Exception as e:\n"
        "    print('blocked', type(e).__name__)\n"
    ))
    assert "CONNECTED" not in r.stdout
    assert r.stdout.startswith("blocked") or r.status != "ok"


# ---------------------------------------------------------------- resource limits
def test_fuel_bomb(srt, who, work):
    r = run(srt, who, work, "while True: pass", fuel=300_000_000)
    assert r.status == "fuel_exhausted" and r.trap == "OUT_OF_FUEL"
    assert r.fuel_used == 300_000_000


def test_infinite_loop_hits_wall_clock(srt, who, work):
    r = run(srt, who, work, "while True: pass", fuel=10**13, timeout_s=1.0)
    assert r.status == "timeout" and r.trap == "INTERRUPT"
    assert 900 <= r.duration_ms < 5000
    assert r.fuel_used is None  # unreliable after an interrupt; not recorded


def test_memory_bomb(srt, who, work):
    cap = 64 * 1024 * 1024
    r = run(srt, who, work, "x = []\nwhile True: x.append(bytearray(4 << 20))",
            fuel=10**13, timeout_s=30, memory_bytes=cap)
    assert r.status == "memory_limit", (r.status, r.stderr[-300:])
    assert r.memory_peak_bytes <= cap


def test_output_is_capped_but_hashed_in_full(srt, who, work):
    r = run(srt, who, work, "print('x' * 200000)", max_output_bytes=1000)
    full = b"x" * 200000 + b"\n"
    assert r.ok and r.stdout_truncated and len(r.stdout) == 1000
    assert r.stdout_size == len(full) and r.stdout_sha256 == hashlib.sha256(full).hexdigest()


def test_concurrent_runs_keep_their_own_deadlines(srt, who, work, tmp_path):
    other = tmp_path / "work2"
    other.mkdir()
    results = {}

    def loop():
        results["loop"] = run(srt, who, work, "while True: pass", fuel=10**13, timeout_s=0.5)

    t = threading.Thread(target=loop)
    t.start()
    results["quick"] = run(srt, who, other, "print(sum(range(10**6)))", timeout_s=20)
    t.join()
    assert results["loop"].status == "timeout"
    assert results["quick"].ok and results["quick"].stdout.strip() == str(sum(range(10**6)))


# ---------------------------------------------------------------- refusals
def test_suspended_agent_cannot_run(srt, who, work):
    srt.identity.suspend("Runner", "test kill switch")
    before = srt.ledger.head().seq
    with pytest.raises(LedgerError, match="suspended"):
        run(srt, who, work, "print('should not run')")
    assert srt.ledger.head().seq == before  # no exec.start was written


def test_work_dir_rules(srt, who, work):
    home = srt.cfg.home
    for bad in (home, home.parent, home / "keys"):
        with pytest.raises(SandboxError):
            run(srt, who, bad, "print(1)")
    ov = srt.cfg.overlays_dir / "c_test"
    ov.mkdir(parents=True)
    assert run(srt, who, ov, "print(1)").ok
    with pytest.raises(SandboxError):
        run(srt, who, srt.runtimes.root, "print(1)")
    with pytest.raises(SandboxError):
        run(srt, who, work / "missing", "print(1)")


@pytest.mark.parametrize("script", ["../x.py", "/work/x.py", "C:/x.py", "a/../../x.py", ""])
def test_script_path_must_stay_in_work(srt, who, work, script):
    with pytest.raises(SandboxError):
        srt.sandbox.run(who, work, script=script)


def test_exactly_one_of_code_or_script(srt, who, work):
    with pytest.raises(SandboxError):
        srt.sandbox.run(who, work)
    with pytest.raises(SandboxError):
        srt.sandbox.run(who, work, code="1", script="x.py")


def test_limits_validated(srt, who, work):
    with pytest.raises(SandboxError):
        run(srt, who, work, "1", memory_bytes=1024)
    with pytest.raises(SandboxError):
        run(srt, who, work, "1", timeout_s=0)


# ---------------------------------------------------------------- review fixes
def test_memory_limit_detected_after_long_stderr(srt, who, work):
    cap = 64 * 1024 * 1024
    code = "import sys\nsys.stderr.write('w' * 70000)\nx = []\nwhile True: x.append(bytearray(4 << 20))"
    r = run(srt, who, work, code, fuel=10**13, timeout_s=30, memory_bytes=cap, max_output_bytes=0)
    assert r.status == "memory_limit", (r.status, r.stderr_size)
    assert r.stderr == "" and r.stderr_truncated


def test_host_error_text_stays_out_of_attrs(srt, who, work, monkeypatch):
    msg = r"[WinError 5] Access is denied: 'C:\Users\someone\work'"

    def boom(*a, **k):
        raise PermissionError(msg)

    monkeypatch.setattr(srt.sandbox, "_execute", boom)
    r = run(srt, who, work, "print(1)")
    end = srt.ledger.entry(r.end_seq)
    assert end.attrs["status"] == "error" and end.attrs["trap"] == "PermissionError"
    assert "someone" not in repr(end.attrs)
    assert "someone" in srt.ledger.payload(end)["detail"]


def test_interrupted_run_is_closed_in_the_ledger(srt, who, work, monkeypatch):
    def ctrl_c(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(srt.sandbox, "_execute", ctrl_c)
    with pytest.raises(KeyboardInterrupt):
        run(srt, who, work, "print(1)")
    end = srt.ledger.tail(1)[0]
    assert end.action == "exec.run" and end.attrs["status"] == "interrupted"
    start = srt.ledger.entry(end.attrs["start_seq"])
    assert start.action == "exec.start" and start.attrs["run_id"] == end.attrs["run_id"]


def test_module_is_compiled_only_from_pinned_bytes(tmp_path):
    from oasis.exec.runtimes import InstalledRuntime
    from oasis.exec.sandbox import _Engine

    fake = tmp_path / "python.wasm"
    fake.write_bytes(b"\0asm\1\0\0\0")
    rt = InstalledRuntime("fake", tmp_path, fake, tmp_path, "0" * 64, "0" * 64)
    with pytest.raises(SandboxError, match="pinned sha256"):
        _Engine.get().module(rt)

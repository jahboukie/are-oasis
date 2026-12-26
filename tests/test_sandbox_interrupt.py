"""Ctrl-C during a sandbox run stops the guest at once (TASKS.md Phase 2 follow-up): before,
the wasm call did not check Python signals and Ctrl-C only took effect at the timeout or fuel
limit. `_thread.interrupt_main()` delivers SIGINT to the main thread's Python handler exactly as
a real Ctrl-C does."""

import _thread
import signal
import threading
import time

import pytest

from oasis.config import Config
from oasis.exec import sandbox as sandbox_mod
from oasis.exec.sandbox import Limits
from oasis.runtime import Oasis

pytest.importorskip("wasmtime")

LOOP = "print('started', flush=True)\nwhile True: pass"


@pytest.fixture
def srt(tmp_path, wasi_install, tsa):
    cfg = Config(home=tmp_path / ".oasis", tsa_urls=["http://fake-tsa.test"], runtimes_root=wasi_install["root"])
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


def ctrl_c_once_running(settle_s=0.3, give_up_s=30):
    """Press Ctrl-C once the run's own SIGINT handler is installed and the guest had time to start."""
    def press():
        end = time.monotonic() + give_up_s
        while time.monotonic() < end:
            h = signal.getsignal(signal.SIGINT)
            if isinstance(getattr(h, "__self__", None), sandbox_mod._Watchdog):
                time.sleep(settle_s)
                _thread.interrupt_main()
                return
            time.sleep(0.01)

    t = threading.Thread(target=press, daemon=True)
    t.start()
    return t


def test_the_pinned_wasmtime_provides_the_watchdog_callback():
    assert sandbox_mod._deadline_bindings() is not None  # else Ctrl-C would silently fall back


def test_ctrl_c_stops_the_guest_at_once_and_is_recorded(srt, who, work):
    before = signal.getsignal(signal.SIGINT)
    presser = ctrl_c_once_running()
    t0 = time.perf_counter()
    with pytest.raises(KeyboardInterrupt):
        srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=60))
    took = time.perf_counter() - t0
    presser.join(5)
    assert took < 10, took  # far below the 60 s timeout: the guest did not run to its limit
    assert signal.getsignal(signal.SIGINT) is before  # handler restored
    end = srt.ledger.tail(1)[0]
    assert end.action == "exec.run" and end.attrs["status"] == "interrupted"
    assert end.attrs["trap"] == "KeyboardInterrupt" and end.attrs["fuel_used"] is None
    assert "started" in srt.ledger.payload(end)["stdout"]  # output so far is kept, not discarded
    assert srt.ledger.entry(end.attrs["start_seq"]).attrs["run_id"] == end.attrs["run_id"]


def test_ctrl_c_just_after_the_guest_finished_still_stops_the_caller(srt, who, work, monkeypatch):
    real_exit = sandbox_mod._Watchdog.__exit__

    def late_ctrl_c(self, *exc):
        self.sigint = True  # arrives after _start returned, before the handler is restored
        return real_exit(self, *exc)

    monkeypatch.setattr(sandbox_mod._Watchdog, "__exit__", late_ctrl_c)
    with pytest.raises(KeyboardInterrupt):
        srt.sandbox.run(who, work, code="print(42)")
    end = srt.ledger.tail(1)[0]
    assert end.action == "exec.run" and end.attrs["status"] == "ok"  # what really happened
    assert srt.ledger.payload(end)["stdout"].strip() == "42"


def test_normal_runs_leave_the_sigint_handler_alone(srt, who, work):
    before = signal.getsignal(signal.SIGINT)
    r = srt.sandbox.run(who, work, code="print(1)")
    assert r.ok and signal.getsignal(signal.SIGINT) is before
    r = srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=0.5))
    assert r.status == "timeout" and r.trap == "INTERRUPT" and r.fuel_used is None
    assert 400 <= r.duration_ms < 5000
    assert signal.getsignal(signal.SIGINT) is before


def test_runs_off_the_main_thread_do_not_touch_signals(srt, who, work):
    before = signal.getsignal(signal.SIGINT)
    seen, results = [], {}

    def worker():
        results["r"] = srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=1.0))

    t = threading.Thread(target=worker)
    t.start()
    while t.is_alive():
        seen.append(signal.getsignal(signal.SIGINT))
        time.sleep(0.05)
    assert results["r"].status == "timeout"
    assert all(h is before for h in seen)


def test_without_the_bindings_the_timeout_still_holds(srt, who, work, monkeypatch):
    monkeypatch.setattr(sandbox_mod, "_deadline_bindings", lambda: None)
    before = signal.getsignal(signal.SIGINT)
    r = srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=0.5))
    assert r.status == "timeout" and r.trap == "INTERRUPT"
    assert signal.getsignal(signal.SIGINT) is before

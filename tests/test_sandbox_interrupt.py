"""Ctrl-C during a sandbox run stops the guest at once (TASKS.md Phase 2 follow-up): before,
the wasm call did not check Python signals and Ctrl-C only took effect at the timeout or fuel
limit. `_thread.interrupt_main(signum)` runs the main thread's Python handler for that signal
exactly as a real signal does (also SIGTERM on Windows).

Review fixes for commit 04dd57c: an exception raised by any signal handler during the run is
recorded as itself and re-raised (not swallowed as a Ctrl-C); SIGINT dispositions other than
Python's default (ignored, custom, set from C) are left alone; the timeout is enforced to about
one tick; the presser thread never outlives its test."""

import _thread
import contextlib
import math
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


@contextlib.contextmanager
def ctrl_c_once_running(signum=signal.SIGINT, settle_s=0.3, give_up_s=30):
    """Send `signum` once the run's own SIGINT handler is installed and the guest had time to
    start. The presser is stopped and joined when the block ends, so it can never fire into a
    later test's run."""
    stop = threading.Event()

    def press():
        end = time.monotonic() + give_up_s
        while not stop.is_set() and time.monotonic() < end:
            h = signal.getsignal(signal.SIGINT)
            if isinstance(getattr(h, "__self__", None), sandbox_mod._Watchdog):
                if not stop.wait(settle_s):
                    _thread.interrupt_main(signum)
                return
            stop.wait(0.01)

    t = threading.Thread(target=press, daemon=True)
    t.start()
    try:
        yield t
    finally:
        stop.set()
        t.join(5)
        assert not t.is_alive()


@contextlib.contextmanager
def signal_after(delay_s, signum=signal.SIGINT):
    """Send `signum` after `delay_s` (for runs that install no handler of their own); joined
    when the block ends, before the caller restores its handlers."""
    stop = threading.Event()

    def press():
        if not stop.wait(delay_s):
            _thread.interrupt_main(signum)

    t = threading.Thread(target=press, daemon=True)
    t.start()
    try:
        yield t
    finally:
        t.join(delay_s + 5)  # let a pending press land while the caller's handler is still set
        stop.set()
        assert not t.is_alive()


@contextlib.contextmanager
def sigint_handler(handler):
    old = signal.signal(signal.SIGINT, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, old)


def test_the_pinned_wasmtime_provides_the_watchdog_callback():
    assert sandbox_mod._deadline_bindings() is not None  # else Ctrl-C would silently fall back


def test_ctrl_c_stops_the_guest_at_once_and_is_recorded(srt, who, work):
    before = signal.getsignal(signal.SIGINT)
    t0 = time.perf_counter()
    with ctrl_c_once_running(), pytest.raises(KeyboardInterrupt):
        srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=60))
    took = time.perf_counter() - t0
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


# ---------------------------------------------------------------- review fixes for 04dd57c


@pytest.mark.parametrize("raised, status", [(SystemExit(3), "interrupted"), (RuntimeError("boom"), "error")])
def test_an_exception_from_another_signal_handler_is_recorded_and_re_raised(srt, who, work, raised, status):
    """A SIGTERM handler that calls sys.exit() during a run: the exit must not be swallowed and
    recorded as a Ctrl-C; the run stops, is recorded as SystemExit, and SystemExit propagates."""
    def on_term(_signum, _frame):
        raise raised

    old = signal.signal(signal.SIGTERM, on_term)
    try:
        t0 = time.perf_counter()
        with ctrl_c_once_running(signum=signal.SIGTERM), pytest.raises(type(raised)) as ei:
            srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=60))
        took = time.perf_counter() - t0
        restored = signal.getsignal(signal.SIGTERM)
    finally:
        signal.signal(signal.SIGTERM, old)
    assert ei.value is raised  # the very same exception (SystemExit keeps its exit code)
    assert restored is on_term  # the run put the SIGTERM handler back
    assert took < 10, took  # stopped at once, not at the 60 s timeout
    end = srt.ledger.tail(1)[0]
    assert end.action == "exec.run" and end.attrs["status"] == status
    assert end.attrs["trap"] == type(raised).__name__ and end.attrs["fuel_used"] is None
    payload = srt.ledger.payload(end)
    assert "Ctrl-C" not in payload["detail"] and type(raised).__name__ in payload["detail"]
    assert "started" in payload["stdout"]


def test_ignored_sigint_stays_ignored_during_a_run(srt, who, work):
    """`cmd &` from a non-interactive shell starts Python with SIGINT ignored: a run must not
    turn Ctrl-C back on."""
    seen = []
    with sigint_handler(signal.SIG_IGN):
        with signal_after(0.4):
            r = srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=1.5))
        seen.append(signal.getsignal(signal.SIGINT))
    assert r.status == "timeout" and r.trap == "INTERRUPT"  # ran to its limit, Ctrl-C ignored
    assert seen == [signal.SIG_IGN]


def test_a_custom_sigint_handler_is_kept_and_called_during_a_run(srt, who, work):
    """An embedding app's graceful-shutdown handler (sets a flag) keeps its behaviour: it is
    called on Ctrl-C while the guest runs, the run is not stopped by it, and it is the handler
    again afterwards."""
    calls = []
    handler = lambda signum, _frame: calls.append((signum, time.perf_counter()))  # noqa: E731

    with sigint_handler(handler):
        with signal_after(0.4):
            r = srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=1.5))
            run_end = time.perf_counter()
        assert signal.getsignal(signal.SIGINT) is handler
    assert r.status == "timeout"  # the custom handler decided not to stop anything
    assert [s for s, _ in calls] == [signal.SIGINT]
    assert calls[0][1] < run_end  # called promptly, while the guest was still running


def test_a_signal_handler_raising_just_after_the_guest_finished(srt, who, work, monkeypatch):
    """A signal queued after the guest's last check is delivered once the run is over: the run
    is recorded as what really happened, then the handler's exception propagates."""
    def on_term(_signum, _frame):
        raise SystemExit(5)

    real_exit = sandbox_mod._Watchdog.__exit__

    def late_term(self, *exc):
        if signal.SIGTERM in self._saved:  # SIGTERM arrives after _start returned
            self._defer(signal.SIGTERM, None)
        return real_exit(self, *exc)

    monkeypatch.setattr(sandbox_mod._Watchdog, "__exit__", late_term)
    old = signal.signal(signal.SIGTERM, on_term)
    try:
        with pytest.raises(SystemExit) as ei:
            srt.sandbox.run(who, work, code="print(42)")
        assert signal.getsignal(signal.SIGTERM) is on_term  # restored after the run
    finally:
        signal.signal(signal.SIGTERM, old)
    assert ei.value.code == 5
    end = srt.ledger.tail(1)[0]
    assert end.action == "exec.run" and end.attrs["status"] == "ok"
    assert srt.ledger.payload(end)["stdout"].strip() == "42"


def test_a_custom_sigint_handler_that_raises_still_stops_the_guest(srt, who, work):
    def handler(_signum, _frame):
        raise KeyboardInterrupt

    with sigint_handler(handler):
        t0 = time.perf_counter()
        with signal_after(0.4), pytest.raises(KeyboardInterrupt):
            srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=60))
        took = time.perf_counter() - t0
    assert took < 10, took
    end = srt.ledger.tail(1)[0]
    assert end.attrs["status"] == "interrupted" and end.attrs["trap"] == "KeyboardInterrupt"


def test_a_sigint_handler_set_from_c_is_never_replaced(srt, who, work, monkeypatch):
    """getsignal() returns None for a handler installed from C: it cannot be restored from
    Python, so the watchdog must not install one (else default_int_handler would replace the
    host's handler for good)."""
    real_getsignal, real_signal = signal.getsignal, signal.signal
    installs = []

    def getsignal(signum):
        return None if signum == signal.SIGINT else real_getsignal(signum)

    def record_signal(signum, handler):
        if signum == signal.SIGINT:
            installs.append(handler)
        return real_signal(signum, handler)

    monkeypatch.setattr(signal, "getsignal", getsignal)
    monkeypatch.setattr(signal, "signal", record_signal)
    r = srt.sandbox.run(who, work, code="print(1)")
    assert r.ok and installs == []


def test_the_watchdog_shortens_its_last_period_to_the_deadline():
    """The wall-clock timeout is checked about every tick near the deadline, not only every
    WATCH_TICKS ticks, so a run overshoots by about one tick, not one watchdog period."""
    wd = object.__new__(sandbox_mod._Watchdog)
    wd.sigint, wd.reason, wd.raised, wd._pending, wd._saved = False, None, None, [], {}

    wd.deadline = time.perf_counter() + 60
    delta, kind = [0], [9]
    assert wd._check(None, None, delta, kind) == 0
    assert delta == [sandbox_mod.WATCH_TICKS] and kind == [0]

    wd.deadline = time.perf_counter() + 2.5 * sandbox_mod.TICK_S
    delta, kind = [0], [9]
    assert wd._check(None, None, delta, kind) == 0
    assert 1 <= delta[0] <= math.ceil(2.5) < sandbox_mod.WATCH_TICKS and kind == [0]

    wd.deadline = time.perf_counter() + 0.1 * sandbox_mod.TICK_S
    assert sandbox_mod._ticks_left(wd.deadline) == 1  # never 0: wasmtime needs a future deadline


def test_short_timeouts_are_accurate_to_about_a_tick(srt, who, work):
    # warm up so the module is compiled; timeouts include instantiation and interpreter startup
    srt.sandbox.run(who, work, code="pass")
    r = srt.sandbox.run(who, work, code=LOOP, limits=Limits(fuel=10**13, timeout_s=0.3))
    assert r.status == "timeout"
    assert 300 <= r.duration_ms < 300 + 1000  # loose upper bound: scheduling on a loaded machine

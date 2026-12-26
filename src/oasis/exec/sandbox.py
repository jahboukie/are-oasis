"""WASM sandbox (L2): run Python inside the pinned CPython WASI build under wasmtime.

Isolation, by construction:
  * Filesystem: exactly two preopens. The runtime's stdlib at /lib (read-only) and one
    work directory at /work (read-write). WASI has no ambient filesystem authority, and
    wasmtime refuses any path (including '..' and symlinks) that resolves outside a preopen.
  * Network: WASI preview 1 can only use sockets the host preopens; none are given.
  * Environment: empty. argv is fixed (`python -I -S -B ...`). stdin is empty.
  * Resources: a fuel budget (instructions), an epoch deadline (wall clock), a linear
    memory cap, and stdout/stderr capped in memory (hashed in full, never written to disk).

Audit: every run is an `exec.start` entry before any guest code runs and an `exec.run`
entry after it ends, signed by the acting agent, even when the host fails (status `error`)
or the run is interrupted (status `interrupted`, e.g. Ctrl-C). A suspended agent cannot
start a run. Content (argv, outputs, output hashes, work dir, error and trap messages) goes
in the salted, erasable payload; attrs carry only non-personal facts (limits, status,
sizes, exception type or trap code).

Interrupts: while guest code runs, a per-run watchdog is called back by wasmtime at epoch checks
(about every WATCH_TICKS * TICK_S = 50 ms, at loop heads and function entries). It enforces the
wall-clock timeout and, for runs on the main thread, Ctrl-C: during the run a SIGINT handler
only sets a flag, which the watchdog sees on its next call (Python runs the handler as soon as
the main thread executes bytecode, i.e. inside the watchdog callback). The guest stops at once,
`exec.run` records status `interrupted` with the output captured so far, and KeyboardInterrupt
is re-raised. The callback is registered through wasmtime-py's low-level bindings (there is no
public API in wasmtime-py 51); if they are missing, the run falls back to a single epoch deadline
for the whole timeout, and Ctrl-C then only takes effect when the guest returns.

Limits that are not enforced here, and why: disk writes inside /work are bounded only by
fuel and time (no filesystem quota); blocking host calls are not interruptible mid-call.
"""

from __future__ import annotations

import ctypes
import hashlib
import math
import signal
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath

from ..identity import Session
from ..ledger import Ledger
from .runtimes import DEFAULT_RUNTIME, InstalledRuntime, RuntimeStore

RUNNER = "wasm"
PY_FLAGS = ["-I", "-S", "-B"]  # isolated (ignores PYTHON* env, no user site), no site, no .pyc writes
GUEST_LIB, GUEST_WORK = "/lib", "/work"
TICK_S = 0.01  # epoch ticker resolution; timeouts are accurate to about one tick
WASM_PAGE = 64 * 1024
TAIL_BYTES = 4096  # end of each stream kept apart from the capped head (MemoryError detection)
WATCH_TICKS = 5  # the watchdog is called back every WATCH_TICKS epoch ticks (~50 ms)


class SandboxError(Exception):
    pass


@dataclass(frozen=True)
class Limits:
    fuel: int = 2_000_000_000          # interpreter startup alone costs about 125M
    timeout_s: float = 10.0
    memory_bytes: int = 256 * 1024 * 1024
    max_output_bytes: int = 64 * 1024  # per stream kept in the result; the full stream is hashed

    def validate(self) -> "Limits":
        if not (1 <= self.fuel <= 10**13):
            raise SandboxError("fuel must be between 1 and 1e13")
        if not (0 < self.timeout_s <= 600):
            raise SandboxError("timeout_s must be in (0, 600]")
        if not (16 * 1024 * 1024 <= self.memory_bytes <= 4 * 1024**3):
            raise SandboxError("memory_bytes must be between 16 MiB and 4 GiB")
        if not (0 <= self.max_output_bytes <= 1024 * 1024):
            raise SandboxError("max_output_bytes must be between 0 and 1 MiB")
        return self

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RunResult:
    run_id: str
    status: str                 # ok | exit | fuel_exhausted | timeout | memory_limit | trap | error | interrupted
    exit_code: int | None
    trap: str | None            # trap code or exception type only (goes in attrs)
    fuel_used: int | None       # None when interrupted: wasmtime's count is unreliable then
    duration_ms: int
    memory_peak_bytes: int | None
    stdout: str
    stderr: str
    stdout_size: int
    stderr_size: int
    stdout_truncated: bool
    stderr_truncated: bool
    stdout_sha256: str
    stderr_sha256: str
    limits: dict = field(default_factory=dict)
    detail: str | None = None   # trap / error message (payload only: may contain host paths)
    start_seq: int | None = None
    end_seq: int | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> dict:
        return asdict(self)


class _Capture:
    """WASI output sink: keeps the first `cap` bytes and the last TAIL_BYTES, hashes and
    counts everything."""

    def __init__(self, cap: int):
        self.cap, self.buf, self.size, self.h = cap, bytearray(), 0, hashlib.sha256()
        self.tail = bytearray()

    def __call__(self, data: bytes) -> None:
        self.size += len(data)
        self.h.update(data)
        room = self.cap - len(self.buf)
        if room > 0:
            self.buf += data[:room]
        self.tail += data[-TAIL_BYTES:]
        if len(self.tail) > TAIL_BYTES:
            del self.tail[:-TAIL_BYTES]
        return None  # report every byte consumed; excess is dropped, not stored

    @property
    def truncated(self) -> bool:
        return self.size > len(self.buf)

    def text(self) -> str:
        return self.buf.decode("utf-8", errors="replace")


class _Engine:
    """One wasmtime Engine per process, its compiled modules, and the epoch ticker.

    The ticker advances the engine epoch every TICK_S; each run sets its own deadline in
    ticks, so concurrent runs never cut each other short."""

    _lock = threading.Lock()
    _inst: "_Engine | None" = None

    def __init__(self):
        import wasmtime

        self.w = wasmtime
        cfg = wasmtime.Config()
        cfg.consume_fuel = True
        cfg.epoch_interruption = True
        cfg.cache = True
        self.engine = wasmtime.Engine(cfg)
        self.modules: dict[str, object] = {}
        self._mod_lock = threading.Lock()
        t = threading.Thread(target=self._tick, name="oasis-epoch-ticker", daemon=True)
        t.start()

    def _tick(self) -> None:
        while True:
            time.sleep(TICK_S)
            self.engine.increment_epoch()

    @classmethod
    def get(cls) -> "_Engine":
        with cls._lock:
            if cls._inst is None:
                cls._inst = _Engine()
            return cls._inst

    def module(self, rt: InstalledRuntime):
        """The compiled module, built from bytes hashed against the pin right here, so the
        binary that runs is the one that was checked (no swap between verify and compile)."""
        with self._mod_lock:
            m = self.modules.get(rt.wasm_sha256)
            if m is None:
                data = Path(rt.wasm).read_bytes()
                if hashlib.sha256(data).hexdigest() != rt.wasm_sha256:
                    raise SandboxError(f"runtime {rt.name}: python.wasm does not match its pinned sha256")
                m = self.w.Module(self.engine, data)
                self.modules[rt.wasm_sha256] = m
            return m


def _deadline_bindings():
    """wasmtime-py's ctypes bindings for the epoch-deadline callback, or None if absent."""
    try:
        from wasmtime import _bindings as b
    except ImportError:
        return None
    needed = ("wasmtime_store_epoch_deadline_callback", "_wasmtime_store_epoch_deadline_callback",
              "wasmtime_error_new")
    return b if all(hasattr(b, n) for n in needed) else None


class _Watchdog:
    """Stops one run on timeout or Ctrl-C, from wasmtime's epoch-deadline callback.

    `reason` is None while the run may continue, else "timeout" or "interrupted". A SIGINT
    handler is installed only for a run on the main thread (the only thread Python delivers
    signals to), and the previous handler is restored afterwards."""

    def __init__(self, store, timeout_s: float):
        self.reason: str | None = None
        self.sigint = False
        self.deadline = time.perf_counter() + timeout_s
        self._old_handler = None
        self._callback = None  # kept alive for as long as the store may call it
        self.active = False
        b = _deadline_bindings()
        if b is not None:
            try:
                argtypes = b._wasmtime_store_epoch_deadline_callback.argtypes
                self._b = b
                self._callback = argtypes[1](self._check)
                # NULL finalizer (an empty function pointer): the callback object is owned here.
                b.wasmtime_store_epoch_deadline_callback(store.ptr(), self._callback, None, argtypes[3]())
                self.active = True
            except Exception:  # noqa: BLE001 - bindings changed shape: fall back, never break runs
                self._callback = None
        if self.active:
            store.set_epoch_deadline(WATCH_TICKS)
        else:
            store.set_epoch_deadline(math.ceil(timeout_s / TICK_S) + 1)  # fallback: timeout only

    def _check(self, _ctx, _env, delta, kind) -> int:
        try:
            if self.sigint:
                self.reason = "interrupted"
            elif time.perf_counter() >= self.deadline:
                self.reason = "timeout"
            else:
                delta[0] = WATCH_TICKS
                kind[0] = 0  # WASMTIME_UPDATE_DEADLINE_CONTINUE
                return 0
        except BaseException:  # noqa: BLE001 - never let an exception escape into wasmtime
            self.reason = self.reason or "interrupted"
        err = self._b.wasmtime_error_new(ctypes.create_string_buffer(f"oasis: {self.reason}".encode()))
        return ctypes.cast(err, ctypes.c_void_p).value or 0

    def _on_sigint(self, _signum, _frame) -> None:
        self.sigint = True

    def __enter__(self) -> "_Watchdog":
        self._installed = False
        if self.active and threading.current_thread() is threading.main_thread():
            self._old_handler = signal.signal(signal.SIGINT, self._on_sigint)
            self._installed = True
        return self

    def __exit__(self, *exc) -> None:
        if self._installed:
            # None means the old handler was not set from Python: restore the default one.
            signal.signal(signal.SIGINT, self._old_handler if self._old_handler is not None
                          else signal.default_int_handler)
            self._installed = False


class _CtrlC(BaseException):
    """Ctrl-C arrived during the run: carries the run's result to `Sandbox.run`, which records
    it and then raises KeyboardInterrupt."""

    def __init__(self, result: "RunResult"):
        super().__init__("interrupted")
        self.result = result


def _guest_script(script: str) -> str:
    p = PurePosixPath(script.replace("\\", "/"))
    if not script or p.is_absolute() or ".." in p.parts or ":" in script:
        raise SandboxError("script must be a relative path inside the work directory")
    return f"{GUEST_WORK}/{p.as_posix()}"


class Sandbox:
    def __init__(self, ledger: Ledger, runtimes: RuntimeStore | None = None):
        self.ledger = ledger
        self.runtimes = runtimes or RuntimeStore(ledger)

    # ------------------------------------------------------------------ checks
    def _check_work_dir(self, work_dir) -> Path:
        work = Path(work_dir).resolve()
        if not work.is_dir():
            raise SandboxError(f"work directory does not exist: {work}")
        home = self.ledger.cfg.home.resolve()
        runtimes = self.runtimes.root.resolve()
        if work == home or work in home.parents:
            raise SandboxError("work directory must not contain the OASIS home")
        if home in work.parents and self.ledger.cfg.overlays_dir.resolve() not in [work, *work.parents]:
            raise SandboxError("inside the OASIS home, only overlays may be work directories")
        if work == runtimes or work in runtimes.parents or runtimes in work.parents:
            raise SandboxError("work directory must not overlap the runtimes directory")
        return work

    # ------------------------------------------------------------------ run
    def run(
        self,
        session: Session,
        work_dir,
        code: str | None = None,
        script: str | None = None,
        args: list[str] | tuple[str, ...] = (),
        limits: Limits | None = None,
        runtime: str = DEFAULT_RUNTIME,
        purpose: str | None = None,
    ) -> RunResult:
        """Run `code` (python -c) or `script` (a file under work_dir) in the sandbox."""
        if (code is None) == (script is None):
            raise SandboxError("give exactly one of code or script")
        limits = (limits or Limits()).validate()
        work = self._check_work_dir(work_dir)
        argv = ["python", *PY_FLAGS]
        argv += ["-c", code] if code is not None else [_guest_script(script), *map(str, args)]
        if code is not None and args:
            argv += list(map(str, args))
        rt = self.runtimes.get(runtime)  # verified against pinned hashes
        eng = _Engine.get()
        module = eng.module(rt)
        run_id = f"x_{uuid.uuid4().hex[:16]}"

        start = self.ledger.append(
            session.signer,
            "exec.start",
            payload={"argv": argv, "work_dir": str(work), "purpose": purpose},
            attrs={"run_id": run_id, "runner": RUNNER, "runtime": runtime,
                   "wasm_sha256": rt.wasm_sha256, "limits": limits.to_dict()},
            session_id=session.session_id,
        )

        interrupted: BaseException | None = None
        t0 = time.perf_counter()
        try:
            res = self._execute(eng, module, rt, work, argv, limits, run_id)
        except _CtrlC as exc:  # the guest was stopped (or had just finished): record what it did
            res = exc.result
            interrupted = KeyboardInterrupt()
        except Exception as exc:  # host-side failure: still close the start entry
            res = self._failed(run_id, "error", exc, limits, t0)
        except BaseException as exc:  # Ctrl-C, SystemExit, ...: close the start entry, then re-raise
            res = self._failed(run_id, "interrupted", exc, limits, t0)
            interrupted = exc
        res.start_seq = start.seq

        end = self.ledger.append(
            session.signer,
            "exec.run",
            payload={
                "stdout": res.stdout, "stderr": res.stderr,
                "stdout_sha256": res.stdout_sha256, "stderr_sha256": res.stderr_sha256,
                "detail": res.detail,
            },
            attrs={
                "run_id": run_id, "runner": RUNNER, "start_seq": start.seq, "status": res.status,
                "exit_code": res.exit_code, "trap": res.trap, "fuel_used": res.fuel_used,
                "duration_ms": res.duration_ms, "memory_peak_bytes": res.memory_peak_bytes,
                "stdout_size": res.stdout_size, "stderr_size": res.stderr_size,
                "stdout_truncated": res.stdout_truncated, "stderr_truncated": res.stderr_truncated,
            },
            session_id=session.session_id,
        )
        res.end_seq = end.seq
        if interrupted is not None:
            raise interrupted
        return res

    @staticmethod
    def _failed(run_id: str, status: str, exc: BaseException, limits: Limits, t0: float) -> RunResult:
        empty = hashlib.sha256().hexdigest()
        return RunResult(
            run_id=run_id, status=status, exit_code=None, trap=type(exc).__name__, fuel_used=None,
            duration_ms=int((time.perf_counter() - t0) * 1000), memory_peak_bytes=None,
            stdout="", stderr="", stdout_size=0, stderr_size=0,
            stdout_truncated=False, stderr_truncated=False, stdout_sha256=empty, stderr_sha256=empty,
            limits=limits.to_dict(), detail=f"{type(exc).__name__}: {exc}"[:2000],
        )

    def _execute(self, eng: _Engine, module, rt: InstalledRuntime, work: Path, argv: list[str],
                 limits: Limits, run_id: str) -> RunResult:
        w = eng.w
        out, err = _Capture(limits.max_output_bytes), _Capture(limits.max_output_bytes)
        wasi = w.WasiConfig()
        wasi.argv = argv
        wasi.env = []
        wasi.preopen_dir(str(rt.lib), GUEST_LIB, False)
        wasi.preopen_dir(str(work), GUEST_WORK, True)
        wasi.stdout_custom = out
        wasi.stderr_custom = err

        store = w.Store(eng.engine)
        store.set_wasi(wasi)
        store.set_fuel(limits.fuel)
        store.set_limits(memory_size=limits.memory_bytes)

        status, exit_code, trap, detail = "ok", 0, None, None
        inst = None
        t0 = time.perf_counter()
        with _Watchdog(store, limits.timeout_s) as wd:  # timeout + Ctrl-C while the guest runs
            try:
                linker = w.Linker(eng.engine)
                linker.define_wasi()
                inst = linker.instantiate(store, module)
                inst.exports(store)["_start"](store)
            except w.ExitTrap as e:
                exit_code = e.code
                status = "ok" if e.code == 0 else "exit"
            except w.Trap as e:
                exit_code = None
                code = e.trap_code
                trap = code.name if code is not None else "UNKNOWN"
                detail = (e.message or str(e))[:2000]
                status = {"OUT_OF_FUEL": "fuel_exhausted", "INTERRUPT": "timeout"}.get(trap, "trap")
            except w.WasmtimeError as e:
                exit_code, status, trap, detail = None, "error", type(e).__name__, str(e)[:2000]
        duration_ms = int((time.perf_counter() - t0) * 1000)
        if wd.reason == "timeout":  # stopped by the watchdog: same record as an epoch INTERRUPT trap
            exit_code, status, trap = None, "timeout", "INTERRUPT"
            detail = f"wall-clock timeout after {limits.timeout_s} s"
        elif wd.reason == "interrupted":
            exit_code, status, trap, detail = None, "interrupted", "KeyboardInterrupt", "interrupted by Ctrl-C"

        peak = None
        if inst is not None:
            try:
                peak = inst.exports(store)["memory"].data_len(store)
            except Exception:  # noqa: BLE001 - peak is informational
                peak = None
        if (status == "exit" and peak is not None and peak >= 0.75 * limits.memory_bytes
                and b"MemoryError" in bytes(err.tail)):
            status = "memory_limit"  # the cap surfaces as a Python MemoryError, not a trap

        fuel_used = None
        if status not in ("timeout", "interrupted"):
            try:
                fuel_used = limits.fuel - store.get_fuel()
            except Exception:  # noqa: BLE001
                fuel_used = None

        res = RunResult(
            run_id=run_id, status=status, exit_code=exit_code, trap=trap, fuel_used=fuel_used,
            duration_ms=duration_ms, memory_peak_bytes=peak,
            stdout=out.text(), stderr=err.text(), stdout_size=out.size, stderr_size=err.size,
            stdout_truncated=out.truncated, stderr_truncated=err.truncated,
            stdout_sha256=out.h.hexdigest(), stderr_sha256=err.h.hexdigest(),
            limits=limits.to_dict(), detail=detail,
        )
        if wd.sigint:  # also when Ctrl-C came just as the guest finished: the user asked to stop
            raise _CtrlC(res)
        return res

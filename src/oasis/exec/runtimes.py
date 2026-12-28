"""Sandbox runtimes: pinned CPython WASI builds, installed into OASIS_HOME/runtimes/<sha256[:16]>/.

A runtime is trusted only through hashes pinned in this file:
  * the release archive's sha256 (checked on download and on install), and
  * the sha256 of python.wasm and a digest over every file in the installed tree.

What is checked when, and the guarantee that gives:
  * python.wasm: hashed from the exact bytes that are compiled (sandbox._Engine.module), so a
    swapped binary is never run, and the compiled module stays in memory for the process.
  * The stdlib tree (read by the guest from disk at run time): fully re-hashed on the first
    load in a process, whenever its stat fingerprint (path, size, mtime, ctime, inode) changes,
    and at least every FULL_VERIFY_MAX_AGE_S seconds. Between full checks, a same-size edit
    that also restores the file's timestamps (possible for someone with write access to the
    runtimes directory, who could equally edit OASIS itself) can go unnoticed for at most that
    window. Any other added, removed or changed file is refused, not run.

Runtimes never live in git. Fetching, installing, verifying, quarantining a broken install,
moving a legacy-named install and pruning discarded trees are audited events (`runtime.fetch`,
`runtime.install`, `runtime.verify`, `runtime.quarantine`, `runtime.migrate`,
`runtime.prune.start` + `runtime.prune`). On Windows without long paths, an
install whose deepest file would exceed MAX_PATH is refused up front with a clear message.
See OASIS memory m_64220b71f7ff4c79 for why this build was chosen.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import sys
import time
import uuid
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

from ..canonical import canonical, sha256_hex
from ..identity import Session
from ..ledger import Ledger


class RuntimeError_(Exception):
    pass


@dataclass(frozen=True)
class RuntimeSpec:
    name: str
    version: str
    url: str
    asset: str
    archive_sha256: str
    archive_size: int
    wasm_sha256: str
    tree_sha256: str


PINNED: dict[str, RuntimeSpec] = {
    "cpython-3.15.3": RuntimeSpec(
        name="cpython-3.15.3",
        version="3.15.3 (wasm32-wasip1, wasi-sdk 33)",
        url="https://github.com/brettcannon/cpython-wasi-build/releases/download/v3.15.3/"
        "python-3.15.3-wasi_sdk-33.zip",
        asset="python-3.15.3-wasi_sdk-33.zip",
        archive_sha256="5c16423350e8ea3fc91d197ba17a3bff79e3ff17e4378c8e47f8f69be277ae09",
        archive_size=15_567_881,
        wasm_sha256="2b7e7e868a882c0ab926ff1c08ac0928c1185764267a56076588e6bdbac7c091",
        tree_sha256="c0178caa055910112fb6348d8590bb600d0c63530ff377009832babf2a38b238",  # 594 files
    ),
}
DEFAULT_RUNTIME = "cpython-3.15.3"


def spec(name: str = DEFAULT_RUNTIME) -> RuntimeSpec:
    try:
        return PINNED[name]
    except KeyError:
        raise RuntimeError_(f"unknown runtime {name!r}; pinned: {sorted(PINNED)}") from None


def file_sha256(path: Path) -> str:
    # hashlib.file_digest reads into one reused buffer: ~3x faster over the runtime tree than
    # reading fresh 1 MiB chunks (0.44 s vs 1.3 s warm on Windows), which every full verify pays
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def tree_digest(root: Path) -> str:
    """sha256 over canonical {posix relpath: file sha256} for every file under root.
    Any added, removed or changed file changes the digest. Symlinks are refused."""
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            if Path(dirpath, d).is_symlink():
                raise RuntimeError_(f"symlink in runtime tree: {Path(dirpath, d)}")
        for fn in filenames:
            p = Path(dirpath, fn)
            if p.is_symlink():
                raise RuntimeError_(f"symlink in runtime tree: {p}")
            files[p.relative_to(root).as_posix()] = file_sha256(p)
    return sha256_hex(canonical(files))


def stat_fingerprint(root: Path) -> str:
    """Cheap fingerprint (path, size, mtime, ctime, inode) of every file: catches most changes
    between full verifications without re-hashing ~75 MB. Not a substitute for tree_digest:
    on POSIX ctime cannot be set back with utime, but on Windows it is the creation time,
    which an in-place rewrite keeps (hence FULL_VERIFY_MAX_AGE_S)."""
    rows = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            st = Path(dirpath, fn).lstat()
            rows.append((Path(dirpath, fn).relative_to(root).as_posix(), st.st_size, st.st_mtime_ns,
                         st.st_ctime_ns, st.st_ino))
    return sha256_hex(canonical(sorted(rows)))


# A full verification (every file re-hashed) happens on the first load per process, when the
# stat fingerprint changes, and when the last full verification is older than this.
FULL_VERIFY_MAX_AGE_S = 60.0
FETCH_TIMEOUT_S = 60.0  # per socket operation: a stalled download fails instead of hanging

# runtime dir -> (verified runtime, stat fingerprint, monotonic time of the full verification)
_VERIFIED: dict[str, tuple["InstalledRuntime", str, float]] = {}

# Directory names are kept short because Windows refuses paths over 259 characters unless long
# paths are enabled, and the runtime's deepest file is ~91 characters below its directory.
# Identity is still the full pinned hashes, which are checked on every load.
DIR_HASH_CHARS = 16
MAX_PATH_WINDOWS = 259
LONGEST_ENTRY = {"cpython-3.15.3": 91}  # longest path inside the archive, chars

# Pruning: quarantined trees (.q-*, kept for inspection) and temp trees left by a crashed install
# (.t-*). A .t-* written to (anywhere in it) more recently than this may belong to an install
# still extracting, possibly from another OASIS home sharing the runtimes root, so it is kept.
# An install paused for longer (e.g. a sleeping machine) can lose its temp tree; it then fails
# its pin check instead of installing anything wrong.
PRUNE_TEMP_GRACE_S = 3600.0
_PRUNABLE = re.compile(r"^\.([qt])-[0-9a-f]{8}$")
_PINNED_DIR = re.compile(r"^[0-9a-f]{%d}$|^[0-9a-f]{64}$" % DIR_HASH_CHARS)


def _long_paths_enabled() -> bool:
    if os.name != "nt":
        return True
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as k:
            return winreg.QueryValueEx(k, "LongPathsEnabled")[0] == 1
    except OSError:
        return False


def check_path_length(root: Path, name: str = DEFAULT_RUNTIME) -> None:
    """Refuse up front, with a usable message, if the runtime would not fit under MAX_PATH."""
    if _long_paths_enabled():
        return
    longest = len(str(Path(root).resolve())) + 1 + DIR_HASH_CHARS + 1 + LONGEST_ENTRY.get(name, 100)
    if longest > MAX_PATH_WINDOWS:
        raise RuntimeError_(
            f"the runtimes directory {Path(root).resolve()} is too deep: the runtime's longest file "
            f"would need a {longest}-character path, and Windows allows {MAX_PATH_WINDOWS} unless long "
            "paths are enabled. Use a shorter OASIS home, set OASIS_RUNTIMES_DIR to a shorter "
            "directory, or enable Windows long paths (LongPathsEnabled=1)."
        )


def cache_dir() -> Path:
    """Per-user download cache shared by all OASIS instances ($OASIS_CACHE overrides)."""
    if env := os.environ.get("OASIS_CACHE"):
        return Path(env)
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "oasis"


def cached_archive(name: str = DEFAULT_RUNTIME) -> Path | None:
    """The pinned archive in the download cache, if present and intact."""
    s = spec(name)
    p = cache_dir() / s.asset
    if p.is_file() and p.stat().st_size == s.archive_size and file_sha256(p) == s.archive_sha256:
        return p
    return None


def fetch(name: str = DEFAULT_RUNTIME, opener=None) -> Path:
    """Download the pinned archive into the cache (no-op if already there). Only an
    archive whose sha256 matches the pin is kept."""
    s = spec(name)
    if (p := cached_archive(name)) is not None:
        return p
    if opener is None:
        import urllib.request

        def opener(url):
            return urllib.request.urlopen(url, timeout=FETCH_TIMEOUT_S)
    dest = cache_dir()
    dest.mkdir(parents=True, exist_ok=True)
    part = dest / f"{s.asset}.{uuid.uuid4().hex[:8]}.part"
    h, size = hashlib.sha256(), 0
    try:
        with opener(s.url) as resp, open(part, "wb") as out:
            while b := resp.read(1 << 20):
                size += len(b)
                if size > s.archive_size:
                    raise RuntimeError_(f"download exceeds pinned size {s.archive_size}")
                h.update(b)
                out.write(b)
        if h.hexdigest() != s.archive_sha256:
            raise RuntimeError_(f"download sha256 {h.hexdigest()} does not match pin {s.archive_sha256}")
        os.replace(part, dest / s.asset)
    finally:
        part.unlink(missing_ok=True)
    return dest / s.asset


def _safe_extract(zf: zipfile.ZipFile, target: Path) -> None:
    """Extract refusing absolute paths, '..', drive letters and symlink entries."""
    root = target.resolve()
    for info in zf.infolist():
        name = info.filename
        pp = PurePosixPath(name)
        if pp.is_absolute() or ".." in pp.parts or ":" in name or "\\" in name:
            raise RuntimeError_(f"unsafe path in archive: {name!r}")
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise RuntimeError_(f"symlink entry in archive: {name!r}")
        dest = (root / pp).resolve()
        if dest != root and root not in dest.parents:
            raise RuntimeError_(f"archive entry escapes target: {name!r}")
        if info.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(dest, "wb") as out:
            shutil.copyfileobj(src, out, 1 << 20)


def _st_is_link(st: os.stat_result) -> bool:
    """From an lstat result: a symlink, or on Windows any reparse point (directory junctions
    included). Works on Python 3.11, which has no os.path.isjunction / DirEntry.is_junction."""
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0)
                                            & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _is_link(path: Path) -> bool:
    """A symlink or (Windows) junction / reparse point: never followed, never pruned."""
    try:
        return _st_is_link(os.lstat(path))
    except FileNotFoundError:
        return False


def _tree_stats(root: Path) -> tuple[int, float]:
    """(total file size, newest mtime of any entry) under root, root included, without following
    symlinks or junctions (so a link loop cannot make it run away)."""
    total, newest, stack = 0, 0.0, [root]
    try:
        newest = os.lstat(root).st_mtime
    except OSError:
        pass
    while stack:
        try:
            with os.scandir(stack.pop()) as it:
                for e in it:
                    st = e.stat(follow_symlinks=False)
                    newest = max(newest, st.st_mtime)
                    if _st_is_link(st):
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        stack.append(Path(e.path))
                    else:
                        total += st.st_size
        except OSError:
            continue  # vanished or unreadable: an estimate only
    return total, newest


def _tree_bytes(root: Path) -> int:
    return _tree_stats(root)[0]


def _make_writable(p: str) -> None:
    """Windows: clear the read-only attribute of p itself, never of what a link points to."""
    if _is_link(Path(p)):
        if sys.version_info >= (3, 13):  # follow_symlinks=False is supported on Windows from 3.13
            os.chmod(p, stat.S_IWRITE, follow_symlinks=False)
        return
    os.chmod(p, stat.S_IWRITE)


def _unlock_dirs(root: Path) -> None:
    """POSIX: removing an entry needs write and search permission on the directory holding it,
    so give the owner rwx on every real directory of the tree first (read-only or 0o000 trees).
    Links are never followed or chmod-ed. A directory swapped for a link between the lstat and
    the chmod would be followed: someone able to do that can write to the runtimes root, and so
    could equally edit OASIS itself."""
    stack = [str(root)]
    while stack:
        d = stack.pop()
        try:
            st = os.lstat(d)
            if _st_is_link(st) or not stat.S_ISDIR(st.st_mode):
                continue
            if stat.S_IMODE(st.st_mode) & stat.S_IRWXU != stat.S_IRWXU:
                os.chmod(d, stat.S_IMODE(st.st_mode) | stat.S_IRWXU)
            with os.scandir(d) as it:
                stack.extend(e.path for e in it if e.is_dir(follow_symlinks=False))
        except OSError:
            continue  # rmtree reports what really could not be removed


def _remove_tree(path: Path) -> list[str]:
    """Delete a tree without following links inside it (shutil.rmtree removes the link itself).
    Read-only entries: on POSIX the directories are made writable first (_unlock_dirs); on
    Windows a failed unlink/rmdir is retried once after clearing that entry's own read-only
    attribute. Nothing else is retried, and nothing is chmod-ed through a link. Returns the
    errors; a part removed meanwhile by someone else is not an error. On Windows,
    shutil.rmtree cannot rule out a directory being swapped for a junction while it runs
    (shutil.rmtree.avoids_symlink_attacks is False); that needs write access to the runtimes
    root, which already allows editing what OASIS runs."""
    errors: list[str] = []

    def onexc(fn, p, exc):
        if isinstance(exc, FileNotFoundError):
            return
        if isinstance(exc, PermissionError) and os.name == "nt" and fn in (os.unlink, os.remove, os.rmdir):
            try:
                _make_writable(p)
                fn(p)
                return
            except FileNotFoundError:
                return
            except OSError as again:
                exc = again
        errors.append(f"{type(exc).__name__}: {exc}"[:300])

    if os.name != "nt":
        _unlock_dirs(path)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=onexc)
    else:  # pragma: no cover - 3.11
        shutil.rmtree(path, onerror=lambda fn, p, info: onexc(fn, p, info[1]))
    return errors


@dataclass(frozen=True)
class InstalledRuntime:
    name: str
    path: Path
    wasm: Path
    lib: Path
    wasm_sha256: str
    tree_sha256: str

    def to_dict(self) -> dict:
        d = asdict(self)
        return {k: str(v) if isinstance(v, Path) else v for k, v in d.items()}


class RuntimeStore:
    def __init__(self, ledger: Ledger, root: Path | None = None):
        self.ledger = ledger
        self.root = Path(root or ledger.cfg.runtimes_dir)

    def _dir(self, s: RuntimeSpec) -> Path:
        return self.root / s.archive_sha256[:DIR_HASH_CHARS]

    def _legacy_dir(self, s: RuntimeSpec) -> Path:
        """Directory name used before 2026-12-23 (full 64-char hash), migrated by install()."""
        return self.root / s.archive_sha256

    def _migrate_legacy(self, session: Session, name: str) -> bool:
        """Move a legacy-named install to the short name (audited). It is then fully verified
        like any existing install, so a damaged legacy tree is quarantined and replaced."""
        s = spec(name)
        legacy, final = self._legacy_dir(s), self._dir(s)
        if final.exists() or not legacy.is_dir():
            return False
        os.replace(legacy, final)
        _VERIFIED.pop(str(legacy.resolve()), None)
        self.ledger.append(
            session.signer,
            "runtime.migrate",
            attrs={"runtime": name, "archive_sha256": s.archive_sha256,
                   "from": legacy.name, "to": final.name},
            session_id=session.session_id,
        )
        return True

    def installed(self, name: str = DEFAULT_RUNTIME) -> bool:
        return (self._dir(spec(name)) / "python.wasm").is_file()

    def fetch(self, session: Session, name: str = DEFAULT_RUNTIME, opener=None) -> dict:
        """Download the pinned archive into the shared cache (if not already there) and record
        `runtime.fetch`."""
        s = spec(name)
        downloaded = cached_archive(name) is None
        path = fetch(name, opener)
        entry = self.ledger.append(
            session.signer,
            "runtime.fetch",
            attrs={"runtime": name, "archive_sha256": s.archive_sha256, "url": s.url, "downloaded": downloaded},
            session_id=session.session_id,
        )
        return {"runtime": name, "archive": str(path), "sha256": s.archive_sha256,
                "downloaded": downloaded, "seq": entry.seq}

    def verify(self, session: Session, name: str = DEFAULT_RUNTIME) -> dict:
        """Full re-verification against the pins, recorded as `runtime.verify` (pass or fail)."""
        s = spec(name)
        try:
            rt = self.get(name, reverify=True)
        except RuntimeError_ as exc:
            self.ledger.append(session.signer, "runtime.verify",
                               attrs={"runtime": name, "tree_sha256": s.tree_sha256, "ok": False},
                               payload={"error": str(exc)}, session_id=session.session_id)
            raise
        entry = self.ledger.append(session.signer, "runtime.verify",
                                   attrs={"runtime": name, "tree_sha256": s.tree_sha256, "ok": True},
                                   session_id=session.session_id)
        return {"ok": True, "seq": entry.seq, **rt.to_dict()}

    def _quarantine(self, session: Session, name: str, final: Path, reason: str) -> Path:
        """Move a broken install aside (kept for inspection, never loaded) and record it."""
        s = spec(name)
        dest = self.root / f".q-{uuid.uuid4().hex[:8]}"  # short: keeps nested paths under MAX_PATH
        os.replace(final, dest)
        _VERIFIED.pop(str(final.resolve()), None)
        self.ledger.append(
            session.signer,
            "runtime.quarantine",
            attrs={"runtime": name, "archive_sha256": s.archive_sha256, "moved_to": dest.name},
            payload={"reason": reason},
            session_id=session.session_id,
        )
        return dest

    def install(self, session: Session, archive: Path | None = None, name: str = DEFAULT_RUNTIME) -> dict:
        """Verify the archive against its pin, extract it, verify the tree against its pins,
        then record `runtime.install`. Idempotent: an intact existing install is reused, and a
        partial or damaged one is quarantined (moved aside, audited) and replaced."""
        s = spec(name)
        final = self._dir(s)
        migrated = self._migrate_legacy(session, name)
        broken: str | None = None
        if final.exists():
            try:
                rt = self.get(name, reverify=True)
                reason = "migrated from the legacy directory name" if migrated else "already installed"
                return {"installed": False, "reason": reason, **rt.to_dict()}
            except RuntimeError_ as exc:
                broken = str(exc)
        check_path_length(self.root, name)
        downloaded = archive is None and cached_archive(name) is None
        archive = Path(archive) if archive else fetch(name)
        got = file_sha256(archive)
        if got != s.archive_sha256:
            raise RuntimeError_(f"archive sha256 {got} does not match pin {s.archive_sha256} for {name}")

        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.root / f".t-{uuid.uuid4().hex[:8]}"  # not longer than the final name
        try:
            with zipfile.ZipFile(archive) as zf:
                _safe_extract(zf, tmp)
            wasm_sha, tree_sha = file_sha256(tmp / "python.wasm"), tree_digest(tmp)
            if (wasm_sha, tree_sha) != (s.wasm_sha256, s.tree_sha256):
                raise RuntimeError_(
                    f"extracted runtime does not match pins (wasm {wasm_sha}, tree {tree_sha}) for {name}"
                )
            quarantined = None
            if broken is not None and final.exists():
                try:  # another process may have replaced the broken install while we extracted
                    rt = self.get(name, reverify=True)
                    return {"installed": False, "reason": "installed concurrently", **rt.to_dict()}
                except RuntimeError_:
                    quarantined = self._quarantine(session, name, final, broken)
            try:
                os.replace(tmp, final)
            except OSError:
                if not final.exists():
                    raise
                # another process installed it first: reuse theirs if it is intact
                rt = self.get(name, reverify=True)
                return {"installed": False, "reason": "installed concurrently", **rt.to_dict()}
        finally:
            if tmp.exists():
                shutil.rmtree(tmp, ignore_errors=True)
        try:
            entry = self.ledger.append(
                session.signer,
                "runtime.install",
                attrs={
                    "runtime": name,
                    "archive_sha256": s.archive_sha256,
                    "wasm_sha256": s.wasm_sha256,
                    "tree_sha256": s.tree_sha256,
                    "url": s.url,
                    "downloaded": downloaded,
                    "replaced_broken": quarantined.name if quarantined else None,
                },
                session_id=session.session_id,
            )
        except BaseException:
            shutil.rmtree(final, ignore_errors=True)  # nothing unaudited stays installed
            raise
        rt = self.get(name)
        out = {"installed": True, "seq": entry.seq, **rt.to_dict()}
        if quarantined:
            out["quarantined"] = str(quarantined)
        return out

    def get(self, name: str = DEFAULT_RUNTIME, reverify: bool = False) -> InstalledRuntime:
        """The installed runtime, verified against its pins: fully on the first load per process,
        then by stat fingerprint. A changed fingerprint, a full verification older than
        FULL_VERIFY_MAX_AGE_S, or reverify=True forces a full verify."""
        s = spec(name)
        d = self._dir(s)
        wasm = d / "python.wasm"
        key = str(d.resolve())
        if not wasm.is_file():
            _VERIFIED.pop(key, None)
            raise RuntimeError_(
                f"runtime {name} is not installed (or is incomplete) at {d}; run `oasis runtime install`")
        fp = stat_fingerprint(d)
        cached = _VERIFIED.get(key)
        if (cached is not None and not reverify and cached[1] == fp
                and time.monotonic() - cached[2] < FULL_VERIFY_MAX_AGE_S):
            return cached[0]
        _VERIFIED.pop(key, None)
        fix = "run `oasis runtime install` to quarantine and replace it"
        if file_sha256(wasm) != s.wasm_sha256:
            raise RuntimeError_(f"runtime {name}: python.wasm at {d} does not match its pinned sha256; {fix}")
        if tree_digest(d) != s.tree_sha256:
            raise RuntimeError_(f"runtime {name}: installed files at {d} differ from the pinned tree; {fix}")
        rt = InstalledRuntime(name, d, wasm, d / "lib", s.wasm_sha256, s.tree_sha256)
        _VERIFIED[key] = (rt, fp, time.monotonic())
        return rt

    def prune_plan(self, now: float | None = None) -> dict:
        """What `prune` would remove (`remove`) and what it keeps on purpose (`kept`). Only
        `.q-*` and `.t-*` directories directly under the runtimes root are ever candidates."""
        now = time.time() if now is None else now
        pinned = {n for s in PINNED.values()  # current and legacy names (install() migrates the latter)
                  for n in (s.archive_sha256[:DIR_HASH_CHARS], s.archive_sha256)}
        remove, kept = [], []
        try:
            entries = sorted(self.root.iterdir(), key=lambda p: p.name)
        except FileNotFoundError:
            entries = []
        for p in entries:
            m = _PRUNABLE.match(p.name)
            if m is None:
                if _PINNED_DIR.match(p.name) and p.name not in pinned:
                    kept.append({"name": p.name, "reason": "install not pinned by this OASIS version "
                                 "(another home sharing this root may use it); not pruned"})
                continue
            if _is_link(p) or not p.is_dir():
                kept.append({"name": p.name, "reason": "not a plain directory (link or file); not touched"})
                continue
            kind = "quarantined" if m.group(1) == "q" else "temp"
            size, newest = _tree_stats(p)
            if not newest:
                continue  # vanished meanwhile
            # age = since the last write ANYWHERE in the tree (a directory's own mtime does not
            # change when files deeper down are written); a timestamp in the future (another
            # machine's clock on a shared root) counts as age 0, i.e. young
            age = max(0.0, now - newest)
            if kind == "temp" and age < PRUNE_TEMP_GRACE_S:
                kept.append({"name": p.name, "reason": f"temp tree written to less than {PRUNE_TEMP_GRACE_S:.0f} s "
                             "ago (an install may still be extracting)"})
                continue
            item = {"name": p.name, "kind": kind, "bytes": size, "age_s": int(age)}
            if kind == "quarantined":
                q = self.ledger.find("runtime.quarantine", moved_to=p.name)
                item["quarantine_seq"] = q[-1].seq if q else None  # None: quarantined by another home
            remove.append(item)
        return {"remove": remove, "bytes": sum(i["bytes"] for i in remove), "kept": kept}

    def prune(self, session: Session, dry_run: bool = False) -> dict:
        """Delete quarantined trees and abandoned temp trees (see prune_plan). The plan is
        recorded as `runtime.prune.start` before anything is deleted, and the outcome as
        `runtime.prune` (start_seq, removed, failed, bytes_freed; error texts in the payload),
        so nothing is removed unaudited. The outcome is written even when a removal raises or the
        prune is interrupted (then `interrupted` is true and the interruption is re-raised): it
        is read from the disk afterwards, so each target is `removed` (gone) or `failed` (still
        there; a later prune retries it). A dry run, or a plan with nothing to remove, records
        nothing."""
        plan = self.prune_plan()
        if dry_run or not plan["remove"]:
            return {"dry_run": dry_run, "removed": [], "bytes_freed": 0, **plan}
        start = self.ledger.append(
            session.signer, "runtime.prune.start",
            attrs={"targets": plan["remove"], "bytes": plan["bytes"]},
            session_id=session.session_id,
        )
        errors: dict[str, list[str]] = {}
        interrupted = False
        try:
            for item in plan["remove"]:
                p = self.root / item["name"]
                try:
                    errs = [] if _is_link(p) else _remove_tree(p)  # re-checked: swapped for a link meanwhile
                except Exception as exc:  # noqa: BLE001 - recorded, and the other targets still go
                    errs = [f"{type(exc).__name__}: {exc}"[:300]]
                if errs:
                    errors[item["name"]] = errs
        except BaseException:
            interrupted = True
            raise
        finally:
            removed, failed, freed = [], [], 0
            for item in plan["remove"]:
                if os.path.lexists(self.root / item["name"]):
                    failed.append(item["name"])
                    errors.setdefault(item["name"], ["still present" if not interrupted else "not attempted"])
                else:
                    removed.append(item["name"])
                    freed += item["bytes"]
            errors = {n: e for n, e in errors.items() if n in failed}
            attrs = {"start_seq": start.seq, "removed": removed, "failed": failed, "bytes_freed": freed}
            if interrupted:
                attrs["interrupted"] = True
            end = self.ledger.append(
                session.signer, "runtime.prune", attrs=attrs,
                payload={"errors": errors} if errors else None,
                session_id=session.session_id,
            )
        return {"dry_run": False, "start_seq": start.seq, "seq": end.seq, "removed": removed,
                "failed": [{"name": n, "errors": errors[n]} for n in failed], "bytes_freed": freed,
                "kept": plan["kept"]}

    def list(self) -> list[dict]:
        out = []
        for name, s in PINNED.items():
            out.append({"runtime": name, "version": s.version, "installed": self.installed(name),
                        "path": str(self._dir(s))})
        return out

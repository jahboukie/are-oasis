"""L2 runtimes: pinned archives, safe extraction, audited install, tamper detection at load.

Install, tamper, quarantine and migration logic is tested on `fake_runtime` (a tiny runtime pinned
per test): the real 594-file tree costs ~10 s per fresh copy on Windows. The real archive is
checked against every pin in memory, and the shared real install (`wasi_install`) is read-only."""

import contextlib
import hashlib
import io
import warnings
import zipfile
from pathlib import PurePosixPath

import pytest
from conftest import real_archive

from oasis.canonical import canonical, sha256_hex
from oasis.exec import runtimes
from oasis.exec.runtimes import RuntimeError_, RuntimeStore, _safe_extract


@contextlib.contextmanager
def warnings_as_errors():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        yield


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.mark.parametrize("name", ["../evil.txt", "/abs.txt", "a/../../evil.txt", "C:/evil.txt", "a\\..\\..\\evil.txt"])
def test_safe_extract_refuses_escaping_entries(tmp_path, name):
    data = _zip({"ok.txt": b"fine", name: b"bad"})
    with zipfile.ZipFile(io.BytesIO(data)) as zf, pytest.raises(RuntimeError_):
        _safe_extract(zf, tmp_path / "t")
    assert not (tmp_path / "evil.txt").exists()


def test_unknown_runtime_refused():
    with pytest.raises(RuntimeError_, match="unknown runtime"):
        runtimes.spec("cpython-9.9")


def test_fetch_refuses_wrong_bytes(tmp_path, monkeypatch):
    monkeypatch.setenv("OASIS_CACHE", str(tmp_path / "cache"))

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    with pytest.raises(RuntimeError_, match="does not match pin"):
        runtimes.fetch(opener=lambda url: Resp(b"not the runtime"))
    assert list((tmp_path / "cache").iterdir()) == []  # no partial or bad file left behind


def test_install_refuses_unpinned_archive(rt, agent, tmp_path):
    bad = tmp_path / "bad.zip"
    bad.write_bytes(_zip({"python.wasm": b"\0asm"}))
    store = RuntimeStore(rt.ledger, tmp_path / "runtimes")
    head = rt.ledger.head().seq
    with pytest.raises(RuntimeError_, match="does not match pin"):
        store.install(agent, bad)
    assert rt.ledger.head().seq == head
    assert not any((tmp_path / "runtimes").glob("*/python.wasm"))


def test_install_is_audited_and_idempotent(fake_runtime, rt, agent, tmp_path):
    name, s = fake_runtime["name"], fake_runtime["spec"]
    store = RuntimeStore(rt.ledger, tmp_path / "runtimes")
    res = store.install(agent, fake_runtime["archive"], name)
    assert res["installed"] is True
    e = rt.ledger.entry(res["seq"])
    assert e.action == "runtime.install" and e.agent == "Tester" and e.attrs["runtime"] == name
    assert e.attrs["archive_sha256"] == s.archive_sha256 and e.attrs["tree_sha256"] == s.tree_sha256
    assert (store._dir(s) / "lib" / "python3.15" / "keyword.py").read_bytes() == \
        fake_runtime["files"]["lib/python3.15/keyword.py"]
    assert (store._dir(s) / "lib" / "python3.15" / "site-packages").is_dir()  # a directory entry

    head = rt.ledger.head().seq
    again = store.install(agent, fake_runtime["archive"], name)
    assert again["installed"] is False and again["reason"] == "already installed"
    assert rt.ledger.head().seq == head  # nothing new installed, nothing recorded


def test_the_real_archive_matches_every_pin():
    """Checked from the zip in memory: no 594-file copy on disk for Defender to scan."""
    archive = real_archive()
    s = runtimes.spec()
    assert archive.stat().st_size == s.archive_size and runtimes.file_sha256(archive) == s.archive_sha256
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        files = {PurePosixPath(i.filename).as_posix(): hashlib.sha256(zf.read(i)).hexdigest()
                 for i in infos if not i.is_dir()}
    assert files["python.wasm"] == s.wasm_sha256 and len(files) == 594
    assert sha256_hex(canonical(files)) == s.tree_sha256
    # the kinds of entry fake_runtime must model for its install tests to stand in for this one
    assert sum(i.is_dir() for i in infos) == 60
    assert not any((i.external_attr >> 16) & 0o170000 == 0o120000 for i in infos)  # no symlinks


def test_extraction_creates_directory_entries_and_files(tmp_path):
    archive = tmp_path / "a.zip"
    archive.write_bytes(_zip({"lib/": b"", "lib/empty/": b"", "lib/x.py": b"x", "top.txt": b"t"}))
    with zipfile.ZipFile(archive) as zf:
        _safe_extract(zf, tmp_path / "out")
    assert (tmp_path / "out" / "lib" / "empty").is_dir()
    assert (tmp_path / "out" / "lib" / "x.py").read_bytes() == b"x"
    assert (tmp_path / "out" / "top.txt").read_bytes() == b"t"


def test_the_shared_real_runtime_is_installed_and_verified(wasi_install, rt, agent):
    res = wasi_install["result"]
    # persistent and shared: reused, or installed by this session or by one starting at the same time
    assert res["installed"] is True or res["reason"] in ("already installed", "installed concurrently")
    store = RuntimeStore(rt.ledger, wasi_install["root"])
    assert store.get(reverify=True).tree_sha256 == runtimes.spec().tree_sha256
    head = rt.ledger.head().seq
    assert store.install(agent, wasi_install["archive"])["installed"] is False
    assert rt.ledger.head().seq == head


def test_tampered_runtime_is_refused(fake_runtime, rt, agent, tmp_path):
    name = fake_runtime["name"]
    store = RuntimeStore(rt.ledger, tmp_path / "runtimes")
    store.install(agent, fake_runtime["archive"], name)
    rt_dir = store.get(name).path
    planted = rt_dir / "lib" / "python3.15" / "sitecustomize.py"
    wasm = rt_dir / "python.wasm"
    original = wasm.read_bytes()

    planted.write_text("print('pwned')")
    with pytest.raises(RuntimeError_, match="pinned tree"):
        store.get(name)  # stat fingerprint changed -> full verify, no reverify flag needed
    planted.unlink()
    store.get(name, reverify=True)

    flipped = bytearray(original)
    flipped[-1] ^= 0xFF
    wasm.write_bytes(bytes(flipped))
    with pytest.raises(RuntimeError_, match="python.wasm"):
        store.get(name)


def test_fetch_uses_a_timeout_and_is_audited(rt, agent, tmp_path, monkeypatch):
    import urllib.request

    monkeypatch.setenv("OASIS_CACHE", str(tmp_path / "cache"))
    seen = {}

    def fake_urlopen(url, timeout=None):
        seen["timeout"] = timeout
        raise TimeoutError("stalled")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(TimeoutError):
        runtimes.fetch()
    assert seen["timeout"] == runtimes.FETCH_TIMEOUT_S

    s = runtimes.spec()
    (tmp_path / "cache").mkdir(exist_ok=True)
    monkeypatch.setattr(runtimes, "cached_archive", lambda name=None: tmp_path / "cache" / s.asset)
    res = RuntimeStore(rt.ledger, tmp_path / "runtimes").fetch(agent)
    e = rt.ledger.entry(res["seq"])
    assert e.action == "runtime.fetch" and e.agent == "Tester" and e.attrs["downloaded"] is False


def test_same_size_edit_with_restored_mtime_is_caught_by_periodic_full_verify(fake_runtime, rt, agent,
                                                                              tmp_path, monkeypatch):
    import os

    name = fake_runtime["name"]
    store = RuntimeStore(rt.ledger, tmp_path / "runtimes")
    store.install(agent, fake_runtime["archive"], name)
    target = store.get(name, reverify=True).lib / "python3.15" / "keyword.py"
    original, st = target.read_bytes(), target.stat()
    target.write_bytes(original.replace(b"kwlist", b"KWLIST", 1))  # same length
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
    monkeypatch.setattr(runtimes, "FULL_VERIFY_MAX_AGE_S", 0.0)
    with pytest.raises(RuntimeError_, match="pinned tree"):
        store.get(name)


def test_broken_install_is_quarantined_and_replaced(fake_runtime, rt, agent, tmp_path):
    name = fake_runtime["name"]
    root = tmp_path / "runtimes"
    store = RuntimeStore(rt.ledger, root)
    partial = store._dir(fake_runtime["spec"])
    (partial / "lib").mkdir(parents=True)  # e.g. killed mid-way, or python.wasm deleted
    with pytest.raises(RuntimeError_, match="not installed"):
        store.get(name)

    res = store.install(agent, fake_runtime["archive"], name)
    assert res["installed"] is True and "quarantined" in res
    q = rt.ledger.tail(5, None, "runtime.quarantine")
    assert len(q) == 1 and q[0].agent == "Tester"
    assert rt.ledger.entry(res["seq"]).attrs["replaced_broken"] == q[0].attrs["moved_to"]
    assert (root / q[0].attrs["moved_to"] / "lib").is_dir()  # kept for inspection
    store.get(name, reverify=True)


def test_a_broken_install_repaired_meanwhile_is_not_quarantined(fake_runtime, rt, agent, tmp_path, monkeypatch):
    """Two installers both find the install broken; the first replaces it while the second is still
    extracting. The second must not move the now-good install aside."""
    import shutil

    name, s = fake_runtime["name"], fake_runtime["spec"]
    store = RuntimeStore(rt.ledger, tmp_path / "runtimes")
    final = store._dir(s)
    (final / "lib").mkdir(parents=True)  # broken
    real_extract = runtimes._safe_extract

    def extract_while_another_installer_repairs(zf, target):
        real_extract(zf, target)
        shutil.rmtree(final)
        real_extract(zf, final)  # the other installer's good tree lands meanwhile

    monkeypatch.setattr(runtimes, "_safe_extract", extract_while_another_installer_repairs)
    head = rt.ledger.head().seq
    res = store.install(agent, fake_runtime["archive"], name)
    assert res["installed"] is False and res["reason"] == "installed concurrently"
    assert rt.ledger.head().seq == head  # no quarantine, no install recorded by the loser
    assert not list(store.root.glob(".q-*")) and not list(store.root.glob(".t-*"))
    store.get(name, reverify=True)


def test_damage_to_the_shared_runtime_found_at_session_start_is_a_warning(fake_runtime, rt, agent, tmp_path):
    from conftest import prepare_shared_runtime

    name = fake_runtime["name"]
    o = RuntimeStore(rt.ledger, tmp_path / "runtimes")
    o.install(agent, fake_runtime["archive"], name)
    old_q = o.root / ".q-0000aaaa"  # left by an earlier session
    (old_q / "lib").mkdir(parents=True)
    (o._dir(fake_runtime["spec"]) / "lib" / "planted.py").write_text("x")  # changed by a killed session

    class Rt:  # prepare_shared_runtime only needs .runtimes
        runtimes = o

    with pytest.warns(UserWarning, match="was damaged"):
        res = prepare_shared_runtime(Rt, agent, fake_runtime["archive"], name)
    assert res["installed"] is True and not old_q.exists()  # earlier leftovers pruned
    o.get(name, reverify=True)
    with warnings_as_errors():
        assert prepare_shared_runtime(Rt, agent, fake_runtime["archive"], name)["reason"] == "already installed"


def test_concurrent_install_reuses_the_winner(fake_runtime, rt, agent, tmp_path, monkeypatch):
    name = fake_runtime["name"]
    root = tmp_path / "runtimes"
    store = RuntimeStore(rt.ledger, root)
    real_replace = runtimes.os.replace

    def racing_replace(src, dst):
        # Another installer puts an identical tree at dst first (simulated by moving ours),
        # so our own rename then fails.
        real_replace(src, dst)
        raise FileExistsError(183, "Cannot create a file when that file already exists", str(dst))

    monkeypatch.setattr(runtimes.os, "replace", racing_replace)
    head = rt.ledger.head().seq
    res = store.install(agent, fake_runtime["archive"], name)
    assert res["installed"] is False and res["reason"] == "installed concurrently"
    assert rt.ledger.head().seq == head
    assert not list(root.glob(".t-*"))


def test_runtime_cli_requires_an_agent(tmp_path, monkeypatch):
    from oasis.cli import main

    monkeypatch.delenv("OASIS_AGENT", raising=False)
    for cmd in ("fetch", "list", "verify", "install"):
        with pytest.raises(SystemExit, match="--agent"):
            main(["--home", str(tmp_path / ".oasis"), "runtime", cmd])


def test_longest_entry_pin_matches_the_archive():
    with zipfile.ZipFile(real_archive()) as zf:
        longest = max(len(i.filename) for i in zf.infolist())
    assert runtimes.LONGEST_ENTRY[runtimes.DEFAULT_RUNTIME] == longest


def test_too_deep_runtimes_dir_is_refused_up_front(rt, agent, tmp_path, monkeypatch):
    monkeypatch.setattr(runtimes, "_long_paths_enabled", lambda: False)
    deep = tmp_path / ("d" * 200)
    store = RuntimeStore(rt.ledger, deep)
    head = rt.ledger.head().seq
    with pytest.raises(RuntimeError_, match="too deep.*OASIS_RUNTIMES_DIR"):
        store.install(agent, real_archive())
    assert rt.ledger.head().seq == head and not deep.exists()
    runtimes.check_path_length(tmp_path / "short")  # a short root passes
    monkeypatch.setattr(runtimes, "_long_paths_enabled", lambda: True)
    runtimes.check_path_length(deep)  # with long paths enabled, depth is not limited


def test_legacy_directory_name_is_migrated(fake_runtime, rt, agent, tmp_path):
    import os

    name, s = fake_runtime["name"], fake_runtime["spec"]
    store = RuntimeStore(rt.ledger, tmp_path / "runtimes")
    store.install(agent, fake_runtime["archive"], name)
    final, legacy = store._dir(s), store._legacy_dir(s)
    os.replace(final, legacy)  # simulate an install made before the short names
    with pytest.raises(RuntimeError_, match="not installed"):
        store.get(name)
    res = store.install(agent, fake_runtime["archive"], name)
    assert res["installed"] is False and res["reason"].startswith("migrated")
    m = rt.ledger.tail(5, None, "runtime.migrate")
    assert len(m) == 1 and m[0].attrs["from"] == legacy.name and m[0].attrs["to"] == final.name
    assert final.is_dir() and not legacy.exists()
    assert store.install(agent, fake_runtime["archive"], name)["reason"] == "already installed"
    store.get(name, reverify=True)

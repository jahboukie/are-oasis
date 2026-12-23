"""L2 runtimes: pinned archives, safe extraction, audited install, tamper detection at load."""

import io
import zipfile

import pytest

from oasis.exec import runtimes
from oasis.exec.runtimes import RuntimeError_, RuntimeStore, _safe_extract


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


def test_install_is_audited_and_idempotent(wasi_install, rt, agent):
    from oasis.config import Config
    from oasis.runtime import Oasis

    res = wasi_install["result"]
    assert res["installed"] is True
    with Oasis(cfg=Config(home=wasi_install["home"], tsa_urls=["http://fake-tsa.test"])) as o:
        e = o.ledger.entry(res["seq"])
    assert e.action == "runtime.install" and e.agent == "Installer"
    assert e.attrs["archive_sha256"] == runtimes.spec().archive_sha256
    assert e.attrs["tree_sha256"] == runtimes.spec().tree_sha256

    store = RuntimeStore(rt.ledger, wasi_install["root"])
    head = rt.ledger.head().seq
    again = store.install(agent, wasi_install["archive"])
    assert again["installed"] is False
    assert rt.ledger.head().seq == head  # nothing new installed, nothing recorded


def test_tampered_runtime_is_refused(wasi_install, rt):
    store = RuntimeStore(rt.ledger, wasi_install["root"])
    rt_dir = store.get().path
    planted = rt_dir / "lib" / "python3.15" / "sitecustomize.py"
    wasm = rt_dir / "python.wasm"
    original = wasm.read_bytes()
    try:
        planted.write_text("print('pwned')")
        with pytest.raises(RuntimeError_, match="pinned tree"):
            store.get()  # stat fingerprint changed -> full verify, no reverify flag needed
        planted.unlink()
        store.get(reverify=True)

        flipped = bytearray(original)
        flipped[-1] ^= 0xFF
        wasm.write_bytes(bytes(flipped))
        with pytest.raises(RuntimeError_, match="python.wasm"):
            store.get()
    finally:
        planted.unlink(missing_ok=True)
        wasm.write_bytes(original)
    store.get(reverify=True)  # shared runtime is intact again for other tests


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


def test_same_size_edit_with_restored_mtime_is_caught_by_periodic_full_verify(wasi_install, rt, monkeypatch):
    import os

    store = RuntimeStore(rt.ledger, wasi_install["root"])
    target = store.get(reverify=True).lib / "python3.15" / "keyword.py"
    original, st = target.read_bytes(), target.stat()
    try:
        target.write_bytes(original.replace(b"kwlist", b"KWLIST", 1))  # same length
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
        monkeypatch.setattr(runtimes, "FULL_VERIFY_MAX_AGE_S", 0.0)
        with pytest.raises(RuntimeError_, match="pinned tree"):
            store.get()
    finally:
        target.write_bytes(original)
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
    store.get(reverify=True)


def test_broken_install_is_quarantined_and_replaced(wasi_install, rt, agent, tmp_path):
    root = tmp_path / "runtimes"
    store = RuntimeStore(rt.ledger, root)
    partial = store._dir(runtimes.spec())
    (partial / "lib").mkdir(parents=True)  # e.g. killed mid-way, or python.wasm deleted
    with pytest.raises(RuntimeError_, match="not installed"):
        store.get()

    res = store.install(agent, wasi_install["archive"])
    assert res["installed"] is True and "quarantined" in res
    q = rt.ledger.tail(5, None, "runtime.quarantine")
    assert len(q) == 1 and q[0].agent == "Tester"
    assert rt.ledger.entry(res["seq"]).attrs["replaced_broken"] == q[0].attrs["moved_to"]
    assert (root / q[0].attrs["moved_to"] / "lib").is_dir()  # kept for inspection
    store.get(reverify=True)


def test_concurrent_install_reuses_the_winner(wasi_install, rt, agent, tmp_path, monkeypatch):
    root = tmp_path / "runtimes"
    store = RuntimeStore(rt.ledger, root)
    real_replace = runtimes.os.replace

    def racing_replace(src, dst):
        # Another installer puts an identical tree at dst first (simulated by moving ours,
        # which avoids hashing a second cold 76 MB copy), so our own rename then fails.
        real_replace(src, dst)
        raise FileExistsError(183, "Cannot create a file when that file already exists", str(dst))

    monkeypatch.setattr(runtimes.os, "replace", racing_replace)
    head = rt.ledger.head().seq
    res = store.install(agent, wasi_install["archive"])
    assert res["installed"] is False and res["reason"] == "installed concurrently"
    assert rt.ledger.head().seq == head
    assert not list(root.glob(".t-*"))


def test_runtime_cli_requires_an_agent(tmp_path, monkeypatch):
    from oasis.cli import main

    monkeypatch.delenv("OASIS_AGENT", raising=False)
    for cmd in ("fetch", "list", "verify", "install"):
        with pytest.raises(SystemExit, match="--agent"):
            main(["--home", str(tmp_path / ".oasis"), "runtime", cmd])


def test_longest_entry_pin_matches_the_archive(wasi_install):
    with zipfile.ZipFile(wasi_install["archive"]) as zf:
        longest = max(len(i.filename) for i in zf.infolist())
    assert runtimes.LONGEST_ENTRY[runtimes.DEFAULT_RUNTIME] == longest


def test_too_deep_runtimes_dir_is_refused_up_front(wasi_install, rt, agent, tmp_path, monkeypatch):
    monkeypatch.setattr(runtimes, "_long_paths_enabled", lambda: False)
    deep = tmp_path / ("d" * 200)
    store = RuntimeStore(rt.ledger, deep)
    head = rt.ledger.head().seq
    with pytest.raises(RuntimeError_, match="too deep.*OASIS_RUNTIMES_DIR"):
        store.install(agent, wasi_install["archive"])
    assert rt.ledger.head().seq == head and not deep.exists()
    runtimes.check_path_length(tmp_path / "short")  # a short root passes
    monkeypatch.setattr(runtimes, "_long_paths_enabled", lambda: True)
    runtimes.check_path_length(deep)  # with long paths enabled, depth is not limited


def test_legacy_directory_name_is_migrated(wasi_install, rt, agent):
    import os

    store = RuntimeStore(rt.ledger, wasi_install["root"])
    s = runtimes.spec()
    final, legacy = store._dir(s), store._legacy_dir(s)
    os.replace(final, legacy)  # simulate an install made before the short names
    try:
        with pytest.raises(RuntimeError_, match="not installed"):
            store.get()
        res = store.install(agent, wasi_install["archive"])
        assert res["installed"] is False and res["reason"].startswith("migrated")
        m = rt.ledger.tail(5, None, "runtime.migrate")
        assert len(m) == 1 and m[0].attrs["from"] == legacy.name and m[0].attrs["to"] == final.name
        assert final.is_dir() and not legacy.exists()
        assert store.install(agent, wasi_install["archive"])["reason"] == "already installed"
    finally:
        if legacy.exists() and not final.exists():
            os.replace(legacy, final)
    store.get(reverify=True)

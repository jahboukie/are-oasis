import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from fake_tsa import FakeTSA  # noqa: E402

from oasis.config import Config  # noqa: E402
from oasis.runtime import Oasis  # noqa: E402


@pytest.fixture
def cfg(tmp_path) -> Config:
    c = Config(home=tmp_path / ".oasis", tsa_urls=["http://fake-tsa.test"])
    c.ensure_dirs()
    return c


@pytest.fixture
def tsa() -> FakeTSA:
    return FakeTSA()


@pytest.fixture
def rt(cfg, tsa):
    o = Oasis(cfg=cfg, transport=tsa.transport)
    yield o
    o.close()


@pytest.fixture
def agent(rt):
    return rt.enter("Tester", model="test-model")


def _test_runtimes_root(tmp_path_factory) -> Path:
    """Where the real runtime is installed for tests: by default a persistent per-user folder next
    to the download cache, reused by every test session and gate run. On Windows a fresh copy of
    the runtime costs ~10-30 s because Defender scans each of its ~500 new .py files on first
    open; an intact persistent copy is instead re-verified in full against the pins of the code
    under test (~0.5 s). OASIS_TEST_RUNTIMES=<dir> picks another folder; =fresh installs into a
    temporary folder as before."""
    from oasis.exec import runtimes

    where = os.environ.get("OASIS_TEST_RUNTIMES")
    if where == "fresh":
        return tmp_path_factory.mktemp("runtimes")
    return Path(where).resolve() if where else runtimes.cache_dir() / "test-runtimes"


def prepare_shared_runtime(o: Oasis, session, archive: Path, name: str | None = None) -> dict:
    """Prune what earlier sessions left in the shared runtimes root (quarantined trees, temp trees
    of killed installs: `oasis runtime prune` rules), then install or re-verify the runtime. A
    damaged shared install is quarantined and replaced by install(); since a test or a killed
    session must have changed it, that is reported as a warning instead of passing silently."""
    import warnings

    from oasis.exec import runtimes

    name = name or runtimes.DEFAULT_RUNTIME
    o.runtimes.prune(session)
    result = o.runtimes.install(session, archive, name)  # reuses an intact install
    if result.get("quarantined"):
        warnings.warn(
            f"the shared test runtime {name} in {o.runtimes.root} was damaged (changed by an earlier "
            f"test session?); it was quarantined as {Path(result['quarantined']).name} and reinstalled",
            stacklevel=2,
        )
    return result


@pytest.fixture(scope="session")
def wasi_install(tmp_path_factory):
    """The pinned CPython WASI runtime, shared by the whole session (see _test_runtimes_root),
    installed or re-verified by an agent of a throwaway instance. Skips if the archive is not
    cached. Tests must treat it as read-only (it may be shared with other sessions): tamper,
    quarantine and migration tests use `fake_runtime`. At the end of the session it is verified
    in full again, so a test that changed it fails loudly instead of breaking later sessions;
    damage found at the start (left by a killed session) is a warning (prepare_shared_runtime)."""
    from oasis.exec import runtimes

    archive = runtimes.cached_archive()
    if archive is None:
        pytest.skip("CPython WASI runtime not in the download cache; run `oasis runtime fetch`")
    root = _test_runtimes_root(tmp_path_factory)
    home = tmp_path_factory.mktemp("installer") / ".oasis"
    with Oasis(cfg=Config(home=home, tsa_urls=["http://fake-tsa.test"], runtimes_root=root)) as o:
        result = prepare_shared_runtime(o, o.enter("Installer"), archive)
        yield {"root": root, "home": home, "archive": archive, "result": result}
        o.runtimes.get(reverify=True)  # raises if a test left the shared runtime changed


def real_archive() -> Path:
    """The cached real runtime archive, or skip (for tests that need only the archive)."""
    from oasis.exec import runtimes

    archive = runtimes.cached_archive()
    if archive is None:
        pytest.skip("CPython WASI runtime not in the download cache; run `oasis runtime fetch`")
    return archive


FAKE_RUNTIME = "fake-runtime-1"


@pytest.fixture
def fake_runtime(tmp_path, monkeypatch):
    """A tiny runtime (5 files, same layout as the real one) pinned for this test only, for testing
    install, verification, quarantine and migration without extracting the real 594-file tree.
    Like the real archive it also has directory entries, one of them for an empty directory
    (which the tree digest does not cover). Pins are computed here from the bytes,
    independently of the code under test."""
    import hashlib
    import zipfile

    from oasis.canonical import canonical, sha256_hex
    from oasis.exec import runtimes

    files = {
        "python.wasm": b"\0asm\x01\0\0\0" + b"fake" * 64,
        "LICENSE.txt": b"fake runtime for tests\n",
        "lib/python3.15/keyword.py": b"kwlist = ['False', 'None', 'True']\n",
        "lib/python3.15/os.py": b"sep = '/'\n",
        "lib/python3.15/encodings/__init__.py": b"",
    }
    archive = tmp_path / "fake-runtime.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for d in ("lib/", "lib/python3.15/", "lib/python3.15/site-packages/"):
            zf.writestr(d, b"")  # directory entries, as in the real archive (60 of them)
        for name, data in files.items():
            zf.writestr(name, data)
    data = archive.read_bytes()

    def sha(b):
        return hashlib.sha256(b).hexdigest()

    spec = runtimes.RuntimeSpec(
        name=FAKE_RUNTIME, version="test", url="https://example.invalid/fake-runtime.zip",
        asset="fake-runtime.zip", archive_sha256=sha(data), archive_size=len(data),
        wasm_sha256=sha(files["python.wasm"]),
        tree_sha256=sha256_hex(canonical({k: sha(v) for k, v in files.items()})),
    )
    monkeypatch.setitem(runtimes.PINNED, FAKE_RUNTIME, spec)
    monkeypatch.setitem(runtimes.LONGEST_ENTRY, FAKE_RUNTIME, max(map(len, files)))
    return {"name": FAKE_RUNTIME, "archive": archive, "spec": spec, "files": files}

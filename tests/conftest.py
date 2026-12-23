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


@pytest.fixture(scope="session")
def wasi_install(tmp_path_factory):
    """The pinned CPython WASI runtime, installed once per test session into a shared
    runtimes root by an agent of a throwaway instance. Skips if the archive is not cached."""
    from oasis.exec import runtimes

    archive = runtimes.cached_archive()
    if archive is None:
        pytest.skip("CPython WASI runtime not in the download cache; run `oasis runtime fetch`")
    root = tmp_path_factory.mktemp("runtimes")
    home = tmp_path_factory.mktemp("installer") / ".oasis"
    with Oasis(cfg=Config(home=home, tsa_urls=["http://fake-tsa.test"], runtimes_root=root)) as o:
        result = o.runtimes.install(o.enter("Installer"), archive)
    return {"root": root, "home": home, "archive": archive, "result": result}

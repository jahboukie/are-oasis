"""L2 over MCP: sandbox_run and the changeset lifecycle (submit -> score -> status -> promote),
driven through the real stdio server like an agent would. Approval is not an MCP tool."""

import json
import os
import sys
from pathlib import Path

import anyio
import pytest

from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters

from oasis.config import Config
from oasis.ledger import Ledger

GATE_TOML = """threshold = 0.90
[baseline]
suites = ["tests"]
[high_risk]
modify_existing = ["tests/**"]
any_change = ["gate.toml"]
[runner]
package = "app"
timeout_s = 120
"""
APP = "def f():\n    return 1\n"
APP2 = "def f():\n    return 1\n\n\ndef g():\n    return 2\n"
TEST_APP = "from app import f\n\n\ndef test_f():\n    assert f() == 1\n"
TEST_G = "from app import g\n\n\ndef test_g():\n    assert g() == 2\n"


def _data(result):
    assert not result.is_error, result.content
    if result.structured_content is not None:
        sc = result.structured_content
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(result.content[0].text)


def _text(result) -> str:
    return " ".join(getattr(c, "text", "") for c in result.content)


def _params(home: Path, **env) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "oasis.mcp_server"],
        env={**os.environ, "OASIS_HOME": str(home), "OASIS_ANCHOR_EVERY_ENTRIES": "100000",
             "OASIS_ANCHOR_EVERY_SECONDS": "100000000", **env},
    )


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    for rel, text in {"gate.toml": GATE_TOML, "src/app/__init__.py": APP, "tests/test_app.py": TEST_APP}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, newline="\n")
    return root


# ---------------------------------------------------------------- changesets
def test_changeset_lifecycle_over_mcp(repo):
    home = repo / ".oasis"  # the governed repository is the folder holding OASIS_HOME

    async def run():
        async with Client(_params(home), read_timeout_seconds=300) as c:
            tools = {t.name for t in (await c.list_tools()).tools}
            assert {"sandbox_run", "changeset_submit", "changeset_score", "changeset_status",
                    "changeset_promote"} <= tools
            assert not any("approve" in t for t in tools)  # approval is a human act, not a tool

            anon = await c.call_tool("changeset_submit", {"title": "x", "changes": [{"path": "a.txt", "content": "x"}]})
            assert anon.is_error and "oasis_enter" in _text(anon)  # no anonymous changes; the reason is shown

            await c.call_tool("oasis_enter", {"name": "McpBuilder"})
            escape = await c.call_tool("changeset_submit",
                                       {"title": "x", "changes": [{"path": "../evil.py", "content": "x"}]})
            assert escape.is_error

            # normal risk: a new function plus a new test
            cs = _data(await c.call_tool("changeset_submit", {"title": "add g", "changes": [
                {"path": "src/app/__init__.py", "content": APP2},
                {"path": "tests/test_g.py", "content": TEST_G}]}))
            cid = cs["changeset_id"]
            assert cs["risk"] == "normal" and cs["agent_tests"] == ["tests/test_g.py"]
            unscored = await c.call_tool("changeset_promote", {"changeset_id": cid})
            assert unscored.is_error and "gate" in _text(unscored)

            assert _data(await c.call_tool("changeset_score", {"changeset_id": cid}))["state"] == "scoring"
            busy = await c.call_tool("changeset_score", {"changeset_id": cid})
            assert busy.is_error and "one run at a time" in _text(busy)
            racing = await c.call_tool("changeset_promote", {"changeset_id": cid})
            assert racing.is_error and "invalidate" in _text(racing)  # would break the running gate
            st = _data(await c.call_tool("changeset_status", {"changeset_id": cid, "wait_s": 240}))
            assert st["state"] == "scored_accepted", st
            assert st["gate"]["passed"] == st["gate"]["required"] == 2
            assert (repo / "src/app/__init__.py").read_text() == APP  # nothing applied yet
            res = _data(await c.call_tool("changeset_promote", {"changeset_id": cid}))
            assert res["state"] == "promoted"
            assert (repo / "src/app/__init__.py").read_text() == APP2
            assert (repo / "tests/test_g.py").read_text() == TEST_G

            # high risk (edits an existing test): accepted, then parked for a human
            hr = _data(await c.call_tool("changeset_submit", {"title": "more tests", "changes": [
                {"path": "tests/test_app.py", "content": TEST_APP + "\n\ndef test_f2():\n    assert f() + 1 == 2\n"}]}))
            assert hr["risk"] == "high"
            await c.call_tool("changeset_score", {"changeset_id": hr["changeset_id"]})
            st = _data(await c.call_tool("changeset_status", {"changeset_id": hr["changeset_id"], "wait_s": 240}))
            assert st["state"] == "scored_accepted", st
            for _ in range(2):
                parked = _data(await c.call_tool("changeset_promote", {"changeset_id": hr["changeset_id"]}))
                assert parked["state"] == "pending_approval"
            assert (repo / "tests/test_app.py").read_text() == TEST_APP
            st = _data(await c.call_tool("changeset_status", {"changeset_id": hr["changeset_id"],
                                                              "include_diff": True}))
            assert st["state"] == "pending_approval" and "+def test_f2():" in st["diff"]

            # a rejection says what failed
            bad = _data(await c.call_tool("changeset_submit", {"title": "break f", "changes": [
                {"path": "src/app/__init__.py", "content": APP2.replace("return 1", "return 0")}]}))
            await c.call_tool("changeset_score", {"changeset_id": bad["changeset_id"]})
            st = _data(await c.call_tool("changeset_status", {"changeset_id": bad["changeset_id"], "wait_s": 240}))
            assert st["state"] == "scored_rejected", st
            assert "baseline_regression" in st["gate"]["hard_failures"]
            assert st["gate"]["regressions"] == ["tests.test_app::test_f"]
            refused = await c.call_tool("changeset_promote", {"changeset_id": bad["changeset_id"]})
            assert refused.is_error and "not 'accepted'" in _text(refused)
            return cid

    cid = anyio.run(run)
    led = Ledger(Config(home=home))
    acts = [e.action for e in led.iter_entries() if e.attrs.get("changeset_id") == cid]
    assert acts == ["change.submit", "gate.start", "gate.score", "change.promote.start", "change.promote"]
    assert all(e.agent == "McpBuilder" for e in led.iter_entries() if e.attrs.get("changeset_id") == cid)
    assert len(led.find("change.pending_approval")) == 1 and not led.find("change.approve")
    assert led.verify(check_tsa=False).ok
    led.close()


# ---------------------------------------------------------------- sandbox
def test_sandbox_run_over_mcp(tmp_path, wasi_install):
    home = tmp_path / ".oasis"
    params = _params(home, OASIS_RUNTIMES_DIR=str(wasi_install["root"]))

    async def run():
        async with Client(params, read_timeout_seconds=120) as c:
            assert (await c.call_tool("sandbox_run", {"code": "print(1)"})).is_error  # anonymous
            await c.call_tool("oasis_enter", {"name": "McpRunner"})

            res = _data(await c.call_tool("sandbox_run", {
                "code": "import os\nd = open('/work/in.txt').read()\nos.makedirs('/work/out')\n"
                        "open('/work/out/r.txt', 'w').write(d.upper())\nprint('n', len(d))",
                "files": [{"path": "in.txt", "content": "hello"}],
                "purpose": "mcp test"}))
            assert res["status"] == "ok" and res["stdout"] == "n 5\n"
            assert [(f["path"], f["content"]) for f in res["files"]] == [("out/r.txt", "HELLO")]  # seeds unchanged: omitted

            res = _data(await c.call_tool("sandbox_run", {
                "script": "s.py", "args": ["a", "b"],
                "files": [{"path": "s.py", "content": "import sys\nprint(sys.argv[1:])\nraise SystemExit(3)"}]}))
            assert res["status"] == "exit" and res["exit_code"] == 3 and res["stdout"] == "['a', 'b']\n"

            res = _data(await c.call_tool("sandbox_run", {"code": "import os; print(os.listdir('/work'))"}))
            assert res["stdout"] == "[]\n"  # every run starts from an empty /work

            for bad in ({"code": "1", "files": [{"path": "../x", "content": "x"}]},
                        {"code": "1", "files": [{"path": "/etc/x", "content": "x"}]},
                        {"code": "1", "timeout_s": 0},
                        {"code": "1", "script": "s.py"}):
                assert (await c.call_tool("sandbox_run", bad)).is_error, bad

    anyio.run(run)
    led = Ledger(Config(home=home))
    starts = led.find("exec.start")
    assert len(starts) == 3 and all(e.agent == "McpRunner" for e in starts)
    assert len(led.find("exec.run")) == 3
    for e in starts:
        assert not Path(led.payload(e)["work_dir"]).exists()  # the temporary /work is removed
    assert led.verify(check_tsa=False).ok
    led.close()


def test_sandbox_outputs_never_follow_links(tmp_path):
    from oasis.mcp_server import _collect_outputs

    secret = tmp_path / "host-secret.txt"
    secret.write_text("do not leak")
    work = tmp_path / "work"
    (work / "sub").mkdir(parents=True)
    (work / "sub" / "ok.txt").write_text("fine")
    try:
        os.symlink(secret, work / "leak.txt")
        os.symlink(tmp_path, work / "up", target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not permitted here")
    out = _collect_outputs(work, {})
    assert {"path": "leak.txt", "link": True} in out
    assert not any("do not leak" in str(o.get("content", "")) for o in out)
    assert not any(o["path"].startswith("up/") for o in out)
    assert [o["path"] for o in out if "content" in o] == ["sub/ok.txt"]

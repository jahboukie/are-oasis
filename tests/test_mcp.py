"""End-to-end: launch the real MCP server over stdio and drive it like an agent would."""

import json
import os
import sys

import anyio

from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters

from oasis.config import Config
from oasis.ledger import Ledger


def _data(result):
    assert not result.is_error, result.content
    if result.structured_content is not None:
        sc = result.structured_content
        return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
    return json.loads(result.content[0].text)


def test_mcp_server_stdio_roundtrip(tmp_path):
    home = tmp_path / ".oasis"
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "oasis.mcp_server"],
        env={**os.environ, "OASIS_HOME": str(home), "OASIS_ANCHOR_EVERY_ENTRIES": "100000",
             "OASIS_ANCHOR_EVERY_SECONDS": "100000000"},
    )

    async def run():
        async with Client(params, read_timeout_seconds=60) as client:
            tools = {t.name for t in (await client.list_tools()).tools}
            assert {"oasis_enter", "memory_remember", "memory_recall", "memory_relate", "memory_graph",
                    "memory_supersede", "memory_retract", "audit_verify", "audit_tail"} <= tools

            refused = await client.call_tool("memory_recall", {"query": "x"})
            assert refused.is_error  # no anonymous actions

            me = _data(await client.call_tool("oasis_enter", {"name": "McpProbe", "model": "test"}))
            assert me["agent"] == "McpProbe"
            m = _data(await client.call_tool("memory_remember", {
                "content": "Supplier Acme Ltd ships from Rotterdam",
                "kind": "fact",
                "sources": [{"uri": "library/email/eml/acme-2026-11.eml", "locator": "body ¶2"}],
                "entities": [{"name": "Acme Ltd", "type": "company"}],
            }))
            res = _data(await client.call_tool("memory_recall", {"query": "where does acme ship from"}))
            assert res[0]["id"] == m["id"] and res[0]["sources"][0]["locator"] == "body ¶2"
            ver = _data(await client.call_tool("audit_verify", {"check_timestamps": False}))
            assert ver["ok"]
            return me

    anyio.run(run)
    led = Ledger(Config(home=home))
    acts = [e.action for e in led.iter_entries() if e.agent == "McpProbe"]
    assert acts[:4] == ["agent.register", "agent.enter", "memory.remember", "memory.recall"]
    assert led.verify(check_tsa=False).ok
    led.close()

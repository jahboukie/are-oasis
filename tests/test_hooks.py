import io
import json
import sys

from oasis import hooks
from oasis.ledger import Ledger


def _run(monkeypatch, cfg, event, data):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(data).encode())))
    assert hooks.main(event, "Wayfinder", str(cfg.home)) == 0


def test_hook_lifecycle_records_everything(monkeypatch, cfg, tsa):
    import oasis.tsa as tsa_mod

    monkeypatch.setattr(tsa_mod, "http_transport", tsa.transport)
    sid = {"session_id": "abc123"}
    _run(monkeypatch, cfg, "session-start", {**sid, "source": "startup", "cwd": "D:/x"})
    _run(monkeypatch, cfg, "prompt", {**sid, "prompt": "build the memory layer"})
    _run(monkeypatch, cfg, "post-tool", {**sid, "tool_name": "Write", "tool_use_id": "t1",
                                         "tool_input": {"file_path": "a.py", "content": "print(1)"},
                                         "tool_response": {"success": True}})
    _run(monkeypatch, cfg, "post-tool", {**sid, "tool_name": "Bash", "agent_id": "sub-1", "agent_type": "Explore",
                                         "tool_input": {"command": "ls"}, "tool_response": "file1\nfile2"})
    _run(monkeypatch, cfg, "session-end", {**sid, "reason": "exit"})

    led = Ledger(cfg)
    acts = [(e.agent, e.action, e.session_id) for e in led.iter_entries(1)]
    assert acts[:6] == [
        ("Wayfinder", "agent.register", None),
        ("Wayfinder", "agent.enter", "cc-abc123"),
        ("Wayfinder", "session.human_prompt", "cc-abc123"),
        ("Wayfinder", "tool.use", "cc-abc123"),
        ("Wayfinder", "tool.use", "cc-abc123"),
        ("Wayfinder", "agent.exit", "cc-abc123"),
    ]
    assert acts[6][1] == "audit.anchor"
    sub = led.tail(1, action="tool.use")[0]
    assert sub.attrs["actor_detail"] == {"agent_id": "sub-1", "agent_type": "Explore"}
    assert led.payload(sub)["response"]["head"] == "file1\nfile2"
    assert led.verify().ok
    assert not (cfg.home / "hook-errors.log").exists()
    led.close()


def test_large_tool_input_is_capped(monkeypatch, cfg):
    cfg.max_payload_bytes = 1000
    big = {"content": "x" * 5000}
    assert hooks._cap(big, 1000)["_truncated"] is True
    assert hooks._cap({"a": 1}, 1000) == {"a": 1}


def test_hook_never_fails_the_session(monkeypatch, cfg):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"{not json")))
    assert hooks.main("post-tool", "Wayfinder", str(cfg.home)) == 0
    assert "JSONDecodeError" in (cfg.home / "hook-errors.log").read_text()

"""Claude Code hook handler: puts every action of the coding agent into the ledger.

Wired in .claude/settings.json. A hook must never break the session it observes, so
this always exits 0; failures go to OASIS_HOME/hook-errors.log (and that failure is
itself visible as a gap an auditor can spot against the Claude Code transcript).

Events:
  session-start -> agent.enter          (registers the agent's chosen name on first use)
  prompt        -> session.human_prompt (the human instruction the agent received; erasable)
  post-tool     -> tool.use             (tool name, input, and hash/size/head of the response)
  session-end   -> agent.exit, then an RFC 3161 anchor of everything still unanchored
"""

from __future__ import annotations

import hashlib
import json
import sys
import traceback
from typing import Any

from .canonical import utc_now
from .config import load_config
from .identity import Identity
from .ledger import Ledger

RESPONSE_HEAD = 4096


def _normalise(obj: Any) -> Any:
    return json.loads(json.dumps(obj, default=str, ensure_ascii=False))


def _cap(obj: Any, limit: int) -> Any:
    raw = json.dumps(obj, default=str, ensure_ascii=False, sort_keys=True)
    data = raw.encode("utf-8")
    if len(data) <= limit:
        return _normalise(obj)
    return {"_truncated": True, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "head": data[: limit // 4].decode("utf-8", "ignore")}


def _response_digest(resp: Any) -> dict:
    raw = resp if isinstance(resp, str) else json.dumps(resp, default=str, ensure_ascii=False, sort_keys=True)
    data = raw.encode("utf-8")
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
            "head": data[:RESPONSE_HEAD].decode("utf-8", "ignore")}


def handle(event: str, agent: str, data: dict, home: str | None = None) -> dict:
    cfg = load_config(home)
    ledger = Ledger(cfg)
    try:
        ident = Identity(ledger)
        sid = f"cc-{data.get('session_id') or 'unknown'}"
        actor = {k: data[k] for k in ("agent_id", "agent_type") if data.get(k)}

        if ident.get(agent) is None:
            ident.register(agent, model=data.get("model") if isinstance(data.get("model"), str) else None)

        if event == "session-start":
            s = ident.enter(agent, session_id=sid, client="claude-code",
                            detail={"source": data.get("source"), "cwd": data.get("cwd")})
            return {"action": "agent.enter", "session": s.session_id}

        s = ident.resume(agent, sid)
        if event == "prompt":
            e = ledger.append(s.signer, "session.human_prompt", payload={"prompt": data.get("prompt", "")},
                              attrs={"actor_detail": actor} if actor else {}, session_id=sid)
        elif event == "post-tool":
            attrs: dict = {"tool_name": data.get("tool_name"), "tool_use_id": data.get("tool_use_id")}
            if actor:
                attrs["actor_detail"] = actor
            payload = {
                "tool_name": data.get("tool_name"),
                "tool_input": _cap(data.get("tool_input"), cfg.max_payload_bytes),
                "response": _response_digest(data.get("tool_response")),
            }
            e = ledger.append(s.signer, "tool.use", payload=payload, attrs=attrs, session_id=sid)
        elif event == "session-end":
            e = ident.exit(s, {"reason": data.get("reason")})
            from .anchor import Anchorer

            res = Anchorer(ledger).anchor(force=True)
            return {"action": "agent.exit", "seq": e.seq, "anchor": res.to_dict()}
        else:
            raise ValueError(f"unknown hook event {event!r}")
        return {"action": e.action, "seq": e.seq}
    finally:
        ledger.close()


def main(event: str, agent: str, home: str | None = None) -> int:
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", "replace")
        data = json.loads(raw) if raw.strip() else {}
        handle(event, agent, data, home)
    except Exception:  # noqa: BLE001 - never break the observed session
        try:
            cfg = load_config(home)
            cfg.home.mkdir(parents=True, exist_ok=True)
            with open(cfg.home / "hook-errors.log", "a", encoding="utf-8") as f:
                f.write(f"--- {utc_now()} {event} {agent}\n{traceback.format_exc()}\n")
        except Exception:  # noqa: BLE001
            pass
    return 0

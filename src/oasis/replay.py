"""Replay: prove the live state is exactly what the ledger records.

1. Verify the ledger (chain, signatures, payload hashes, anchors).
2. Re-project memory from the ledger alone into a scratch database.
3. Compare the scratch state digest to the live one.

`narrate` renders the ledger as a human-readable timeline for auditors.
"""

from __future__ import annotations

import tempfile
from collections import Counter
from pathlib import Path

from .ledger import Entry, Ledger
from .memory import projector, store


def replay(ledger: Ledger, upto: int | None = None, live=None, check_tsa: bool = True) -> dict:
    report = ledger.verify(check_tsa=check_tsa)
    head = ledger.head().seq
    upto = head if upto is None else min(upto, head)

    actions: Counter = Counter()
    agents: Counter = Counter()
    with tempfile.TemporaryDirectory(prefix="oasis-replay-") as tmp:
        conn = store.open_store(Path(tmp) / "replay.db")
        try:
            def counted():
                for e in ledger.iter_entries(0, upto):
                    actions[e.action] += 1
                    agents[e.agent] += 1
                    yield e

            conn.execute("BEGIN")
            projector.project(conn, counted(), ledger.payload)
            conn.execute("COMMIT")
            digest = store.state_digest(conn)
        finally:
            conn.close()

    out = {
        "verified": report.ok,
        "verify": report.to_dict(),
        "replayed_upto_seq": upto,
        "replay_state_digest": digest,
        "actions": dict(sorted(actions.items())),
        "agents": dict(sorted(agents.items())),
    }
    if live is not None and upto == head:
        live.sync()
        out["live_state_digest"] = live.digest()
        out["state_matches_ledger"] = out["live_state_digest"] == digest
    out["ok"] = report.ok and out.get("state_matches_ledger", True)
    return out


def _summary(ledger: Ledger, e: Entry) -> str:
    a = e.attrs
    if e.action == "ledger.genesis":
        return f"instance {a.get('instance_id')}"
    if e.action == "agent.register":
        return f"kind={a.get('kind')} parent={a.get('parent')} model={a.get('model')}"
    if e.action in ("agent.suspend", "agent.reinstate"):
        return f"target={a.get('target')} reason={a.get('reason')}"
    if e.action == "audit.anchor":
        return f"anchored seq {a.get('upto_seq')} at {a.get('gen_time')} via {a.get('tsa_url')}"
    if e.action == "privacy.erase":
        return f"erased payload of seq {a.get('target_seq')} ({a.get('target_action')}): {a.get('reason')}"
    if e.action == "tool.use":
        return f"{a.get('tool_name')}"
    p = ledger.payload(e)
    if ledger.is_redacted(e):
        return "[payload erased]"
    if e.action in ("memory.remember", "memory.supersede"):
        content = (p.get("new") or p)["content"] if p else ""
        return f"{a.get('memory_id')} [{a.get('kind')}] {content[:80]}"
    if e.action == "memory.recall" and p:
        return f"query={p.get('query')!r} -> {len(p.get('result_ids', []))} results"
    if e.action == "memory.relate" and p:
        return f"{p['subject']['name']} --{p['predicate']}--> {p['object']['name']}"
    if a:
        return ", ".join(f"{k}={v}" for k, v in a.items() if v is not None)[:120]
    return ""


def narrate(ledger: Ledger, start: int = 0, end: int | None = None, agent: str | None = None) -> list[str]:
    lines = []
    for e in ledger.iter_entries(start, end):
        if agent and e.agent.lower() != agent.lower():
            continue
        sid = f" [{e.session_id}]" if e.session_id else ""
        lines.append(f"#{e.seq:<6} {e.ts}  {e.agent:<16} {e.action:<18}{sid} {_summary(ledger, e)}")
    return lines

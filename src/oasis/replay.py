"""Replay: prove the live state is exactly what the ledger records.

1. Verify the ledger (chain, signatures, payload hashes, anchors).
2. Re-project memory from the ledger alone into a scratch database, and compare the scratch
   state digest to the live one.
3. Re-project the execution engine (L2: changesets, gate runs, sandbox runs, promotions) from
   the ledger alone (exec/projection.py). Report violations of the lifecycle rules and
   operations that were never closed. With the live promoter at the head, also check that every
   changeset's live state (read up to the same head) equals the replayed one, and that the overlay
   and backup manifests on disk still match the hashes the ledger recorded. Manifests whose
   recorded hash was erased (GDPR) are counted as skipped, not as problems.

`ok` needs all of these: a verified ledger, matching memory state, no lifecycle violations, and
(when checked) matching changeset states and intact manifests. Operations still open at the head
are listed but do not fail replay, because a gate run may simply be in progress. Malformed
entries are reported as violations or problems; replay never stops without a report.

`narrate` renders the ledger as a human-readable timeline for auditors.
"""

from __future__ import annotations

import re
import tempfile
from collections import Counter
from pathlib import Path

from .exec.projection import ExecProjection
from .ledger import Entry, Ledger
from .memory import projector, store


_OP_ID = re.compile(r"^[pr]_[0-9a-f]{12}$")  # Promoter op ids: p_/r_ + 12 hex (also a safe folder name)


def _problem(cid, artefact: str, problem: str, **extra) -> dict:
    return {"changeset_id": cid, "artefact": artefact, "problem": problem[:300], **extra}


def _check_exec_live(ledger: Ledger, proj: ExecProjection, op_entries: list[Entry], promoter,
                     upto: int) -> dict:
    """Compare the replayed L2 state with the live promoter and the manifests on disk.

    Live lifecycle states are read up to `upto` (replay's head), so entries appended while replay
    runs, e.g. by a gate run in progress, are not mistaken for a mismatch. Erased payloads are
    counted as skipped, never as problems; a missing payload that was NOT erased is a problem."""
    mismatches, problems = [], []
    overlays_checked = overlays_skipped = 0
    for cid, cs in proj.state()["changesets"].items():
        try:
            live_state, _ = promoter.lifecycle_state(cid, upto=upto)
        except Exception as exc:  # noqa: BLE001 - a finding, never a crash
            problems.append(_problem(cid, "ledger", f"{type(exc).__name__}: {exc}"))
            continue
        if live_state != cs["state"]:
            mismatches.append({"changeset_id": cid, "replayed": cs["state"], "live": live_state})
        try:
            if ledger.is_redacted(ledger.entry(cs["submit_seq"])):
                overlays_skipped += 1  # GDPR erasure: the manifest hash it was checked against is gone
                continue
            promoter.changesets.get(cid)
            overlays_checked += 1
        except Exception as exc:  # noqa: BLE001
            problems.append(_problem(cid, "overlay", f"{type(exc).__name__}: {exc}"))

    backups_checked = backups_skipped = 0
    for e in op_entries:
        cid, op_id = e.attrs.get("changeset_id"), e.attrs.get("op_id")
        try:
            if ledger.is_redacted(e):
                backups_skipped += 1
                continue
            p = ledger.payload(e)
            sha = p.get("backup_manifest_sha256") if isinstance(p, dict) else None
            if not sha:
                problems.append(_problem(cid, "backup", "the entry records no backup manifest hash",
                                         seq=e.seq, op_id=op_id))
                continue
            if not isinstance(op_id, str) or not _OP_ID.match(op_id):
                problems.append(_problem(cid, "backup", f"invalid op_id {op_id!r}", seq=e.seq))
                continue
            promoter._load_backup(promoter.backups_root / op_id, sha)
            backups_checked += 1
        except Exception as exc:  # noqa: BLE001
            problems.append(_problem(cid, "backup", f"{type(exc).__name__}: {exc}", seq=e.seq, op_id=op_id))
    return {"live_matches_ledger": not mismatches, "mismatches": mismatches, "artefact_problems": problems,
            "overlays_checked": overlays_checked, "overlays_skipped_erased": overlays_skipped,
            "backups_checked": backups_checked, "backups_skipped_erased": backups_skipped}


def replay(ledger: Ledger, upto: int | None = None, live=None, check_tsa: bool = True,
           exec_live=None) -> dict:
    """`live`: the live memory engine; `exec_live`: the live Promoter. Both are compared only when
    replaying up to the head."""
    report = ledger.verify(check_tsa=check_tsa)
    head = ledger.head().seq
    upto = head if upto is None else min(upto, head)

    actions: Counter = Counter()
    agents: Counter = Counter()
    proj = ExecProjection()
    op_entries: list[Entry] = []
    with tempfile.TemporaryDirectory(prefix="oasis-replay-") as tmp:
        conn = store.open_store(Path(tmp) / "replay.db")
        try:
            def counted():
                for e in ledger.iter_entries(0, upto):
                    actions[e.action] += 1
                    agents[e.agent] += 1
                    proj.apply(e)
                    if e.action in ("change.promote", "change.rollback"):
                        op_entries.append(e)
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
        "exec": proj.summary(),
        "actions": dict(sorted(actions.items())),
        "agents": dict(sorted(agents.items())),
    }
    if live is not None and upto == head:
        live.sync()
        out["live_state_digest"] = live.digest()
        out["state_matches_ledger"] = out["live_state_digest"] == digest
    if exec_live is not None and upto == head:
        out["exec"].update(_check_exec_live(ledger, proj, op_entries, exec_live, upto))
    ex = out["exec"]
    out["ok"] = (report.ok and out.get("state_matches_ledger", True) and not ex["violations"]
                 and ex.get("live_matches_ledger", True) and not ex.get("artefact_problems"))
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

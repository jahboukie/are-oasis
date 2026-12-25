"""L2 projection: the execution engine's state, rebuilt from ledger entries alone.

The changeset lifecycle is never stored; live code derives it from the ledger. `next_state` is
the only definition of that lifecycle: `Promoter.status` and this projection both use it, the way
memory's `projector.apply` is shared by the live engine and replay.

`ExecProjection.apply` takes entries in ledger order and rebuilds:
  * every changeset: author, risk, lifecycle state, latest gate run and verdict, approvals and
    promote/rollback operations;
  * operations that started but were never closed (sandbox runs, gate runs, promotions and
    rollbacks). At the head of a live ledger these may simply still be running;
  * violations: sequences the live code refuses to produce, so their presence means the ledger
    was written by something that bypassed or broke the rules. Examples are a promotion without
    an accepted gate run, a high-risk promotion without an approval by someone other than the
    author, a gate run after promotion, or a close that does not match its start.

Only `attrs` are used, never payloads, so the projection is identical after a GDPR erasure.
`digest()` is the SHA-256 of the canonical state, so auditors can compare replays of the same
ledger.
"""

from __future__ import annotations

from collections import Counter
from typing import Iterable

from ..canonical import canonical, sha256_hex
from ..ledger import Entry

# Actions that move a changeset's lifecycle state (anything else leaves it unchanged).
LIFECYCLE_ACTIONS = ("gate.score", "change.pending_approval", "change.approve", "change.promote",
                     "change.promote.failed", "change.rollback")
_FIXED = {
    "change.pending_approval": "pending_approval",
    "change.approve": "approved",
    "change.promote": "promoted",
    "change.promote.failed": "promote_failed",
    "change.rollback": "rolled_back",
}


def next_state(state: str, e: Entry) -> str:
    """Lifecycle: submitted -> scored_accepted | scored_rejected -> pending_approval -> approved ->
    promoted -> rolled_back (or promote_failed)."""
    if e.action == "gate.score":
        return f"scored_{e.attrs.get('verdict')}"
    return _FIXED.get(e.action, state)


def lifecycle(events: Iterable[Entry]) -> tuple[str, Entry | None]:
    """State after `events` (one changeset's lifecycle events, in ledger order) and the last of them."""
    state, last = "submitted", None
    for e in events:
        if e.action in LIFECYCLE_ACTIONS:
            state, last = next_state(state, e), e
    return state, last


class ExecProjection:
    def __init__(self) -> None:
        self.changesets: dict[str, dict] = {}
        self.open_runs: dict[str, dict] = {}    # exec.start run_id -> who/when
        self.open_gates: dict[int, dict] = {}   # gate.start seq -> changeset
        self.open_ops: dict[str, dict] = {}     # promote/rollback op_id -> changeset
        self.violations: list[dict] = []
        self.events: Counter = Counter()

    # ------------------------------------------------------------------ helpers
    def _violation(self, e: Entry, rule: str, detail: str) -> None:
        self.violations.append({"seq": e.seq, "action": e.action, "agent": e.agent, "rule": rule,
                                "detail": detail})

    def _cs(self, e: Entry) -> dict | None:
        cid = e.attrs.get("changeset_id")
        cs = self.changesets.get(cid)
        if cs is None:
            self._violation(e, "unknown_changeset", f"{cid!r} was never submitted")
        return cs

    def _latest_accepted(self, e: Entry, cs: dict, gate_seq) -> bool:
        if gate_seq != cs["gate_seq"]:
            self._violation(e, "not_latest_gate", f"refers to gate run {gate_seq}, latest is {cs['gate_seq']}")
            return False
        if cs["verdict"] != "accepted":
            self._violation(e, "gate_not_accepted", f"latest gate verdict is {cs['verdict']!r}")
            return False
        return True

    # ------------------------------------------------------------------ apply
    def apply(self, e: Entry) -> None:
        a, act = e.attrs, e.action
        if not (act.startswith(("change.", "gate.", "exec."))):
            return
        self.events[act] += 1

        if act == "exec.start":
            if a.get("run_id") in self.open_runs:
                self._violation(e, "duplicate_start", f"run {a.get('run_id')} is already open")
            self.open_runs[a.get("run_id")] = {"start_seq": e.seq, "agent": e.agent}
            return
        if act == "exec.run":
            run = self.open_runs.pop(a.get("run_id"), None)
            if run is None or run["start_seq"] != a.get("start_seq"):
                self._violation(e, "unmatched_close", f"no open exec.start for run {a.get('run_id')}")
            elif run["agent"] != e.agent:
                self._violation(e, "close_by_other_agent", f"started by {run['agent']}")
            return
        if act == "gate.baseline":
            return

        if act == "change.submit":
            cid = a.get("changeset_id")
            if cid in self.changesets:
                self._violation(e, "duplicate_changeset", f"{cid} was already submitted")
                return
            self.changesets[cid] = {
                "author": e.agent, "submit_seq": e.seq, "risk": a.get("risk"), "state": "submitted",
                "last_seq": None, "gate_seq": None, "verdict": None, "gate_runs": 0,
                "approvals": [], "ops": [], "promote_op": None, "closed": False,
            }
            return

        if act == "change.recover":
            op_id = a.get("op_id")
            if op_id is not None:
                op = self.open_ops.pop(op_id, None)
                if op is None:
                    self._violation(e, "unmatched_close", f"no open operation {op_id}")
                elif op["kind"] != a.get("kind"):
                    self._violation(e, "unmatched_close", f"{op_id} is a {op['kind']}, not {a.get('kind')}")
            return

        cs = self._cs(e)
        if cs is None:
            return
        cid = a["changeset_id"]

        if act == "gate.start":
            if cs["closed"]:
                self._violation(e, "scored_after_promotion", f"{cid} is {cs['state']}")
            self.open_gates[e.seq] = {"changeset_id": cid, "agent": e.agent}
        elif act == "gate.score":
            g = self.open_gates.pop(a.get("start_seq"), None)
            if g is None or g["changeset_id"] != cid:
                self._violation(e, "unmatched_close", f"no open gate.start at seq {a.get('start_seq')}")
            elif g["agent"] != e.agent:
                self._violation(e, "close_by_other_agent", f"started by {g['agent']}")
            cs["gate_seq"], cs["verdict"] = e.seq, a.get("verdict")
            cs["gate_runs"] += 1
        elif act == "change.pending_approval":
            if cs["risk"] != "high":
                self._violation(e, "approval_not_needed", f"{cid} is {cs['risk']}-risk")
            self._latest_accepted(e, cs, a.get("gate_seq"))
        elif act == "change.approve":
            if e.agent.lower() == cs["author"].lower():
                self._violation(e, "self_approval", f"{e.agent} is the author of {cid}")
            ok = self._latest_accepted(e, cs, a.get("gate_seq"))
            if ok and e.agent.lower() != cs["author"].lower():
                cs["approvals"].append({"seq": e.seq, "agent": e.agent, "gate_seq": a.get("gate_seq")})
        elif act in ("change.promote.start", "change.rollback.start"):
            kind = act.split(".")[1]
            if a.get("op_id") in self.open_ops:
                self._violation(e, "duplicate_start", f"operation {a.get('op_id')} is already open")
            if kind == "promote":
                if cs["closed"]:
                    self._violation(e, "promote_after_close", f"{cid} is {cs['state']}")
                elif self._latest_accepted(e, cs, a.get("gate_seq")) and cs["risk"] == "high" and not any(
                        ap["gate_seq"] == a.get("gate_seq") for ap in cs["approvals"]):
                    self._violation(e, "unapproved_high_risk", f"no approval for gate run {a.get('gate_seq')}")
            else:
                if cs["state"] != "promoted":
                    self._violation(e, "rollback_not_promoted", f"{cid} is {cs['state']}")
                elif a.get("of_op") != cs["promote_op"]:
                    self._violation(e, "rollback_wrong_op", f"{a.get('of_op')} is not {cs['promote_op']}")
            self.open_ops[a.get("op_id")] = {"kind": kind, "changeset_id": cid, "start_seq": e.seq}
        elif act in ("change.promote", "change.rollback", "change.promote.failed", "change.rollback.failed"):
            kind = act.split(".")[1]
            op = self.open_ops.pop(a.get("op_id"), None)
            if op is None or op["start_seq"] != a.get("start_seq") or op["changeset_id"] != cid \
                    or op["kind"] != kind:
                self._violation(e, "unmatched_close", f"no open {kind} {a.get('op_id')} at seq {a.get('start_seq')}")
            if act == "change.promote":
                cs["promote_op"], cs["closed"] = a.get("op_id"), True
            if not act.endswith(".failed"):
                cs["ops"].append({"seq": e.seq, "kind": kind, "op_id": a.get("op_id")})
        # change.materialize and anything else: changeset must exist (checked above), no state change

        if act in LIFECYCLE_ACTIONS:
            cs["state"], cs["last_seq"] = next_state(cs["state"], e), e.seq

    def project(self, entries: Iterable[Entry]) -> "ExecProjection":
        for e in entries:
            self.apply(e)
        return self

    # ------------------------------------------------------------------ results
    def state(self) -> dict:
        return {
            "changesets": {cid: {k: v for k, v in cs.items() if k != "closed"}
                           for cid, cs in sorted(self.changesets.items())},
            "open": {
                "exec_runs": {k: v for k, v in sorted(self.open_runs.items(), key=lambda kv: kv[1]["start_seq"])},
                "gate_runs": {str(k): v for k, v in sorted(self.open_gates.items())},
                "operations": {k: v for k, v in sorted(self.open_ops.items(), key=lambda kv: kv[1]["start_seq"])},
            },
            "violations": self.violations,
        }

    def digest(self) -> str:
        return sha256_hex(canonical(self.state()))

    def summary(self) -> dict:
        st = self.state()
        return {
            "state_digest": self.digest(),
            "changesets": len(self.changesets),
            "by_state": dict(sorted(Counter(cs["state"] for cs in self.changesets.values()).items())),
            "events": dict(sorted(self.events.items())),
            "open": {k: list(v.keys()) for k, v in st["open"].items()},
            "violations": self.violations,
        }

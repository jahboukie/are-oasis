"""Review fixes for commit ec999f6 (replay of the execution engine): GDPR erasure of a submit,
entries appended while replay runs, malformed or forged entries (never a crash, never a silent
skip), stale-lock recovery, and closes that do not match their start."""

import json
from pathlib import Path

import pytest

from oasis.exec.changeset import Changesets
from oasis.exec.gate import Gate, RunReport
from oasis.exec.projection import ExecProjection
from oasis.exec.promote import Promoter
from oasis.replay import replay

TOML = """threshold = 0.90
[baseline]
suites = ["tests"]
[high_risk]
modify_existing = ["tests/**"]
any_change = ["gate.toml"]
"""


class FakeRunner:
    name = "fake"

    def run(self, tree, suites, package, workdir, timeout_s):
        return RunReport(json.loads((Path(tree) / "results.json").read_text()), 0, 1)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    for rel, text in {"src/app.py": "A = 1\n", "tests/test_base.py": "# b\n", "gate.toml": TOML,
                      "results.json": json.dumps({f"tests.test_base::t{i}": "passed" for i in range(10)})}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, newline="\n")
    return root


@pytest.fixture
def P(rt, repo):
    cs = Changesets(rt.ledger, default_repo=repo)
    return Promoter(rt.ledger, cs, Gate(rt.ledger, cs, FakeRunner()))


def submit(P, agent, text="A = 2\n"):
    return P.changesets.submit(agent, [{"path": "src/app.py", "content": text}], title="t").id


def full(rt, P):
    return replay(rt.ledger, live=rt.memory, check_tsa=False, exec_live=P)


def forge(rt, who, action, payload=None, **attrs):
    return rt.ledger.append(who.signer, action, payload=payload, attrs=attrs, session_id=who.session_id)


def rules(out):
    return [v["rule"] for v in out["exec"]["violations"]]


# ---------------------------------------------------------------- erasure of a submit is not tampering
def test_erased_submit_payload_is_skipped_not_a_problem(rt, P, agent):
    cid = submit(P, agent)
    P.gate.score(agent, cid)
    rt.ledger.erase(agent.signer, rt.ledger.find("change.submit", changeset_id=cid)[0].seq, "gdpr",
                    session_id=agent.session_id)
    out = full(rt, P)
    ex = out["exec"]
    assert out["ok"] and ex["artefact_problems"] == [] and ex["live_matches_ledger"]
    assert ex["overlays_skipped_erased"] == 1 and ex["overlays_checked"] == 0
    assert ex["by_state"] == {"scored_accepted": 1}


# ---------------------------------------------------------------- entries appended during replay
def test_entries_appended_while_replay_runs_are_not_a_mismatch(rt, P, agent):
    cid = submit(P, agent)

    class Racing:
        """The live promoter, with a gate run finishing just after replay captured its head."""
        def __init__(self):
            self.raced = False

        def __getattr__(self, name):
            return getattr(P, name)

        def lifecycle_state(self, cs_id, upto=None):
            if not self.raced:
                self.raced = True
                P.gate.score(agent, cid)
            return P.lifecycle_state(cs_id, upto=upto)

    out = replay(rt.ledger, check_tsa=False, exec_live=Racing())
    assert out["exec"]["live_matches_ledger"] and out["exec"]["by_state"] == {"submitted": 1}
    assert P.status(cid)["state"] == "scored_accepted"  # it really did move on meanwhile


# ---------------------------------------------------------------- malformed and forged entries
def test_malformed_entries_are_violations_not_crashes(rt, P, agent):
    good = submit(P, agent)
    forge(rt, agent, "change.submit")                          # no changeset_id
    forge(rt, agent, "change.materialize")                     # no changeset_id
    forge(rt, agent, "change.submit", changeset_id=["c_x"])    # not text
    forge(rt, agent, "exec.start", run_id={"a": 1})            # unhashable id
    forge(rt, agent, "gate.score", changeset_id=good, start_seq=[1])  # unhashable lookup key
    out = full(rt, P)
    assert rules(out) == ["malformed_entry"] * 5
    assert not out["ok"] and out["exec"]["changesets"] == 1


def test_promote_entries_without_op_id_or_hash_are_reported(rt, P, agent):
    cid = submit(P, agent)
    forge(rt, agent, "change.promote", payload={"backup_manifest_sha256": "x"}, changeset_id=cid, start_seq=1)
    forge(rt, agent, "change.promote", payload={"backup_manifest_sha256": "x"}, changeset_id=cid,
          op_id="../../x", start_seq=1)
    forge(rt, agent, "change.rollback", changeset_id=cid, op_id="r_0123456789ab", start_seq=1)  # no payload
    out = full(rt, P)
    probs = [p["problem"] for p in out["exec"]["artefact_problems"]]
    assert "invalid op_id None" in probs and "invalid op_id '../../x'" in probs
    assert "the entry records no backup manifest hash" in probs
    assert out["exec"]["backups_skipped_erased"] == 0 and out["exec"]["backups_checked"] == 0
    assert "malformed_entry" in rules(out) and not out["ok"]


# ---------------------------------------------------------------- stale-lock recovery
def test_stale_lock_recover_marks_the_open_operation_abandoned(rt, P, agent):
    cid = submit(P, agent)
    g = P.gate.score(agent, cid).end_seq
    # the process died after change.promote.start, before it wrote its journal
    forge(rt, agent, "change.promote.start", changeset_id=cid, op_id="p_0123456789ab", files=1, gate_seq=g)
    P.lock_path.write_text("12345")
    assert P.recover(agent)["recovered"]
    ex = full(rt, P)["exec"]
    assert ex["open"]["operations"] == [] and ex["abandoned_operations"] == ["p_0123456789ab"]
    assert ex["violations"] == []


# ---------------------------------------------------------------- a bad close leaves the real start open
def test_unmatched_close_does_not_consume_the_real_start(rt, P, agent):
    s = forge(rt, agent, "exec.start", run_id="r1").seq
    forge(rt, agent, "exec.run", run_id="r1", start_seq=99)
    p = ExecProjection().project(rt.ledger.iter_entries())
    assert list(p.open_runs) == ["r1"]
    forge(rt, agent, "exec.run", run_id="r1", start_seq=s)
    cid = submit(P, agent)
    other = submit(P, agent, "A = 3\n")
    gs = forge(rt, agent, "gate.start", changeset_id=cid).seq
    forge(rt, agent, "gate.score", changeset_id=other, start_seq=gs, verdict="rejected")
    p = ExecProjection().project(rt.ledger.iter_entries())
    assert p.open_runs == {} and list(p.open_gates) == [gs]
    assert [v["rule"] for v in p.violations] == ["unmatched_close", "unmatched_close"]

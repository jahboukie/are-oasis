"""Replay covers the execution engine (L2): the changeset lifecycle, gate runs, sandbox runs and
promotions are rebuilt from the ledger alone, checked against the lifecycle rules, compared with
the live promoter, and the overlay/backup manifests on disk are checked against the ledger."""

import json
from pathlib import Path

import pytest

from oasis.exec import promote as promote_mod
from oasis.exec.changeset import Changesets
from oasis.exec.gate import Gate, RunReport
from oasis.exec.projection import ExecProjection
from oasis.exec.promote import PromotionError, Promoter
from oasis.replay import replay

TOML = """threshold = 0.90
[baseline]
suites = ["tests"]
[high_risk]
modify_existing = ["tests/**"]
any_change = ["gate.toml", "src/core/**"]
"""
PASSING = json.dumps({f"tests.test_base::t{i}": "passed" for i in range(10)})


class FakeRunner:
    name = "fake"

    def run(self, tree, suites, package, workdir, timeout_s):
        return RunReport(json.loads((Path(tree) / "results.json").read_text()), 0, 1)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    for rel, text in {"src/app.py": "A = 1\n", "src/core/engine.py": "E = 1\n", "tests/test_base.py": "# b\n",
                      "gate.toml": TOML, "results.json": PASSING}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, newline="\n")
    return root


@pytest.fixture
def P(rt, repo):
    cs = Changesets(rt.ledger, default_repo=repo)
    return Promoter(rt.ledger, cs, Gate(rt.ledger, cs, FakeRunner()))


@pytest.fixture
def reviewer(rt):
    return rt.enter("Reviewer")


def scored(P, agent, path="src/app.py", text="A = 2\n"):
    c = P.changesets.submit(agent, [{"path": path, "content": text}], title="t")
    assert P.gate.score(agent, c.id).verdict == "accepted"
    return c.id


def full(rt, P):
    return replay(rt.ledger, live=rt.memory, check_tsa=False, exec_live=P)


def rules(out):
    return [v["rule"] for v in out["exec"]["violations"]]


def forge(rt, who, action, **attrs):
    """Append an entry the way buggy or bypassing code could: signed, but outside the L2 API."""
    return rt.ledger.append(who.signer, action, attrs=attrs, session_id=who.session_id)


# ---------------------------------------------------------------- a clean history replays clean
def test_full_lifecycle_replays_and_matches_live(rt, P, agent, reviewer, monkeypatch):
    normal = scored(P, agent)
    P.promote(agent, normal)
    P.rollback(agent, normal, "undo")
    high = scored(P, agent, "src/core/engine.py", "E = 2\n")
    assert P.promote(agent, high)["state"] == "pending_approval"
    P.approve(reviewer, high, "looked at it")
    real = promote_mod._replace
    monkeypatch.setattr(promote_mod, "_replace", lambda s, d: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(PromotionError):
        P.promote(agent, high)
    monkeypatch.setattr(promote_mod, "_replace", real)
    P.promote(agent, high)
    (P.changesets.default_repo / "results.json").write_text(json.dumps({"tests.test_base::t0": "failed"}))
    rejected = P.changesets.submit(agent, [{"path": "src/app.py", "content": "A = 9\n"}], title="t")
    assert P.gate.score(agent, rejected.id).verdict == "rejected"
    untouched = P.changesets.submit(agent, [{"path": "src/app.py", "content": "A = 8\n"}], title="t")

    out = full(rt, P)
    ex = out["exec"]
    assert out["ok"] and ex["violations"] == [] and ex["live_matches_ledger"] and ex["artefact_problems"] == []
    assert ex["by_state"] == {"promoted": 1, "rolled_back": 1, "scored_rejected": 1, "submitted": 1}
    assert ex["backups_checked"] == 3  # promote + rollback of `normal`, promote of `high`
    assert ex["open"] == {"exec_runs": [], "gate_runs": [], "operations": []}
    proj = ExecProjection().project(rt.ledger.iter_entries()).state()["changesets"]
    for cid in (normal, high, rejected.id, untouched.id):
        assert proj[cid]["state"] == P.status(cid)["state"]  # one transition function, two paths
    assert proj[high]["approvals"][0]["agent"] == "Reviewer"
    assert full(rt, P)["exec"]["state_digest"] == ex["state_digest"]  # deterministic


def test_prefix_replay_has_its_own_digest_and_skips_live_checks(rt, P, agent):
    cid = scored(P, agent)
    mid = rt.ledger.head().seq
    P.promote(agent, cid)
    early = replay(rt.ledger, upto=mid, check_tsa=False, exec_live=P)
    late = full(rt, P)
    assert early["ok"] and "live_matches_ledger" not in early["exec"]
    assert early["exec"]["by_state"] == {"scored_accepted": 1} and late["exec"]["by_state"] == {"promoted": 1}
    assert early["exec"]["state_digest"] != late["exec"]["state_digest"]


def test_erased_payloads_do_not_change_the_projection(rt, P, agent):
    cid = scored(P, agent)
    P.promote(agent, cid)
    before = full(rt, P)["exec"]
    pe = rt.ledger.find("change.promote", changeset_id=cid)[0]
    rt.ledger.erase(agent.signer, pe.seq, "test", session_id=agent.session_id)
    after = full(rt, P)
    assert after["exec"]["state_digest"] == before["state_digest"]
    assert after["exec"]["backups_skipped_erased"] == 1 and after["ok"]


# ---------------------------------------------------------------- rule breaks are found
def test_promotion_without_accepted_gate_is_a_violation(rt, P, agent):
    c = P.changesets.submit(agent, [{"path": "src/app.py", "content": "A = 3\n"}], title="t")
    forge(rt, agent, "change.promote.start", changeset_id=c.id, op_id="p_x", files=1, gate_seq=None)
    out = full(rt, P)
    assert not out["ok"] and "gate_not_accepted" in rules(out)


def test_self_approval_and_unapproved_high_risk_are_violations(rt, P, agent):
    cid = scored(P, agent, "src/core/engine.py", "E = 3\n")
    g = P.gate.latest(cid)["seq"]
    forge(rt, agent, "change.approve", changeset_id=cid, gate_seq=g, risk="high")
    forge(rt, agent, "change.promote.start", changeset_id=cid, op_id="p_y", files=1, gate_seq=g)
    out = full(rt, P)
    assert not out["ok"]
    assert {"self_approval", "unapproved_high_risk"} <= set(rules(out))


def test_scoring_after_promotion_is_a_violation(rt, P, agent):
    cid = scored(P, agent)
    P.promote(agent, cid)
    assert full(rt, P)["ok"]
    forge(rt, agent, "gate.start", changeset_id=cid, runner="fake")
    out = full(rt, P)
    assert "scored_after_promotion" in rules(out) and not out["ok"]


def test_unmatched_closes_and_unknown_changesets_are_violations(rt, P, agent, reviewer):
    forge(rt, agent, "exec.run", run_id="r_nope", start_seq=1, status="ok")
    forge(rt, agent, "change.materialize", changeset_id="c_never")
    forge(rt, agent, "exec.start", run_id="r_1")
    s = rt.ledger.head().seq
    forge(rt, reviewer, "exec.run", run_id="r_1", start_seq=s, status="ok")
    out = full(rt, P)
    assert sorted(rules(out)) == ["close_by_other_agent", "unknown_changeset", "unmatched_close"]


def test_open_operations_are_listed_but_do_not_fail(rt, P, agent):
    forge(rt, agent, "exec.start", run_id="r_open")
    c = P.changesets.submit(agent, [{"path": "src/app.py", "content": "A = 4\n"}], title="t")
    forge(rt, agent, "gate.start", changeset_id=c.id, runner="fake")
    out = full(rt, P)
    assert out["ok"]
    assert out["exec"]["open"]["exec_runs"] == ["r_open"]
    assert len(out["exec"]["open"]["gate_runs"]) == 1


# ---------------------------------------------------------------- on-disk artefacts vs the ledger
def test_tampered_overlay_and_backup_manifests_are_found(rt, P, agent):
    cid = scored(P, agent)
    op = P.promote(agent, cid)["op_id"]
    other = P.changesets.submit(agent, [{"path": "src/app.py", "content": "A = 5\n"}], title="t")
    m = P.changesets.overlays_root / other.id / "manifest.json"
    m.write_bytes(m.read_bytes() + b" ")
    b = P.backups_root / op / "manifest.json"
    b.write_bytes(b.read_bytes() + b" ")
    out = full(rt, P)
    probs = {(p["changeset_id"], p["artefact"]) for p in out["exec"]["artefact_problems"]}
    assert probs == {(other.id, "overlay"), (cid, "backup")}
    assert not out["ok"] and out["verified"]  # the ledger itself is fine: the files on disk are not


def test_cli_replay_includes_the_execution_engine(rt, P, agent, monkeypatch, capsys):
    from oasis.cli import main

    scored(P, agent)
    monkeypatch.setenv("OASIS_AGENT", "Tester")
    with pytest.raises(SystemExit) as done:
        main(["--home", str(rt.cfg.home), "audit", "replay", "--no-tsa"])
    out = json.loads(capsys.readouterr().out)
    assert done.value.code == 0 and out["ok"]
    assert out["exec"]["by_state"] == {"scored_accepted": 1} and out["exec"]["live_matches_ledger"]

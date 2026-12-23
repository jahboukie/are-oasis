"""L2 promotion: all-or-nothing apply, approval stub, rollback, crash recovery (Phase 2 exit
criterion: promotion is atomic under a simulated crash, every step is in the ledger, and replay
still equals live)."""

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from oasis.exec import promote as promote_mod
from oasis.exec.changeset import Changesets
from oasis.exec.gate import Gate, RunReport
from oasis.exec.promote import PromotionError, Promoter
from oasis.ledger import LedgerError
from oasis.replay import replay

TOML = """threshold = 0.90
[baseline]
suites = ["tests"]
[high_risk]
modify_existing = ["tests/**"]
any_change = ["gate.toml", "src/core/**"]
"""
ORIG = {
    "src/app.py": "def f():\n    return 1\n",
    "src/core/engine.py": "ENGINE = 1\n",
    "README.md": "hello\n",
    "tests/test_base.py": "# baseline\n",
}


class FakeRunner:
    name = "fake"

    def run(self, tree, suites, package, workdir, timeout_s):
        res = json.loads((Path(tree) / "results.json").read_text())
        return RunReport(res, 0, 1)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    for rel, text in {**ORIG, "gate.toml": TOML,
                      "results.json": json.dumps({f"tests.test_base::t{i}": "passed" for i in range(10)})}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, newline="\n")
    return root


@pytest.fixture
def P(rt, repo):
    cs = Changesets(rt.ledger, default_repo=repo)
    gate = Gate(rt.ledger, cs, FakeRunner())
    return Promoter(rt.ledger, cs, gate)


CHANGES = [
    {"path": "src/app.py", "content": "def f():\n    return 2\n"},
    {"path": "src/new/deep/mod.py", "content": "X = 1\n"},
    {"path": "README.md", "content": None},
]


def files(repo):
    return {p.relative_to(repo).as_posix(): p.read_text() for p in repo.rglob("*") if p.is_file()}


def scored(P, agent, changes=CHANGES):
    c = P.changesets.submit(agent, changes, title="t")
    assert P.gate.score(agent, c.id).verdict == "accepted"
    return c.id


# ---------------------------------------------------------------- happy path + audit
def test_promote_applies_everything_and_records_each_step(rt, P, agent, repo):
    cid = scored(P, agent)
    res = P.promote(agent, cid)
    assert res["state"] == "promoted"
    now = files(repo)
    assert now["src/app.py"] == "def f():\n    return 2\n" and now["src/new/deep/mod.py"] == "X = 1\n"
    assert "README.md" not in now
    assert not P.journal_path.exists() and not P.lock_path.exists()
    assert not list(repo.rglob("*.tmp"))
    actions = [e.action for e in rt.ledger.iter_entries() if e.attrs.get("changeset_id") == cid]
    assert actions == ["change.submit", "gate.start", "gate.score", "change.promote.start", "change.promote"]
    assert P.status(cid)["state"] == "promoted"
    with pytest.raises(PromotionError, match="already promoted"):
        P.promote(agent, cid)
    out = replay(rt.ledger, live=rt.memory, check_tsa=False)
    assert out["ok"] and out["state_matches_ledger"]


def test_needs_an_accepted_gate_and_an_unchanged_repo(P, agent, repo):
    c = P.changesets.submit(agent, CHANGES, title="t")
    with pytest.raises(PromotionError, match="has not been through the gate"):
        P.promote(agent, c.id)
    (repo / "results.json").write_text(json.dumps({"tests.test_base::t0": "failed"}))
    bad = P.changesets.submit(agent, [{"path": "src/app.py", "content": "x = 0\n"}], title="t")
    assert P.gate.score(agent, bad.id).verdict == "rejected"
    with pytest.raises(PromotionError, match="not 'accepted'"):
        P.promote(agent, bad.id)


def test_drift_after_the_gate_refuses_promotion(P, agent, repo):
    cid = scored(P, agent)
    (repo / "unrelated.txt").write_text("someone added a file")
    before = files(repo)
    with pytest.raises(PromotionError, match="changed since the gate"):
        P.promote(agent, cid)
    assert files(repo) == before


# ---------------------------------------------------------------- approval (L6 stub)
def test_high_risk_is_parked_until_someone_else_approves(rt, P, agent, repo):
    cid = scored(P, agent, [{"path": "src/core/engine.py", "content": "ENGINE = 2\n"}])
    for _ in range(2):
        assert P.promote(agent, cid)["state"] == "pending_approval"
    assert len(rt.ledger.find("change.pending_approval", changeset_id=cid)) == 1
    assert (repo / "src/core/engine.py").read_text() == "ENGINE = 1\n"
    with pytest.raises(PromotionError, match="cannot approve their own"):
        P.approve(agent, cid, "looks fine")
    reviewer = rt.enter("Reviewer")
    with pytest.raises(PromotionError, match="needs a reason"):
        P.approve(reviewer, cid, " ")
    P.approve(reviewer, cid, "reviewed the diff")
    assert P.status(cid)["state"] == "approved"
    assert P.promote(agent, cid)["state"] == "promoted"
    assert (repo / "src/core/engine.py").read_text() == "ENGINE = 2\n"


def test_cli_approve_refuses_without_an_interactive_terminal(rt, P, agent, monkeypatch):
    from oasis.cli import main

    cid = scored(P, agent, [{"path": "src/core/engine.py", "content": "ENGINE = 2\n"}])
    monkeypatch.setenv("OASIS_AGENT", "Reviewer")
    with pytest.raises(SystemExit, match="interactive terminal"):
        main(["--home", str(rt.cfg.home), "change", "approve", cid, "--reason", "x"])
    # the NUL device claims to be a TTY on Windows; it must not count as a person
    import os

    from oasis.cli import _interactive_console

    with open(os.devnull) as nul:
        monkeypatch.setattr(sys, "stdin", nul)
        assert _interactive_console() is False
        with pytest.raises(SystemExit, match="interactive terminal"):
            main(["--home", str(rt.cfg.home), "change", "approve", cid, "--reason", "x"])
    assert not rt.ledger.find("change.approve", changeset_id=cid)


# ---------------------------------------------------------------- failure + crash
def test_failure_mid_commit_rolls_everything_back(rt, P, agent, repo, monkeypatch):
    cid = scored(P, agent)
    before = files(repo)
    calls = {"n": 0}
    real = promote_mod._replace

    def flaky(src, dst):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk full")
        real(src, dst)

    monkeypatch.setattr(promote_mod, "_replace", flaky)
    with pytest.raises(PromotionError, match="rolled back"):
        P.promote(agent, cid)
    assert files(repo) == before
    assert not (repo / "src/new").exists()  # created directories removed again
    assert not P.journal_path.exists() and not P.lock_path.exists()
    failed = rt.ledger.find("change.promote.failed", changeset_id=cid)
    assert len(failed) == 1 and failed[0].attrs["restored"] is True
    assert P.status(cid)["state"] == "promote_failed"
    monkeypatch.setattr(promote_mod, "_replace", real)
    assert P.promote(agent, cid)["state"] == "promoted"


CRASH = textwrap.dedent("""
    import os, sys
    from oasis.runtime import Oasis
    from oasis.exec import promote as pm
    from oasis.exec.changeset import Changesets
    from oasis.exec.gate import Gate
    home, repo, cid, sid = sys.argv[1:5]
    rt = Oasis(home=home)
    calls = {"n": 0}
    real = pm._replace
    def crash(src, dst):
        calls["n"] += 1
        if calls["n"] == 2:
            os._exit(9)  # the process dies mid-commit: no except, no finally
        real(src, dst)
    pm._replace = crash
    cs = Changesets(rt.ledger, default_repo=repo)
    pm.Promoter(rt.ledger, cs, Gate(rt.ledger, cs)).promote(rt.identity.resume("Tester", sid), cid)
""")


def test_crash_mid_commit_is_recovered(rt, P, agent, repo, tmp_path):
    cid = scored(P, agent)
    before = files(repo)
    script = tmp_path / "crash.py"
    script.write_text(CRASH)
    proc = subprocess.run([sys.executable, str(script), str(rt.cfg.home), str(repo), cid, agent.session_id],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 9, proc.stderr
    assert files(repo) != before  # half-applied on disk
    assert P.journal_path.exists() and P.lock_path.exists()
    with pytest.raises(PromotionError, match="recover"):
        P.promote(agent, cid)
    res = P.recover(agent)
    assert res["recovered"] and res["restored"] and res["changeset_id"] == cid
    assert files(repo) == before and not list(repo.rglob("*.tmp"))
    assert not P.journal_path.exists() and not P.lock_path.exists()
    starts = rt.ledger.find("change.promote.start", changeset_id=cid)
    assert len(starts) == 1 and not rt.ledger.find("change.promote", changeset_id=cid)
    assert rt.ledger.find("change.recover", changeset_id=cid)
    assert P.promote(agent, cid)["state"] == "promoted"
    assert rt.ledger.verify(check_tsa=False).ok
    assert P.recover(agent) == {"recovered": False, "reason": "nothing to recover"}


# ---------------------------------------------------------------- rollback
def test_rollback_restores_and_refuses_if_files_moved_on(rt, P, agent, repo):
    before = files(repo)
    cid = scored(P, agent)
    P.promote(agent, cid)
    res = P.rollback(agent, cid, "changed my mind")
    assert res["state"] == "rolled_back" and files(repo) == before
    assert P.status(cid)["state"] == "rolled_back"
    with pytest.raises(PromotionError, match="rolled back"):
        P.promote(agent, cid)

    cid2 = scored(P, agent, [{"path": "src/app.py", "content": "def f():\n    return 3\n"}])
    P.promote(agent, cid2)
    (repo / "src/app.py").write_text("edited after promotion\n")
    with pytest.raises(PromotionError, match="rolled back"):
        P.rollback(agent, cid2, "too late")
    assert (repo / "src/app.py").read_text() == "edited after promotion\n"  # nothing overwritten


# ---------------------------------------------------------------- refusals
def test_suspended_agent_cannot_promote_and_nothing_changes(rt, P, agent, repo):
    cid = scored(P, agent)
    before = files(repo)
    rt.identity.suspend("Tester", "kill switch")
    with pytest.raises(LedgerError, match="suspended"):
        P.promote(agent, cid)
    assert files(repo) == before and not P.lock_path.exists()


def test_a_held_lock_blocks_a_second_promotion(P, agent, repo):
    cid = scored(P, agent)
    P.lock_path.write_text("12345")
    with pytest.raises(PromotionError, match="another promotion"):
        P.promote(agent, cid)
    assert P.recover(agent)["recovered"]  # stale lock released, audited
    assert P.promote(agent, cid)["state"] == "promoted"

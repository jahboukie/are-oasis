"""L2 gate: exact threshold, hard gates, baseline comparison, audit (Phase 2 exit criterion:
gate rejects < 90 %, accepts at 90 %, hard gate overrides a 100 % score)."""

import json
import textwrap
from pathlib import Path

import pytest

from oasis.exec.changeset import Changesets
from oasis.exec.gate import Gate, HostRunner, RunReport, compute_score, parse_junit
from oasis.ledger import LedgerError

FAKE_TOML = """threshold = 0.90
[baseline]
suites = ["tests"]
[high_risk]
modify_existing = ["tests/**"]
any_change = ["gate.toml"]
"""


class FakeRunner:
    """Reports whatever results.json in the tree says; can misbehave on request."""

    name = "fake"

    def __init__(self):
        self.calls = 0
        self.import_ok = True
        self.timed_out = False
        self.side_effect = None

    def run(self, tree, suites, package, workdir, timeout_s):
        self.calls += 1
        if self.side_effect:
            self.side_effect(Path(tree))
        if not self.import_ok:
            return RunReport({}, None, 1, import_ok=False, import_detail="elsewhere/pkg/__init__.py")
        results = json.loads((Path(tree) / "results.json").read_text())
        return RunReport({} if self.timed_out else results, None if self.timed_out else 0, 1,
                         timed_out=self.timed_out)


def results(passed=0, failed=0, prefix="tests.test_base::p", skipped=0, extra=None):
    r = {f"{prefix}{i}": "passed" for i in range(passed)}
    r.update({f"tests.test_agent::f{i}": "failed" for i in range(failed)})
    r.update({f"tests.test_base::s{i}": "skipped" for i in range(skipped)})
    r.update(extra or {})
    return r


@pytest.fixture
def frepo(tmp_path):
    root = tmp_path / "repo"
    (root / "tests").mkdir(parents=True)
    (root / "gate.toml").write_text(FAKE_TOML)
    (root / "tests" / "test_base.py").write_text("# baseline tests live here\n")
    (root / "results.json").write_text(json.dumps(results(passed=89)))
    return root


@pytest.fixture
def fake():
    return FakeRunner()


@pytest.fixture
def fgate(rt, frepo, fake):
    cs = Changesets(rt.ledger, default_repo=frepo)
    return Gate(rt.ledger, cs, fake), cs


def submit(cs, agent, res, extra_changes=()):
    return cs.submit(agent, [{"path": "results.json", "content": json.dumps(res)}, *extra_changes], title="t").id


# ---------------------------------------------------------------- exit criteria
def test_89_percent_is_rejected(fgate, agent):
    gate, cs = fgate
    r = gate.score(agent, submit(cs, agent, results(passed=89, failed=11)))
    assert (r.passed, r.required, r.verdict) == (89, 100, "rejected")
    assert r.hard_failures == []  # rejected on score alone


def test_90_percent_is_accepted(fgate, agent):
    gate, cs = fgate
    r = gate.score(agent, submit(cs, agent, results(passed=89, failed=10, extra={"tests.test_agent::ok": "passed"})))
    assert (r.passed, r.required, r.verdict) == (90, 100, "accepted")
    assert r.score == pytest.approx(0.9)


def test_hard_gate_overrides_a_100_percent_score(fgate, agent):
    gate, cs = fgate
    change = results(passed=89)
    del change["tests.test_base::p0"]  # a baseline test silently disappears
    r = gate.score(agent, submit(cs, agent, change))
    assert r.score == 1.0 and r.passed == r.required == 88
    assert r.verdict == "rejected" and r.hard_failures == ["baseline_regression"]
    assert r.regressions == ["tests.test_base::p0"]


# ---------------------------------------------------------------- other hard gates
def test_skipping_a_baseline_test_is_a_regression(fgate, agent):
    gate, cs = fgate
    change = results(passed=89, extra={"tests.test_base::p3": "skipped"})
    r = gate.score(agent, submit(cs, agent, change))
    assert "baseline_regression" in r.hard_failures and r.verdict == "rejected"


def test_tests_in_files_the_change_modifies_are_removed_not_regressions(fgate, agent, frepo):
    gate, cs = fgate
    change = results(passed=89)
    del change["tests.test_base::p0"]
    cid = submit(cs, agent, change, [{"path": "tests/test_base.py", "content": "# rewritten\n"}])
    r = gate.score(agent, cid)
    assert r.removed_by_change == ["tests.test_base::p0"] and r.regressions == []
    assert r.verdict == "accepted" and r.risk == "high"  # promotion will still need a human


def test_repo_modified_during_the_run(fgate, agent, frepo, fake):
    gate, cs = fgate
    cid = submit(cs, agent, results(passed=89, extra={"tests.test_agent::ok": "passed"}))
    fake.side_effect = lambda tree: (frepo / "planted.txt").write_text("written outside the overlay")
    r = gate.score(agent, cid)
    assert "repo_modified" in r.hard_failures and r.verdict == "rejected"


def test_wrong_code_timeout_and_no_tests(fgate, agent, fake):
    gate, cs = fgate
    cid = submit(cs, agent, results(passed=90))
    fake.import_ok = False
    assert gate.score(agent, cid, fresh_baseline=True).hard_failures == ["wrong_code"]
    fake.import_ok, fake.timed_out = True, True
    r = gate.score(agent, cid, fresh_baseline=True)
    assert "timeout" in r.hard_failures and r.verdict == "rejected"
    fake.timed_out = False
    empty = submit(cs, agent, {})
    assert "no_tests" in gate.score(agent, empty).hard_failures


def test_stale_base_is_a_hard_failure(fgate, agent, frepo):
    gate, cs = fgate
    cid = submit(cs, agent, results(passed=95))
    (frepo / "results.json").write_text(json.dumps(results(passed=1)))  # repo moved on
    r = gate.score(agent, cid)
    assert r.hard_failures == ["stale_base"] and r.verdict == "rejected"


# ---------------------------------------------------------------- scoring rules
def test_environmental_skips_do_not_count_but_agent_skips_do(fgate, agent, frepo):
    gate, cs = fgate
    (frepo / "results.json").write_text(json.dumps(results(passed=9, skipped=1)))
    cid = submit(cs, agent, results(passed=9, skipped=1, extra={"tests.test_agent::new": "skipped"}))
    r = gate.score(agent, cid)
    assert r.required == 10 and r.passed == 9  # s0 excluded (skipped on base too); agent skip counts
    assert r.not_passed == ["tests.test_agent::new"] and r.verdict == "accepted"


def test_compute_score_is_exact_at_the_threshold():
    base = {f"t{i}": "passed" for i in range(9)}
    nine_of_ten = compute_score(base, {**base, "n": "failed"}, 0.9, set())
    assert nine_of_ten["meets_threshold"]
    eight_of_nine = compute_score(base, {**base, "t0": "failed"}, 0.9, set())
    assert not eight_of_nine["meets_threshold"] and eight_of_nine["regressions"] == ["t0"]
    assert not compute_score({}, {}, 0.9, set())["meets_threshold"]


# ---------------------------------------------------------------- audit + baseline cache
def test_gate_is_audited_and_the_baseline_is_cached(rt, fgate, agent, fake):
    gate, cs = fgate
    cid = submit(cs, agent, results(passed=90))
    r1 = gate.score(agent, cid)
    r2 = gate.score(agent, cid)
    assert not r1.baseline_cached and r2.baseline_cached and r2.baseline_seq == r1.baseline_seq
    assert fake.calls == 3  # base once, change twice
    start, end = rt.ledger.entry(r1.start_seq), rt.ledger.entry(r1.end_seq)
    assert (start.action, end.action) == ("gate.start", "gate.score")
    assert end.attrs["changeset_id"] == cid and end.attrs["verdict"] == "accepted"
    assert end.attrs["runner"] == "fake" and end.attrs["start_seq"] == start.seq
    assert "tests.test_base::p0" not in json.dumps(end.attrs)  # per-test ids only in the payload
    assert len(rt.ledger.find("gate.baseline")) == 1
    assert gate.latest(cid)["seq"] == r2.end_seq
    assert rt.ledger.verify(check_tsa=False).ok


def test_suspended_agent_cannot_score(rt, fgate, agent):
    gate, cs = fgate
    cid = submit(cs, agent, results(passed=90))
    rt.identity.suspend("Tester", "kill switch")
    with pytest.raises(LedgerError, match="suspended"):
        gate.score(agent, cid)


def test_parse_junit_keeps_the_worst_outcome(tmp_path):
    p = tmp_path / "j.xml"
    p.write_text(textwrap.dedent("""\
        <testsuites><testsuite>
          <testcase classname="tests.test_a" name="test_ok"/>
          <testcase classname="tests.test_a" name="test_bad"><failure message="x"/></testcase>
          <testcase classname="tests.test_a" name="test_bad"><error message="teardown"/></testcase>
          <testcase classname="tests.test_a" name="test_skip"><skipped message="s"/></testcase>
          <testcase classname="" name="tests.test_b"><error message="collection"/></testcase>
        </testsuite></testsuites>"""))
    assert parse_junit(p) == {"tests.test_a::test_ok": "passed", "tests.test_a::test_bad": "error",
                              "tests.test_a::test_skip": "skipped", "tests.test_b": "error"}


# ---------------------------------------------------------------- the real host runner
HOST_TOML = """threshold = 0.90
[baseline]
suites = ["tests"]
[high_risk]
modify_existing = ["tests/**"]
any_change = ["gate.toml"]
[runner]
package = "{package}"
timeout_s = 60
"""


@pytest.fixture
def hrepo(tmp_path):
    root = tmp_path / "hrepo"
    (root / "src" / "pkg").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "gate.toml").write_text(HOST_TOML.format(package="pkg"))
    (root / "src" / "pkg" / "__init__.py").write_text("def double(x):\n    return 2 * x\n")
    (root / "tests" / "test_pkg.py").write_text(
        "import pytest\nfrom pkg import double\n\n"
        "@pytest.mark.parametrize('x', range(9))\n"
        "def test_double(x):\n    assert double(x) == x + x\n")
    return root


@pytest.fixture
def hgate(rt, hrepo):
    cs = Changesets(rt.ledger, default_repo=hrepo)
    return Gate(rt.ledger, cs, HostRunner()), cs


def failing_tests(n):
    return "".join(f"def test_new_{i}():\n    assert False\n\n" for i in range(n))


def test_host_runner_accepts_at_exactly_90_percent(hgate, agent):
    gate, cs = hgate
    c = cs.submit(agent, [{"path": "tests/test_new.py", "content": failing_tests(1)}], title="one failing")
    assert c.agent_tests == ["tests/test_new.py"] and c.risk == "normal"
    r = gate.score(agent, c.id)
    assert (r.passed, r.required, r.verdict, r.hard_failures) == (9, 10, "accepted", [])


def test_host_runner_rejects_below_90_percent(hgate, agent):
    gate, cs = hgate
    c = cs.submit(agent, [{"path": "tests/test_new.py", "content": failing_tests(2)}], title="two failing")
    r = gate.score(agent, c.id)
    assert (r.passed, r.required, r.verdict) == (9, 11, "rejected")


def test_host_runner_tests_the_changed_code_and_catches_regressions(hgate, agent):
    gate, cs = hgate
    c = cs.submit(agent, [{"path": "src/pkg/__init__.py", "content": "def double(x):\n    return 2 * x + (x == 3)\n"}],
                  title="subtle bug")
    r = gate.score(agent, c.id)
    assert r.verdict == "rejected" and r.hard_failures == ["baseline_regression"]
    assert r.regressions == ["tests.test_pkg::test_double[3]"]


def test_host_runner_refuses_to_score_the_wrong_code(hgate, agent, hrepo):
    gate, cs = hgate
    (hrepo / "gate.toml").write_text(HOST_TOML.format(package="json"))  # stdlib: not in the tree
    c = cs.submit(agent, [{"path": "tests/test_new.py", "content": "def test_x():\n    pass\n"}], title="t")
    r = gate.score(agent, c.id)
    assert "wrong_code" in r.hard_failures and r.verdict == "rejected"


def test_host_runner_timeout(hgate, agent):
    gate, cs = hgate
    c = cs.submit(agent, [{"path": "tests/test_slow.py",
                           "content": "import time\n\ndef test_slow():\n    time.sleep(30)\n"}], title="slow")
    r = gate.score(agent, c.id, timeout_s=8)
    assert "timeout" in r.hard_failures and r.verdict == "rejected"

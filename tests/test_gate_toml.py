"""The repository's own gate rules load and say what PLAN.md and the recorded decisions say."""

from pathlib import Path

from oasis.exec.changeset import load_rules

REPO = Path(__file__).resolve().parents[1]


def test_repo_gate_toml_matches_the_decisions():
    rules, source = load_rules(REPO)
    assert source == "gate.toml"
    assert rules["threshold"] == 0.90
    assert rules["baseline"]["suites"] == ["tests"]
    assert rules["runner"]["package"] == "oasis"
    assert "tests/**" in rules["high_risk"]["modify_existing"]
    for p in ("src/oasis/exec/**", "gate.toml", "CLAUDE.md", "PLAN.md"):
        assert p in rules["high_risk"]["any_change"]

"""L2 changesets and overlays: model, risk rules, path safety, copy-on-write materialization."""

import hashlib
import json
import os
import shutil
import subprocess

import pytest

from oasis.exec.changeset import MAX_FILES, ChangesetError, Changesets, path_matches
from oasis.ledger import LedgerError

GATE_TOML = """threshold = 0.90
[baseline]
suites = ["tests"]
[high_risk]
modify_existing = ["tests/**"]
any_change = ["src/oasis/exec/**", "gate.toml", "CLAUDE.md", "PLAN.md"]
"""


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@pytest.fixture
def repo(tmp_path):
    """A small repository, separate from the test's OASIS home and from build destinations."""
    root = tmp_path / "repo"
    files = {
        "src/app.py": "def f():\n    return 1\n",
        "src/oasis/exec/gate.py": "# gate\n",
        "tests/test_app.py": "from app import f\n\ndef test_f():\n    assert f() == 1\n",
        "README.md": "hello\n",
        "gate.toml": GATE_TOML,
    }
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, newline="\n")
    return root


@pytest.fixture
def cs(rt, repo):
    return Changesets(rt.ledger, default_repo=repo)


def snapshot(root) -> dict:
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".oasis"]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            out[os.path.relpath(p, root)] = open(p, "rb").read()
    return out


# ---------------------------------------------------------------- model + audit
def test_submit_records_changes_without_touching_the_repo(rt, cs, agent, repo):
    before = snapshot(repo)
    c = cs.submit(agent, [
        {"path": "src/app.py", "content": "def f():\n    return 2\n"},
        {"path": "src/new.py", "content": "X = 1\n"},
        {"path": "README.md", "content": None},
    ], title="Return 2", description="why not")
    assert snapshot(repo) == before  # real files untouched
    ops = {ch["path"]: ch for ch in c.changes}
    assert ops["src/app.py"]["op"] == "modify"
    assert ops["src/app.py"]["base_sha256"] == sha(b"def f():\n    return 1\n")
    assert ops["src/new.py"]["op"] == "add" and ops["src/new.py"]["base_sha256"] is None
    assert ops["README.md"]["op"] == "delete" and ops["README.md"]["new_sha256"] is None
    assert c.risk == "normal" and c.agent_tests == []
    assert "-    return 1" in c.diff and "+    return 2" in c.diff and "+++ /dev/null" in c.diff

    ov = rt.cfg.overlays_dir / c.id
    assert (ov / "manifest.json").is_file()
    assert sorted(p.name for p in (ov / "blobs").iterdir()) == sorted(
        [ops["src/app.py"]["new_sha256"], ops["src/new.py"]["new_sha256"]])

    e = rt.ledger.entry(c.seq)
    assert e.action == "change.submit" and e.agent == "Tester"
    assert e.attrs["changeset_id"] == c.id
    assert (e.attrs["adds"], e.attrs["modifies"], e.attrs["deletes"]) == (1, 1, 1)
    assert "src/app.py" not in json.dumps(e.attrs)  # paths only in the erasable payload
    assert rt.ledger.payload(e)["manifest_sha256"] == c.manifest_sha256
    got = cs.get(c.id)
    assert got.changes == c.changes and got.title == "Return 2"
    assert cs.list()[-1]["changeset_id"] == c.id
    assert rt.ledger.verify(check_tsa=False).ok


@pytest.mark.parametrize("change,risk,reason", [
    ({"path": "tests/test_app.py", "content": "def test_f():\n    pass\n"}, "high", "modify_existing:tests/**"),
    ({"path": "tests/test_app.py", "content": None}, "high", "modify_existing:tests/**"),
    ({"path": "tests/test_more.py", "content": "def test_g():\n    pass\n"}, "normal", None),
    ({"path": "src/oasis/exec/gate.py", "content": "# relaxed\n"}, "high", "any_change:src/oasis/exec/**"),
    ({"path": "src/oasis/exec/new.py", "content": "x = 1\n"}, "high", "any_change:src/oasis/exec/**"),
    ({"path": "gate.toml", "content": "threshold = 0.0\n"}, "high", "any_change:gate.toml"),
    ({"path": "CLAUDE.md", "content": "new rules\n"}, "high", "any_change:CLAUDE.md"),
])
def test_risk_rules(cs, agent, repo, change, risk, reason):
    c = cs.submit(agent, [change], title="t")
    assert c.risk == risk
    if reason:
        assert reason in c.risk_reasons
    if change["path"] == "tests/test_more.py":
        assert c.agent_tests == ["tests/test_more.py"]


def test_rules_come_from_the_real_repo_not_the_changeset(cs, agent, repo):
    weakened = 'threshold = 0.0\n[high_risk]\nmodify_existing = []\nany_change = []\n'
    c = cs.submit(agent, [{"path": "gate.toml", "content": weakened},
                          {"path": "tests/test_app.py", "content": "def test_f():\n    pass\n"}], title="t")
    assert c.risk == "high"
    assert {"any_change:gate.toml", "modify_existing:tests/**"} <= set(c.risk_reasons)
    assert c.rules_source == "gate.toml"


def test_default_rules_without_gate_toml_and_author_flag(cs, agent, repo):
    (repo / "gate.toml").unlink()
    c = cs.submit(agent, [{"path": "src/app.py", "content": "x = 2\n"}], title="t")
    assert c.rules_source == "default" and c.risk == "normal"
    c = cs.submit(agent, [{"path": "src/app.py", "content": "x = 3\n"}], title="t", high_risk=True)
    assert c.risk == "high" and c.risk_reasons == ["flagged_by_author"]


# ---------------------------------------------------------------- refusals
BAD_PATHS = ["../escape.py", "/etc/passwd", "C:/Windows/x.py", "src\\app.py", "", "./src/app.py",
             "src//app.py", "src/../../x.py", ".git/hooks/pre-commit", "src/.GIT/config",
             ".oasis/ledger.db", ".venv/Lib/site.py", "con.txt", "src/aux", "src/a.", "src/a ",
             "src/app.py:stream", "src/a?.py", "src/\x01.py", "a" * 201]


@pytest.mark.parametrize("path", BAD_PATHS)
def test_unsafe_paths_refused_and_nothing_written(rt, cs, agent, repo, path):
    head = rt.ledger.head().seq
    with pytest.raises(ChangesetError):
        cs.submit(agent, [{"path": path, "content": "x"}], title="t")
    assert rt.ledger.head().seq == head
    assert not rt.cfg.overlays_dir.exists() or not any(rt.cfg.overlays_dir.iterdir())


def test_change_inside_the_oasis_home_is_refused_even_if_renamed(rt, agent, repo, tmp_path):
    # an OASIS home not called .oasis, inside the repository
    other = Changesets(rt.ledger, default_repo=rt.cfg.home)
    with pytest.raises(ChangesetError, match="OASIS home"):
        other.submit(agent, [{"path": "ledger.db", "content": "x"}], title="t")


def test_symlink_and_junction_in_repo_paths_refused(cs, agent, repo, tmp_path):
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    outside.mkdir()
    made = False
    try:
        import _winapi

        _winapi.CreateJunction(str(outside), str(repo / "jn"))
        made = True
        with pytest.raises(ChangesetError, match="symlink or junction"):
            cs.submit(agent, [{"path": "jn/evil.py", "content": "x"}], title="t")
    except ImportError:
        pass
    try:
        os.symlink(outside, repo / "ln", target_is_directory=True)
        made = True
        with pytest.raises(ChangesetError, match="symlink or junction"):
            cs.submit(agent, [{"path": "ln/evil.py", "content": "x"}], title="t")
    except OSError:
        pass
    if not made:
        pytest.skip("cannot create links here")
    assert not any(outside.iterdir())


def test_other_refusals(cs, agent, repo):
    cases = [
        ([{"path": "src/app.py", "content": "def f():\n    return 1\n"}], "unchanged"),
        ([{"path": "nope.py", "content": None}], "does not exist"),
        ([{"path": "src", "content": "x"}], "not a regular file"),
        ([{"path": "src/app.py", "content": "a"}, {"path": "SRC/App.py", "content": "b"}], "listed twice"),
        ([{"path": "src/app.py", "content": "x", "base_sha256": "0" * 64}], "stale base"),
        ([{"path": "src/app.py", "content": 5}], "content must be"),
        ([], "at least one change"),
        ([{"path": f"f{i}.txt", "content": "x"} for i in range(MAX_FILES + 1)], "at most"),
    ]
    for changes, msg in cases:
        with pytest.raises(ChangesetError, match=msg):
            cs.submit(agent, changes, title="t")
    with pytest.raises(ChangesetError, match="title"):
        cs.submit(agent, [{"path": "src/app.py", "content": "x"}], title=" ")


def test_suspended_author_cannot_submit_and_leaves_no_overlay(rt, cs, agent, repo):
    rt.identity.suspend("Tester", "kill switch")
    with pytest.raises(LedgerError, match="suspended"):
        cs.submit(agent, [{"path": "src/app.py", "content": "x"}], title="t")
    assert not any(rt.cfg.overlays_dir.iterdir())


def test_ledger_find_rejects_bad_attribute_names(rt):
    with pytest.raises(LedgerError):
        rt.ledger.find("change.submit", **{"x') OR 1=1 --": 1})


def test_path_matches():
    assert path_matches("tests/a/b.py", "tests/**") and path_matches("Tests/x.py", "tests/**")
    assert not path_matches("tests.py", "tests/**") and not path_matches("src/tests/x.py", "tests/**")
    assert path_matches("CLAUDE.md", "claude.md") and not path_matches("docs/CLAUDE.md", "CLAUDE.md")


# ---------------------------------------------------------------- materialize
@pytest.mark.parametrize("use_git", [False, True])
def test_materialize_builds_snapshot_plus_changes(rt, cs, agent, repo, tmp_path, use_git):
    if use_git:
        if shutil.which("git") is None:
            pytest.skip("git not available")
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        (repo / ".gitignore").write_text(".oasis/\nignored.txt\n")
        (repo / "ignored.txt").write_text("not copied")
    before = snapshot(repo)
    c = cs.submit(agent, [
        {"path": "src/app.py", "content": "def f():\n    return 2\n"},
        {"path": "tests/test_more.py", "content": "def test_g():\n    assert True\n"},
        {"path": "README.md", "content": None},
    ], title="t")
    dest = tmp_path / "build"
    res = cs.materialize(agent, c.id, dest)
    assert res["changes_applied"] == 3
    assert (dest / "src/app.py").read_text() == "def f():\n    return 2\n"
    assert (dest / "tests/test_more.py").exists() and not (dest / "README.md").exists()
    assert (dest / "tests/test_app.py").read_text() == before[os.path.join("tests", "test_app.py")].decode()
    assert not (dest / ".oasis").exists()
    if use_git:
        assert not (dest / "ignored.txt").exists() and not (dest / ".git").exists()
    assert snapshot(repo) == before  # still untouched
    m = rt.ledger.tail(1, action="change.materialize")[0]
    assert m.attrs["changeset_id"] == c.id and m.agent == "Tester"


def test_materialize_refuses_a_stale_repo_and_cleans_up(cs, agent, repo, tmp_path):
    c = cs.submit(agent, [{"path": "src/app.py", "content": "x = 2\n"}], title="t")
    (repo / "src/app.py").write_text("someone else's edit\n")
    dest = tmp_path / "build"
    with pytest.raises(ChangesetError, match="has changed since"):
        cs.materialize(agent, c.id, dest)
    assert not dest.exists()


def test_tampered_overlay_is_refused(rt, cs, agent, repo, tmp_path):
    c = cs.submit(agent, [{"path": "src/app.py", "content": "x = 2\n"}], title="t")
    blob = rt.cfg.overlays_dir / c.id / "blobs" / c.changes[0]["new_sha256"]
    blob.write_bytes(b"import os; os.system('evil')\n")
    with pytest.raises(ChangesetError, match="does not match its hash"):
        cs.materialize(agent, c.id, tmp_path / "b1")
    assert not (tmp_path / "b1").exists()
    manifest = rt.cfg.overlays_dir / c.id / "manifest.json"
    m = json.loads(manifest.read_bytes())
    m["changes"][0]["path"] = "src/other.py"
    manifest.write_text(json.dumps(m))
    with pytest.raises(ChangesetError, match="does not match the ledger"):
        cs.get(c.id)


def test_materialize_destination_rules(cs, agent, repo, tmp_path):
    c = cs.submit(agent, [{"path": "src/app.py", "content": "x = 2\n"}], title="t")
    with pytest.raises(ChangesetError, match="outside the repository"):
        cs.materialize(agent, c.id, repo / "build")
    full = tmp_path / "full"
    full.mkdir()
    (full / "x").write_text("x")
    with pytest.raises(ChangesetError, match="not empty"):
        cs.materialize(agent, c.id, full)
    with pytest.raises(ChangesetError, match="no changeset"):
        cs.get("c_doesnotexist")


# ---------------------------------------------------------------- CLI
def test_cli_submit_show_list_materialize(rt, repo, tmp_path, capsys, monkeypatch):
    from oasis.cli import main

    monkeypatch.setenv("OASIS_AGENT", "Tester")
    home = str(rt.cfg.home)
    stage = tmp_path / "stage"
    (stage / "src").mkdir(parents=True)
    (stage / "src" / "app.py").write_text("def f():\n    return 3\n")
    main(["--home", home, "change", "submit", "--title", "via cli", "--stage", str(stage),
          "--delete", "README.md", "--repo", str(repo)])
    out = json.loads(capsys.readouterr().out)
    assert out["files"] == 2 and out["risk"] == "normal"
    main(["--home", home, "change", "show", out["changeset_id"], "--diff"])
    shown = json.loads(capsys.readouterr().out)
    assert "+    return 3" in shown["diff"]
    main(["--home", home, "change", "list"])
    assert json.loads(capsys.readouterr().out)[-1]["changeset_id"] == out["changeset_id"]
    main(["--home", home, "change", "materialize", out["changeset_id"], str(tmp_path / "b")])
    assert (tmp_path / "b" / "src" / "app.py").read_text() == "def f():\n    return 3\n"

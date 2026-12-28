"""`oasis runtime prune` (TASKS.md Phase 2 follow-up): quarantined runtime trees (`.q-*`, ~76 MB
each) and temp trees left by a crashed install (`.t-*`) used to be kept forever. Prune deletes
them, records the plan before deleting and the outcome after, and never touches anything else:
not the pinned install, not unknown entries, not links, not what a link points to."""

import json
import os
import stat
import sys
import time

import pytest

from oasis.exec import runtimes
from oasis.exec.runtimes import PRUNE_TEMP_GRACE_S, RuntimeStore


@pytest.fixture
def store(rt, tmp_path):
    return RuntimeStore(rt.ledger, tmp_path / "runtimes")


def tree(root, files=None):
    for rel, data in (files or {"python.wasm": b"x" * 1000, "lib/os.py": b"y" * 24}).items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(data)
    return root


def quarantined(store, agent):
    """A broken install moved aside by the real quarantine step (so the ledger links it)."""
    tree(store._dir(runtimes.spec()))
    return store._quarantine(agent, runtimes.DEFAULT_RUNTIME, store._dir(runtimes.spec()), "test: broken")


def age(path, seconds):
    """Make every entry of the tree look last written `seconds` ago (deepest first)."""
    t = time.time() - seconds
    for p in sorted(path.rglob("*"), key=lambda p: -len(p.parts)) + [path]:
        os.utime(p, (t, t))


def link_dir(target, link):
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


# ---------------------------------------------------------------- what is removed, and the audit trail
def test_prune_removes_quarantined_and_abandoned_temp_trees_and_is_audited(store, rt, agent, tmp_path):
    q = quarantined(store, agent)
    q_seq = rt.ledger.tail(1)[0].seq
    old_tmp = tree(store.root / ".t-0123abcd")
    age(old_tmp, PRUNE_TEMP_GRACE_S + 60)
    ro = q / "lib" / "os.py"
    os.chmod(ro, stat.S_IREAD)  # read-only files are removed too (Windows refuses by default)

    res = store.prune(agent)
    assert sorted(res["removed"]) == sorted([q.name, old_tmp.name]) and res["failed"] == []
    assert res["bytes_freed"] == 2 * 1024
    assert not q.exists() and not old_tmp.exists()

    start, end = rt.ledger.entry(res["start_seq"]), rt.ledger.entry(res["seq"])
    assert start.action == "runtime.prune.start" and start.agent == "Tester"
    targets = {t["name"]: t for t in start.attrs["targets"]}
    assert targets[q.name]["kind"] == "quarantined" and targets[q.name]["quarantine_seq"] == q_seq
    assert targets[old_tmp.name]["kind"] == "temp" and "quarantine_seq" not in targets[old_tmp.name]
    assert start.attrs["bytes"] == 2 * 1024
    assert end.action == "runtime.prune" and end.attrs["start_seq"] == start.seq
    assert sorted(end.attrs["removed"]) == sorted(res["removed"]) and end.attrs["failed"] == []
    assert end.attrs["bytes_freed"] == 2 * 1024 and rt.ledger.payload(end) is None
    assert rt.ledger.verify(check_tsa=False).ok


def test_the_plan_is_recorded_before_anything_is_deleted(store, rt, agent, monkeypatch):
    q = quarantined(store, agent)
    seen = []
    real = runtimes._remove_tree

    def watching(path):
        seen.append((rt.ledger.head().action, path.exists()))
        return real(path)

    monkeypatch.setattr(runtimes, "_remove_tree", watching)
    store.prune(agent)
    assert seen == [("runtime.prune.start", True)] and not q.exists()


def test_quarantined_elsewhere_is_still_pruned_without_a_link(store, rt, agent):
    other = tree(store.root / ".q-89abcdef")  # e.g. quarantined by another home sharing this root
    res = store.prune(agent)
    assert res["removed"] == [other.name]
    assert rt.ledger.entry(res["start_seq"]).attrs["targets"][0]["quarantine_seq"] is None


# ---------------------------------------------------------------- what is kept
def test_everything_else_is_left_alone(store, agent):
    pinned = tree(store._dir(runtimes.spec()))
    legacy = tree(store._legacy_dir(runtimes.spec()))
    unpinned = tree(store.root / ("ab" * 8))  # another OASIS version's install, maybe in use
    young = tree(store.root / ".t-0000beef")  # an install may still be extracting here
    odd = [tree(store.root / n) for n in (".q-NOTHEX00", ".q-0123", "q-01234567", ".x-01234567")]
    (store.root / ".q-feedface").write_text("a file, not a tree")
    before = sorted(p.name for p in store.root.rglob("*"))

    res = store.prune(agent)
    assert res["removed"] == [] and "start_seq" not in res  # nothing to do: nothing recorded
    assert sorted(p.name for p in store.root.rglob("*")) == before
    kept = {k["name"]: k["reason"] for k in res["kept"]}
    assert "not pinned" in kept[unpinned.name] and "written to less than" in kept[young.name]
    assert "not a plain directory" in kept[".q-feedface"]
    assert pinned.name not in kept and legacy.name not in kept and not any(p.name in kept for p in odd)


def test_a_link_named_like_a_quarantine_is_not_followed(store, rt, agent, tmp_path):
    outside = tree(tmp_path / "precious")
    store.root.mkdir(parents=True)
    link = store.root / ".q-0badc0de"
    link_dir(outside, link)
    inner = quarantined(store, agent)
    link_dir(outside, inner / "lib" / "escape")  # a link INSIDE a pruned tree: removed, not followed

    res = store.prune(agent)
    assert res["removed"] == [inner.name]
    assert os.path.lexists(link) and (outside / "python.wasm").read_bytes() == b"x" * 1000
    assert (outside / "lib" / "os.py").exists()
    assert any(k["name"] == link.name and "link" in k["reason"] for k in res["kept"])
    assert res["bytes_freed"] == 1024  # one tree of 1000 + 24 bytes: the linked tree was not counted


def test_dry_run_deletes_and_records_nothing(store, rt, agent):
    q = quarantined(store, agent)
    head = rt.ledger.head().seq
    res = store.prune(agent, dry_run=True)
    assert res["dry_run"] and res["removed"] == [] and [r["name"] for r in res["remove"]] == [q.name]
    assert res["bytes"] == 1024 and q.exists() and rt.ledger.head().seq == head


def test_a_missing_runtimes_root_is_nothing_to_prune(store, agent):
    assert not store.root.exists()
    assert store.prune(agent)["removed"] == []


# ---------------------------------------------------------------- failures are recorded, not hidden
def test_a_tree_that_cannot_be_removed_is_recorded_as_failed(store, rt, agent, monkeypatch):
    stuck = quarantined(store, agent)
    gone = tree(store.root / ".q-00000001")
    real = runtimes._remove_tree

    def remove(path):
        if path.name == stuck.name:
            return ["PermissionError: in use"]  # e.g. a file held open by a scanner
        return real(path)

    monkeypatch.setattr(runtimes, "_remove_tree", remove)
    res = store.prune(agent)
    assert res["removed"] == [gone.name] and res["bytes_freed"] == 1024
    assert res["failed"] == [{"name": stuck.name, "errors": ["PermissionError: in use"]}]
    end = rt.ledger.entry(res["seq"])
    assert end.attrs["failed"] == [stuck.name] and end.attrs["removed"] == [gone.name]
    assert rt.ledger.payload(end) == {"errors": {stuck.name: ["PermissionError: in use"]}}
    monkeypatch.setattr(runtimes, "_remove_tree", real)
    assert store.prune(agent)["removed"] == [stuck.name]  # a later prune finishes the job


def test_a_tree_removed_concurrently_counts_as_removed(store, agent, monkeypatch):
    q = quarantined(store, agent)
    real = runtimes._remove_tree

    def racing(path):
        real(path)  # another prune got there first...
        return real(path)  # ...so ours finds nothing: not an error

    monkeypatch.setattr(runtimes, "_remove_tree", racing)
    res = store.prune(agent)
    assert res["removed"] == [q.name] and res["failed"] == []


def test_the_outcome_is_recorded_even_when_a_removal_raises(store, rt, agent, monkeypatch):
    first, second = tree(store.root / ".q-00000001"), tree(store.root / ".q-00000002")
    real = runtimes._remove_tree

    def remove(path):
        if path.name == first.name:
            raise TypeError("open() missing required argument 'flags'")  # what the old retry raised
        return real(path)

    monkeypatch.setattr(runtimes, "_remove_tree", remove)
    res = store.prune(agent)
    assert res["removed"] == [second.name] and not second.exists()
    assert res["failed"] == [{"name": first.name, "errors": ["TypeError: open() missing required argument 'flags'"]}]
    end = rt.ledger.entry(res["seq"])
    assert end.action == "runtime.prune" and end.attrs["failed"] == [first.name]


def test_an_interrupted_prune_still_records_its_outcome(store, rt, agent, monkeypatch):
    first, second = tree(store.root / ".q-00000001"), tree(store.root / ".q-00000002")

    def interrupted(path):
        raise KeyboardInterrupt

    monkeypatch.setattr(runtimes, "_remove_tree", interrupted)
    with pytest.raises(KeyboardInterrupt):
        store.prune(agent)
    end = rt.ledger.tail(1)[0]
    assert end.action == "runtime.prune" and end.attrs["interrupted"] is True
    assert end.attrs["removed"] == [] and end.attrs["failed"] == [first.name, second.name]
    assert rt.ledger.entry(end.attrs["start_seq"]).action == "runtime.prune.start"


# ---------------------------------------------------------------- read-only trees and links (review fixes)
def test_only_deletions_are_retried_and_an_error_never_escapes(tmp_path, monkeypatch):
    """shutil.rmtree reports failures of os.open / os.scandir / os.lstat too; retrying those with
    one argument used to raise TypeError out of the prune."""
    d = tree(tmp_path / ".q-00000001")

    def failing_rmtree(path, onexc=None, onerror=None):
        for fn in (os.open, os.scandir, os.lstat):
            exc = PermissionError(13, "Permission denied", str(path))
            if onexc is not None:
                onexc(fn, str(path), exc)
            else:
                onerror(fn, str(path), (PermissionError, exc, None))

    monkeypatch.setattr(runtimes.shutil, "rmtree", failing_rmtree)
    errs = runtimes._remove_tree(d)
    assert len(errs) == 3 and all(e.startswith("PermissionError") for e in errs)


def test_links_and_junctions_are_detected_without_python_3_12_helpers(store, agent, tmp_path, monkeypatch):
    """Python 3.11 has no os.path.isjunction: detection must not depend on it."""
    monkeypatch.delattr(os.path, "isjunction", raising=False)
    outside = tree(tmp_path / "outside", {"big.bin": b"z" * 5000})
    store.root.mkdir(parents=True)
    top = store.root / ".q-0badc0de"
    link_dir(outside, top)
    assert runtimes._is_link(top) and not runtimes._is_link(outside)
    res = store.prune(agent, dry_run=True)
    assert res["remove"] == [] and any(k["name"] == top.name for k in res["kept"])


def test_a_link_loop_inside_a_tree_is_neither_followed_nor_endless(store, agent):
    q = tree(store.root / ".q-00000001", {"a/f.txt": b"0123456789"})
    link_dir(q, q / "a" / "loop1")
    link_dir(q / "a", q / "a" / "loop2")
    t = time.perf_counter()
    plan = store.prune_plan()
    assert time.perf_counter() - t < 5 and plan["remove"][0]["bytes"] == 10
    assert store.prune(agent)["removed"] == [q.name] and not q.exists()


def test_a_temp_tree_written_to_recently_is_kept_even_if_its_top_dir_is_old(store, agent):
    t = tree(store.root / ".t-0000abcd", {"lib/deep/a.py": b"a"})
    age(t, PRUNE_TEMP_GRACE_S + 3600)  # all old ...
    (t / "lib" / "deep" / "b.py").write_bytes(b"b")  # ... then the install writes deep down
    for d in (t / "lib" / "deep", t / "lib", t):
        os.utime(d, (time.time() - 2 * PRUNE_TEMP_GRACE_S,) * 2)  # directory times still old
    res = store.prune(agent)
    assert res["removed"] == [] and t.exists()
    assert any(k["name"] == t.name and "written to" in k["reason"] for k in res["kept"])


@pytest.mark.skipif(os.name != "nt", reason="Windows read-only attribute retry")
def test_the_windows_retry_never_clears_read_only_through_a_link(tmp_path):
    target = tmp_path / "private.txt"
    target.write_text("k")
    os.chmod(target, stat.S_IREAD)
    link = tmp_path / "link.txt"
    os.symlink(target, link)
    runtimes._make_writable(str(link))
    assert not os.stat(target).st_mode & stat.S_IWRITE  # the target is still read-only
    os.chmod(target, stat.S_IWRITE | stat.S_IREAD)


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory permissions")
def test_posix_read_only_dirs_are_removed_without_touching_link_targets(store, agent, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("k")
    os.chmod(secret, 0o600)
    q = tree(store.root / ".q-00000001", {"lib/x.py": b"x", "deny/y": b"y"})
    os.symlink(secret, q / "lib" / "key-link")
    os.chmod(q / "lib", 0o555)
    os.chmod(q / "deny", 0o000)
    res = store.prune(agent)
    assert res["removed"] == [q.name] and res["failed"] == [] and not q.exists()
    assert stat.S_IMODE(os.stat(secret).st_mode) == 0o600


# ---------------------------------------------------------------- CLI
def test_prune_cli_requires_an_agent(tmp_path, monkeypatch):
    from oasis.cli import main

    monkeypatch.delenv("OASIS_AGENT", raising=False)
    with pytest.raises(SystemExit, match="--agent"):
        main(["--home", str(tmp_path / ".oasis"), "runtime", "prune"])


def test_prune_cli(tmp_path, monkeypatch, capsys):
    from oasis.cli import main

    home = tmp_path / ".oasis"
    monkeypatch.delenv("OASIS_RUNTIMES_DIR", raising=False)
    q = tree(home / "runtimes" / ".q-0a0b0c0d")
    main(["--home", str(home), "runtime", "prune", "--dry-run", "--agent", "Pruner"])
    assert [r["name"] for r in json.loads(capsys.readouterr().out)["remove"]] == [q.name] and q.exists()
    main(["--home", str(home), "runtime", "prune", "--agent", "Pruner"])
    out = json.loads(capsys.readouterr().out)
    assert out["removed"] == [q.name] and not q.exists()

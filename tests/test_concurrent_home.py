"""Several processes opening a brand-new OASIS home at the same moment (TASKS.md Phase 2
follow-up). Before the fix, about 1 open in 10 failed with 'database is locked' (switching the
new database to WAL does not use SQLite's busy timeout), and some failed with FileExistsError
on the system key (check-then-create). Agent registration had the same key race, and two
processes entering the same new name at once made the loser fail."""

import os
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from oasis import keys as keys_mod
from oasis import ledger as ledger_mod
from oasis.config import Config
from oasis.keys import KeyStore
from oasis.ledger import Ledger, LedgerError
from oasis.runtime import Oasis

OPEN_AND_ENTER = """
import sys, time
from pathlib import Path
from oasis.config import Config
from oasis.runtime import Oasis
home, go_at = sys.argv[1], float(sys.argv[2])
while time.time() < go_at:
    pass
o = Oasis(cfg=Config(home=Path(home), tsa_urls=["http://fake-tsa.test"]))
s = o.enter("Wayfinder")
print(o.ledger.instance_id, s.signer.fpr, flush=True)
o.close()
"""


def test_processes_opening_a_new_home_at_once_all_succeed(tmp_path):
    procs_per_round, rounds = 8, 4
    env = dict(os.environ)
    for r in range(rounds):
        home = tmp_path / f"r{r}" / ".oasis"
        go_at = time.time() + 2.0  # all start together, after the interpreters are up
        procs = [
            subprocess.Popen([sys.executable, "-c", OPEN_AND_ENTER, str(home), repr(go_at)],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for _ in range(procs_per_round)
        ]
        outs = [p.communicate(timeout=120) for p in procs]
        failures = [err.strip().splitlines()[-1] for p, (_, err) in zip(procs, outs) if p.returncode != 0]
        assert not failures, f"round {r}: {failures}"
        lines = {out.strip() for out, _ in outs}
        assert len(lines) == 1, lines  # one instance id, one Wayfinder key, seen by every process

        with Oasis(cfg=Config(home=home, tsa_urls=["http://fake-tsa.test"])) as o:
            rep = o.ledger.verify(check_tsa=False)
            assert rep.ok, rep
            assert len(o.ledger.find("ledger.genesis")) == 1
            assert len(o.ledger.find("agent.register")) == 1
            assert len(o.ledger.find("agent.enter")) == procs_per_round
        # one key per identity, no temp files left behind by the processes that lost the race
        assert sorted(p.name for p in (home / "keys").iterdir()) == ["oasis.pem", "wayfinder.pem"]


def test_keys_are_published_whole_and_never_replaced(tmp_path):
    ks = KeyStore(tmp_path / "keys")
    first = ks.create("Alpha")
    before = (tmp_path / "keys" / "alpha.pem").read_bytes()
    with pytest.raises(FileExistsError):
        ks.create("alpha")
    assert (tmp_path / "keys" / "alpha.pem").read_bytes() == before
    assert ks.load("Alpha").fpr == first.fpr
    assert sorted(p.name for p in (tmp_path / "keys").iterdir()) == ["alpha.pem"]  # no temp files


def test_concurrent_load_or_create_yields_one_key(tmp_path):
    ks = KeyStore(tmp_path / "keys")
    barrier, fprs, errors = threading.Barrier(16), [], []

    def worker():
        barrier.wait()
        try:
            fprs.append(ks.load_or_create("Shared").fpr)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors and len(fprs) == 16 and len(set(fprs)) == 1
    assert ks.load("Shared").fpr == fprs[0]
    assert sorted(p.name for p in (tmp_path / "keys").iterdir()) == ["shared.pem"]


def test_without_hard_links_keys_are_still_created_exclusively(tmp_path, monkeypatch):
    def no_links(*_a, **_k):
        raise OSError("hard links not supported")

    monkeypatch.setattr(keys_mod.os, "link", no_links)
    ks = KeyStore(tmp_path / "keys")
    signer = ks.create("Beta")
    assert ks.load("Beta").fpr == signer.fpr
    with pytest.raises(FileExistsError):
        ks.create("Beta")
    assert sorted(p.name for p in (tmp_path / "keys").iterdir()) == ["beta.pem"]


def test_wal_switch_waits_for_a_lock_held_by_another_process(tmp_path):
    path = tmp_path / "new.db"
    holder = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
    holder.execute("BEGIN EXCLUSIVE")  # a brand-new db, locked as during another process's setup
    holder.execute("CREATE TABLE t (x)")
    threading.Timer(0.5, holder.execute, args=("COMMIT",)).start()
    t0 = time.monotonic()
    conn = ledger_mod.connect(path, timeout_s=10)
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert time.monotonic() - t0 >= 0.3  # it waited for the lock instead of failing
    finally:
        conn.close()
        holder.close()


def test_wal_switch_gives_up_with_a_clear_error(tmp_path):
    # An in-memory database can never be in WAL mode: connect retries, then reports it.
    with pytest.raises(LedgerError, match="WAL"):
        ledger_mod.connect(":memory:", timeout_s=0.2)


def test_entering_a_name_another_process_just_registered(cfg, tsa, monkeypatch):
    """The loser of a same-name registration race enters the winner's identity."""
    with Oasis(cfg=cfg, transport=tsa.transport) as a, Oasis(cfg=cfg, transport=tsa.transport) as b:
        real_get = b.identity.get
        calls = {"n": 0}

        def get_racing(name):
            calls["n"] += 1
            if calls["n"] == 1:  # b checks first and sees nothing; a registers in between
                a.enter("Twin")
                return None
            return real_get(name)

        monkeypatch.setattr(b.identity, "get", get_racing)
        s = b.enter("Twin")
        assert s.agent == "Twin" and s.signer.fpr == a.identity.signer("Twin").fpr
        assert len(b.ledger.find("agent.register")) == 1
        assert len(b.ledger.find("agent.enter")) == 2


def test_invalid_names_still_fail_to_enter(rt):
    from oasis.identity import IdentityError

    with pytest.raises(IdentityError):
        rt.enter("x")  # too short: the race tolerance must not hide real refusals
    with pytest.raises(IdentityError):
        rt.enter("Orphan", kind="subagent", parent="Nobody")


def test_the_ledger_still_rejects_a_second_genesis(cfg):
    led = Ledger(cfg)
    try:
        with pytest.raises(LedgerError, match="genesis"):
            led.append(led.system_signer(), "ledger.genesis", _genesis=True)
    finally:
        led.close()

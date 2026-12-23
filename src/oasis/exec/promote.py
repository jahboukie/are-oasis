"""Promotion (L2): apply an accepted changeset to the real files, all-or-nothing, audited.

Preconditions (checked before any file is touched):
  * the latest `gate.score` for the changeset is `accepted`;
  * the real repository is exactly the snapshot that gate run tested (repo digest equals the
    gate's base digest), so what lands is what was tested; any drift means re-score;
  * every changed file still has its base sha256 and every overlay blob matches its hash;
  * high-risk changesets need a `change.approve` for that gate run (else they are parked as
    `change.pending_approval`); the approver must not be the author. This is the stub for the
    L6 human-oversight queue: the CLI only approves from an interactive terminal.

Apply (one promotion at a time, OASIS_HOME/promote.lock):
  1. back up the current version of every touched file (OASIS_HOME/backups/<op id>/),
  2. write each new file to a temp file next to its target and fsync it,
  3. write a journal (OASIS_HOME/promote-journal.json), then rename temps over targets and
     delete deletions,
  4. verify every file's sha256, then remove the journal.
On any failure the backup is restored and the failure recorded. If the process dies mid-way,
the journal survives and `recover()` restores the backup. Rollback of a promoted changeset
is the same engine run in reverse and refuses if the files changed since promotion.

Ledger: change.pending_approval, change.approve, change.promote.start, change.promote,
change.promote.failed, change.rollback, change.recover. Paths stay in payloads.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path

from ..canonical import canonical, sha256_hex
from ..identity import Session
from ..ledger import Ledger
from . import overlay
from .changeset import Changesets
from .gate import Gate, repo_digest
from .paths import check_no_links, safe_relpath

_replace = os.replace  # indirection so tests can simulate a crash mid-commit
_unlink = os.unlink


class PromotionError(Exception):
    pass


@dataclass
class Step:
    path: str
    before: str | None   # sha256 expected now (None = must not exist)
    after: str | None    # sha256 after (None = delete)
    data: bytes | None   # new contents (None for delete)


def _sha(p: Path) -> str | None:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None


def _write_durable(p: Path, data: bytes) -> None:
    with open(p, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


class Promoter:
    def __init__(self, ledger: Ledger, changesets: Changesets, gate: Gate):
        self.ledger = ledger
        self.changesets = changesets
        self.gate = gate
        home = ledger.cfg.home
        self.lock_path = home / "promote.lock"
        self.journal_path = home / "promote-journal.json"
        self.backups_root = home / "backups"

    # ------------------------------------------------------------------ state
    def status(self, cs_id: str) -> dict:
        """Lifecycle derived from the ledger: submitted -> scored -> pending_approval/approved ->
        promoted -> rolled_back (or promote_failed)."""
        self.changesets.get(cs_id)  # existence + integrity
        state, last = "submitted", None
        events = []
        for action in ("gate.score", "change.pending_approval", "change.approve", "change.promote",
                       "change.promote.failed", "change.rollback"):
            events += self.ledger.find(action, changeset_id=cs_id)
        for e in sorted(events, key=lambda e: e.seq):
            last = e
            state = {
                "gate.score": f"scored_{e.attrs.get('verdict')}",
                "change.pending_approval": "pending_approval",
                "change.approve": "approved",
                "change.promote": "promoted",
                "change.promote.failed": "promote_failed",
                "change.rollback": "rolled_back",
            }[e.action]
        return {"changeset_id": cs_id, "state": state, "last_seq": last.seq if last else None,
                "gate": self.gate.latest(cs_id)}

    def _latest_gate(self, cs_id: str):
        found = self.ledger.find("gate.score", changeset_id=cs_id)
        if not found:
            raise PromotionError(f"{cs_id} has not been through the gate; run `oasis change score {cs_id}`")
        return found[-1]

    # ------------------------------------------------------------------ approval (L6 stub)
    def approve(self, session: Session, cs_id: str, reason: str) -> dict:
        cs = self.changesets.get(cs_id)
        g = self._latest_gate(cs_id)
        if g.attrs.get("verdict") != "accepted":
            raise PromotionError(f"{cs_id}: only gate-accepted changesets can be approved")
        if session.agent.lower() == cs.author.lower():
            raise PromotionError(f"{cs_id}: the author ({cs.author}) cannot approve their own changeset")
        if not reason or not reason.strip():
            raise PromotionError("an approval needs a reason")
        e = self.ledger.append(session.signer, "change.approve",
                               payload={"reason": reason.strip()},
                               attrs={"changeset_id": cs_id, "gate_seq": g.seq, "risk": cs.risk},
                               session_id=session.session_id)
        return {"changeset_id": cs_id, "approved_by": session.agent, "gate_seq": g.seq, "seq": e.seq}

    def _check_not_interrupted(self) -> None:
        """An interrupted operation leaves files half-applied; nothing else may run (and no drift
        message may mislead) until it is recovered."""
        if self.journal_path.exists():
            raise PromotionError("an interrupted promotion or rollback left files half-applied; "
                                 "run `oasis change recover` first")

    # ------------------------------------------------------------------ promote
    def promote(self, session: Session, cs_id: str) -> dict:
        self._check_not_interrupted()
        cs = self.changesets.get(cs_id)
        st = self.status(cs_id)["state"]
        if st in ("promoted",):
            raise PromotionError(f"{cs_id} is already promoted")
        if st == "rolled_back":
            raise PromotionError(f"{cs_id} was rolled back; submit a new changeset instead")
        g = self._latest_gate(cs_id)
        if g.attrs.get("verdict") != "accepted":
            raise PromotionError(f"{cs_id}: the latest gate verdict is {g.attrs.get('verdict')!r}, not 'accepted'")
        if cs.risk == "high":
            approvals = [a for a in self.ledger.find("change.approve", changeset_id=cs_id)
                         if a.attrs.get("gate_seq") == g.seq]
            if not approvals:
                if not self.ledger.find("change.pending_approval", changeset_id=cs_id, gate_seq=g.seq):
                    self.ledger.append(session.signer, "change.pending_approval",
                                       attrs={"changeset_id": cs_id, "gate_seq": g.seq,
                                              "risk_reasons": cs.risk_reasons},
                                       session_id=session.session_id)
                return {"changeset_id": cs_id, "state": "pending_approval", "gate_seq": g.seq,
                        "needs": "a human approval: `oasis change approve <id>` in an interactive terminal "
                                 "by someone other than the author"}

        repo = Path(cs.repo)
        gp = self.ledger.payload(g)
        base_digest = (gp or {}).get("detail", {}).get("base_digest")
        if not base_digest:
            raise PromotionError(f"{cs_id}: the gate record has no base digest (payload erased?); re-score")
        if repo_digest(repo) != base_digest:
            raise PromotionError(f"{cs_id}: the repository changed since the gate tested it; "
                                 f"re-score with `oasis change score {cs_id}`")
        steps = []
        for ch in cs.changes:
            data = None
            if ch["op"] != "delete":
                data = overlay.read_blob(self.changesets.overlays_root, cs_id, ch["new_sha256"])
            steps.append(Step(ch["path"], ch["base_sha256"], ch["new_sha256"], data))

        op_id = f"p_{uuid.uuid4().hex[:12]}"
        return self._run(session, "promote", cs_id, op_id, repo, steps, extra_attrs={"gate_seq": g.seq})

    # ------------------------------------------------------------------ rollback
    def rollback(self, session: Session, cs_id: str, reason: str) -> dict:
        self._check_not_interrupted()
        if self.status(cs_id)["state"] != "promoted":
            raise PromotionError(f"{cs_id} is not in the promoted state")
        pe = self.ledger.find("change.promote", changeset_id=cs_id)[-1]
        p = self.ledger.payload(pe)
        if p is None:
            raise PromotionError(f"{cs_id}: the promotion record was erased; cannot locate the backup")
        bdir = self.backups_root / pe.attrs["op_id"]
        manifest = self._load_backup(bdir, p["backup_manifest_sha256"])
        cs = self.changesets.get(cs_id)
        steps = []
        for ch in cs.changes:
            orig = manifest["files"][ch["path"]]
            data = self._backup_blob(bdir, orig) if orig else None
            steps.append(Step(ch["path"], ch["new_sha256"], orig, data))
        op_id = f"r_{uuid.uuid4().hex[:12]}"
        return self._run(session, "rollback", cs_id, op_id, Path(cs.repo), steps,
                         extra_attrs={"of_op": pe.attrs["op_id"]}, reason=reason)

    # ------------------------------------------------------------------ engine
    def _lock(self) -> None:
        try:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if self.journal_path.exists():
                raise PromotionError("an interrupted promotion needs `oasis change recover` first") from None
            raise PromotionError(f"another promotion holds {self.lock_path}; if none is running, "
                                 "run `oasis change recover`") from None
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)

    def _unlock(self) -> None:
        self.lock_path.unlink(missing_ok=True)

    @staticmethod
    def _load_backup(bdir: Path, expected: str) -> dict:
        body = (bdir / "manifest.json").read_bytes()
        if sha256_hex(body) != expected:
            raise PromotionError(f"backup manifest {bdir.name} does not match the ledger")
        return json.loads(body)

    @staticmethod
    def _backup_blob(bdir: Path, sha: str) -> bytes:
        data = (bdir / "blobs" / sha).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            raise PromotionError(f"backup blob {sha[:12]} does not match its hash")
        return data

    def _run(self, session: Session, kind: str, cs_id: str, op_id: str, repo: Path, steps: list[Step],
             extra_attrs: dict, reason: str | None = None) -> dict:
        self._lock()
        try:
            start = self.ledger.append(session.signer, f"change.{kind}.start",
                                       attrs={"changeset_id": cs_id, "op_id": op_id, "files": len(steps),
                                              **extra_attrs},
                                       session_id=session.session_id)
            try:
                backup_sha = self._apply(repo, steps, op_id, kind, cs_id)
            except BaseException as exc:
                restored = self._restore_from_journal()
                self.ledger.append(session.signer, f"change.{kind}.failed",
                                   payload={"error": f"{type(exc).__name__}: {exc}"},
                                   attrs={"changeset_id": cs_id, "op_id": op_id, "start_seq": start.seq,
                                          "error_type": type(exc).__name__, "restored": restored},
                                   session_id=session.session_id)
                if isinstance(exc, Exception):
                    raise PromotionError(f"{kind} of {cs_id} failed and was rolled back: {exc}") from exc
                raise
            try:
                end = self.ledger.append(
                    session.signer, "change.promote" if kind == "promote" else "change.rollback",
                    payload={"backup_manifest_sha256": backup_sha, "paths": [s.path for s in steps],
                             "reason": reason},
                    attrs={"changeset_id": cs_id, "op_id": op_id, "start_seq": start.seq, "files": len(steps),
                           **extra_attrs},
                    session_id=session.session_id)
            except BaseException:
                # nothing unaudited may stay applied
                self._undo(repo, steps, self.backups_root / op_id)
                raise
            return {"changeset_id": cs_id, "state": "promoted" if kind == "promote" else "rolled_back",
                    "op_id": op_id, "start_seq": start.seq, "seq": end.seq, "files": len(steps)}
        finally:
            self._unlock()

    def _apply(self, repo: Path, steps: list[Step], op_id: str, kind: str, cs_id: str) -> str:
        bdir = self.backups_root / op_id
        (bdir / "blobs").mkdir(parents=True)
        targets: dict[str, Path] = {}
        files: dict[str, str | None] = {}
        for s in steps:
            t = check_no_links(repo, safe_relpath(s.path))
            if t.exists() and not t.is_file():
                raise PromotionError(f"{s.path}: is not a regular file")
            cur = _sha(t)
            if cur != s.before:
                raise PromotionError(f"{s.path}: expected {str(s.before)[:12]}, found {str(cur)[:12]}")
            if cur is not None:
                (bdir / "blobs" / cur).write_bytes(t.read_bytes())
            targets[s.path], files[s.path] = t, cur
        body = canonical({"op_id": op_id, "kind": kind, "changeset_id": cs_id, "repo": str(repo), "files": files})
        (bdir / "manifest.json").write_bytes(body)

        # Plan every repository-side write, and journal the plan BEFORE making any of them, so a
        # failure or crash at any later point can be undone completely.
        temps = {s.path: str(targets[s.path].parent / f".{targets[s.path].name}.{op_id}.tmp")
                 for s in steps if s.data is not None}
        new_dirs: set[Path] = set()
        for s in steps:
            if s.data is not None:
                t = targets[s.path]
                new_dirs |= {p for p in [t.parent, *t.parent.parents] if not p.exists() and repo in p.parents}
        created_dirs = [str(d) for d in sorted(new_dirs, key=lambda p: len(p.parts))]
        journal = {"op_id": op_id, "kind": kind, "changeset_id": cs_id, "repo": str(repo),
                   "backup": str(bdir), "temps": temps, "created_dirs": created_dirs,
                   "steps": [{"path": s.path, "before": s.before, "after": s.after} for s in steps]}
        _write_durable(self.journal_path, canonical(journal))

        for d in created_dirs:
            Path(d).mkdir(exist_ok=True)
        for s in steps:
            if s.data is not None:
                _write_durable(Path(temps[s.path]), s.data)

        for s in steps:
            if s.data is None:
                _unlink(targets[s.path])
            else:
                _replace(temps[s.path], targets[s.path])
        for s in steps:
            if _sha(targets[s.path]) != s.after:
                raise PromotionError(f"{s.path}: verification failed after apply")
        self.journal_path.unlink()
        return sha256_hex(body)

    def _undo(self, repo: Path, steps: list[Step], bdir: Path) -> None:
        for s in steps:
            t = check_no_links(repo, safe_relpath(s.path))
            if s.before is None:
                if t.is_file():
                    t.unlink()
            elif _sha(t) != s.before:
                tmp = t.parent / f".{t.name}.undo.tmp"
                _write_durable(tmp, self._backup_blob(bdir, s.before))
                os.replace(tmp, t)

    def _restore_from_journal(self) -> bool:
        """Restore the state before the journaled operation. Returns True if it had a journal."""
        if not self.journal_path.exists():
            return False
        j = json.loads(self.journal_path.read_bytes())
        repo, bdir = Path(j["repo"]), Path(j["backup"])
        for tmp in j["temps"].values():
            Path(tmp).unlink(missing_ok=True)
        self._undo(repo, [Step(s["path"], s["before"], s["after"], None) for s in j["steps"]], bdir)
        for d in reversed(j["created_dirs"]):
            try:
                Path(d).rmdir()
            except OSError:
                pass
        for s in j["steps"]:
            t = repo / s["path"]
            if _sha(t) != s["before"]:
                raise PromotionError(f"recovery could not restore {s['path']}; backup is in {bdir}")
        self.journal_path.unlink()
        return True

    def recover(self, session: Session) -> dict:
        """After a crash: undo the journaled operation (if any) and release the lock, audited."""
        j = json.loads(self.journal_path.read_bytes()) if self.journal_path.exists() else None
        restored = self._restore_from_journal()
        had_lock = self.lock_path.exists()
        self._unlock()
        if not j and not had_lock:
            return {"recovered": False, "reason": "nothing to recover"}
        e = self.ledger.append(session.signer, "change.recover",
                               attrs={"changeset_id": j["changeset_id"] if j else None,
                                      "op_id": j["op_id"] if j else None, "kind": j["kind"] if j else None,
                                      "restored": restored, "stale_lock": had_lock and not j},
                               session_id=session.session_id)
        return {"recovered": True, "restored": restored, "seq": e.seq,
                "changeset_id": j["changeset_id"] if j else None}

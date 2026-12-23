"""Changesets (L2): proposed file changes, recorded before they can be tested or promoted.

Format (decision m_50157a41a7334019): full-file replacements. Each change is
    {path, op: add|modify|delete, base_sha256 (None for add), new_sha256 (None for delete)}
with the new contents stored in the overlay (overlay.py). Applying is deterministic, and
promotion will refuse any file whose sha256 no longer equals base_sha256.

Risk (decision m_72691ac1826e466f): rules come from the REAL repository's gate.toml, never
from the changeset. A changeset is high-risk if it edits or deletes an existing file under a
`modify_existing` pattern, touches any `any_change` pattern, or its author flags it.

Audit: `change.submit`, signed by the author. attrs hold counts, risk and rule ids only;
paths, title, description, the manifest hash and a unified diff (for people) go in the salted
payload. `change.materialize` records each time a changeset is turned into a test tree.
"""

from __future__ import annotations

import difflib
import hashlib
import tomllib
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from ..identity import Session
from ..ledger import Entry, Ledger
from . import overlay
from .paths import PathError, casefold_key, check_no_links, safe_relpath

MAX_FILES = 200
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_DIFF_BYTES = 512 * 1024

DEFAULT_RULES = {
    "threshold": 0.90,
    "baseline": {"suites": ["tests"]},
    "high_risk": {
        "modify_existing": ["tests/**"],
        "any_change": ["src/oasis/exec/**", "gate.toml", "CLAUDE.md", "PLAN.md"],
    },
    # package: imported before scoring and required to come from the materialized tree
    "runner": {"package": None, "timeout_s": 900.0},
}


class ChangesetError(Exception):
    pass


# ---------------------------------------------------------------------------- rules
def load_rules(repo: Path) -> tuple[dict, str]:
    """(rules, source): the repository's gate.toml, or the built-in defaults if it has none."""
    p = Path(repo) / "gate.toml"
    if not p.is_file():
        return DEFAULT_RULES, "default"
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ChangesetError(f"gate.toml is invalid: {exc}") from exc
    rules = {
        "threshold": float(data.get("threshold", DEFAULT_RULES["threshold"])),
        "baseline": {"suites": list(data.get("baseline", {}).get("suites", DEFAULT_RULES["baseline"]["suites"]))},
        "high_risk": {
            k: list(data.get("high_risk", {}).get(k, v)) for k, v in DEFAULT_RULES["high_risk"].items()
        },
        "runner": {
            "package": data.get("runner", {}).get("package", DEFAULT_RULES["runner"]["package"]),
            "timeout_s": float(data.get("runner", {}).get("timeout_s", DEFAULT_RULES["runner"]["timeout_s"])),
        },
    }
    if not (0 < rules["threshold"] <= 1):
        raise ChangesetError("gate.toml: threshold must be in (0, 1]")
    return rules, "gate.toml"


def path_matches(rel: str, pattern: str) -> bool:
    """'dir/**' matches everything under dir; other patterns match the exact path. Case-insensitive."""
    rel, pattern = rel.casefold(), pattern.casefold()
    if pattern.endswith("/**"):
        return rel.startswith(pattern[:-2])
    return rel == pattern


def classify_risk(changes: Iterable[dict], rules: dict, flagged: bool) -> tuple[str, list[str]]:
    reasons: list[str] = []
    for ch in changes:
        for pat in rules["high_risk"]["any_change"]:
            if path_matches(ch["path"], pat):
                reasons.append(f"any_change:{pat}")
        if ch["op"] in ("modify", "delete"):
            for pat in rules["high_risk"]["modify_existing"]:
                if path_matches(ch["path"], pat):
                    reasons.append(f"modify_existing:{pat}")
    if flagged:
        reasons.append("flagged_by_author")
    reasons = sorted(set(reasons))
    return ("high" if reasons else "normal"), reasons


def agent_tests(changes: Iterable[dict], rules: dict) -> list[str]:
    """New test files the changeset adds under a baseline suite (test_*.py)."""
    out = []
    for ch in changes:
        if ch["op"] != "add":
            continue
        name = PurePosixPath(ch["path"]).name
        if any(path_matches(ch["path"], f"{s.rstrip('/')}/**") for s in rules["baseline"]["suites"]) \
                and name.startswith("test_") and name.endswith(".py"):
            out.append(ch["path"])
    return sorted(out)


# ---------------------------------------------------------------------------- diff
def unified_diff(path: str, old: bytes | None, new: bytes | None) -> str:
    try:
        a = old.decode("utf-8").splitlines(keepends=True) if old is not None else []
        b = new.decode("utf-8").splitlines(keepends=True) if new is not None else []
    except UnicodeDecodeError:
        return f"Binary file {path} {'added' if old is None else 'deleted' if new is None else 'changed'}\n"
    lines = difflib.unified_diff(
        a, b, fromfile="/dev/null" if old is None else f"a/{path}",
        tofile="/dev/null" if new is None else f"b/{path}",
    )
    return "".join(l if l.endswith("\n") else l + "\n\\ No newline at end of file\n" for l in lines)


# ---------------------------------------------------------------------------- model
@dataclass
class Changeset:
    id: str
    author: str
    seq: int
    repo: str
    title: str
    description: str | None
    changes: list[dict]
    agent_tests: list[str]
    risk: str
    risk_reasons: list[str]
    rules_source: str
    manifest_sha256: str
    diff: str = ""
    diff_truncated: bool = False
    extra: dict = field(default_factory=dict)

    def summary(self) -> dict:
        ops = [c["op"] for c in self.changes]
        return {
            "changeset_id": self.id, "author": self.author, "seq": self.seq, "title": self.title,
            "risk": self.risk, "risk_reasons": self.risk_reasons, "files": len(ops),
            "adds": ops.count("add"), "modifies": ops.count("modify"), "deletes": ops.count("delete"),
            "agent_tests": self.agent_tests,
        }

    def to_dict(self) -> dict:
        return {**self.summary(), "repo": self.repo, "description": self.description,
                "changes": self.changes, "rules_source": self.rules_source,
                "manifest_sha256": self.manifest_sha256, "diff": self.diff,
                "diff_truncated": self.diff_truncated}


class Changesets:
    def __init__(self, ledger: Ledger, overlays_root: Path | None = None, default_repo: Path | None = None):
        self.ledger = ledger
        self.overlays_root = Path(overlays_root or ledger.cfg.overlays_dir)
        self.default_repo = Path(default_repo or ledger.cfg.home.parent)

    # ------------------------------------------------------------------ submit
    def submit(
        self,
        session: Session,
        changes: list[dict[str, Any]],
        title: str,
        description: str | None = None,
        repo: Path | None = None,
        high_risk: bool = False,
    ) -> Changeset:
        """changes: [{"path": "src/x.py", "content": str|bytes|None (None = delete),
                      "base_sha256": optional, the hash of the version the author edited}]"""
        if not isinstance(title, str) or not title.strip():
            raise ChangesetError("a changeset needs a title")
        if not changes:
            raise ChangesetError("a changeset needs at least one change")
        if len(changes) > MAX_FILES:
            raise ChangesetError(f"at most {MAX_FILES} files per changeset")
        repo_p = Path(repo or self.default_repo).resolve()
        if not repo_p.is_dir():
            raise ChangesetError(f"repository {repo_p} does not exist")
        home = self.ledger.cfg.home.resolve()
        rules, rules_source = load_rules(repo_p)

        seen: dict[str, str] = {}
        records: list[dict] = []
        blobs: dict[str, bytes] = {}
        diffs: list[str] = []
        total = 0
        for raw in changes:
            try:
                rel = safe_relpath(raw.get("path"))
                target = check_no_links(repo_p, rel)
            except PathError as exc:
                raise ChangesetError(str(exc)) from exc
            if home == target or home in target.parents:
                raise ChangesetError(f"{rel}: changes inside the OASIS home are not allowed")
            key = casefold_key(rel)
            if key in seen:
                raise ChangesetError(f"{rel}: listed twice (also as {seen[key]!r})")
            seen[key] = rel

            content = raw.get("content")
            if isinstance(content, str):
                content = content.encode("utf-8")
            if content is not None and not isinstance(content, (bytes, bytearray)):
                raise ChangesetError(f"{rel}: content must be text, bytes or None (delete)")
            if target.exists() and not target.is_file():
                raise ChangesetError(f"{rel}: exists and is not a regular file")
            old = target.read_bytes() if target.is_file() else None
            base = hashlib.sha256(old).hexdigest() if old is not None else None
            claimed = raw.get("base_sha256", base)
            if claimed != base:
                raise ChangesetError(
                    f"{rel}: stale base (you edited {str(claimed)[:12]}, the repository has {str(base)[:12]})")

            if content is None:
                if old is None:
                    raise ChangesetError(f"{rel}: cannot delete a file that does not exist")
                op, new_sha = "delete", None
            else:
                content = bytes(content)
                if len(content) > MAX_FILE_BYTES:
                    raise ChangesetError(f"{rel}: larger than {MAX_FILE_BYTES} bytes")
                total += len(content)
                new_sha = hashlib.sha256(content).hexdigest()
                if new_sha == base:
                    raise ChangesetError(f"{rel}: unchanged (no-op changes are refused)")
                op = "add" if old is None else "modify"
                blobs[new_sha] = content
            if total > MAX_TOTAL_BYTES:
                raise ChangesetError(f"changeset larger than {MAX_TOTAL_BYTES} bytes")
            records.append({"path": rel, "op": op, "base_sha256": base, "new_sha256": new_sha,
                            "size": None if content is None else len(content)})
            diffs.append(unified_diff(rel, old, content))

        records.sort(key=lambda r: r["path"])
        risk, reasons = classify_risk(records, rules, high_risk)
        tests = agent_tests(records, rules)
        diff = "".join(diffs)
        truncated = len(diff.encode("utf-8")) > MAX_DIFF_BYTES
        if truncated:
            diff = diff.encode("utf-8")[:MAX_DIFF_BYTES].decode("utf-8", errors="ignore")

        cs_id = f"c_{uuid.uuid4().hex[:16]}"
        manifest = {"changeset_id": cs_id, "author": session.agent, "repo": str(repo_p),
                    "changes": records, "agent_tests": tests, "risk": risk, "risk_reasons": reasons,
                    "rules": rules, "rules_source": rules_source}
        manifest_sha = overlay.write_overlay(self.overlays_root, cs_id, manifest, blobs)
        ops = [r["op"] for r in records]
        try:
            entry = self.ledger.append(
                session.signer,
                "change.submit",
                payload={"title": title.strip(), "description": description, "repo": str(repo_p),
                         "manifest_sha256": manifest_sha, "changes": records, "agent_tests": tests,
                         "diff": diff, "diff_truncated": truncated},
                attrs={"changeset_id": cs_id, "files": len(records), "adds": ops.count("add"),
                       "modifies": ops.count("modify"), "deletes": ops.count("delete"),
                       "agent_tests": len(tests), "risk": risk, "risk_reasons": reasons,
                       "rules_source": rules_source},
                session_id=session.session_id,
            )
        except BaseException:
            overlay.remove_overlay(self.overlays_root, cs_id)  # nothing unaudited stays behind
            raise
        return Changeset(cs_id, session.agent, entry.seq, str(repo_p), title.strip(), description, records,
                         tests, risk, reasons, rules_source, manifest_sha, diff, truncated)

    # ------------------------------------------------------------------ read
    def _entry(self, cs_id: str) -> Entry:
        found = self.ledger.find("change.submit", changeset_id=cs_id)
        if not found:
            raise ChangesetError(f"no changeset {cs_id!r}")
        return found[0]

    def get(self, cs_id: str) -> Changeset:
        """Load a changeset, verifying its overlay manifest against the ledger."""
        e = self._entry(cs_id)
        p = self.ledger.payload(e)
        if p is None:
            raise ChangesetError(f"changeset {cs_id}: its ledger payload was erased")
        try:
            m = overlay.load_manifest(self.overlays_root, cs_id, p["manifest_sha256"])
        except overlay.OverlayError as exc:
            raise ChangesetError(str(exc)) from exc
        return Changeset(cs_id, e.agent, e.seq, m["repo"], p["title"], p.get("description"), m["changes"],
                         m["agent_tests"], m["risk"], m["risk_reasons"], m["rules_source"],
                         p["manifest_sha256"], p.get("diff", ""), p.get("diff_truncated", False),
                         {"rules": m["rules"]})

    def list(self, limit: int = 50) -> list[dict]:
        out = []
        for e in self.ledger.find("change.submit")[-limit:]:
            a = e.attrs
            out.append({"changeset_id": a["changeset_id"], "author": e.agent, "seq": e.seq, "ts": e.ts,
                        "files": a["files"], "risk": a["risk"], "agent_tests": a["agent_tests"]})
        return out

    def materialize(self, session: Session, cs_id: str, dest: Path, repo: Path | None = None) -> dict:
        """Build a complete test tree (repository snapshot + changes) at dest, audited."""
        cs = self.get(cs_id)
        manifest = {"changeset_id": cs.id, "changes": cs.changes}
        try:
            res = overlay.materialize(Path(repo or cs.repo), manifest, self.overlays_root, Path(dest))
        except overlay.OverlayError as exc:
            raise ChangesetError(str(exc)) from exc
        self.ledger.append(session.signer, "change.materialize", payload={"dest": res["dest"]},
                           attrs={"changeset_id": cs_id, "files_copied": res["files_copied"],
                                  "changes_applied": res["changes_applied"]},
                           session_id=session.session_id)
        return res

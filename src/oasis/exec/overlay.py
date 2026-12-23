"""Copy-on-write overlays (L2): a changeset's new file contents, stored apart from the real files.

Layout, written only by OASIS code (never by hand):
    OASIS_HOME/overlays/<changeset id>/
        manifest.json        canonical JSON; its sha256 is recorded in the change.submit payload
        blobs/<sha256>       new file contents, content-addressed

The real repository is never written here. `materialize` builds a separate, complete working
tree (repository snapshot + the changes) for the gate to test, after checking every base hash,
blob hash and the manifest hash against the ledger.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

from ..canonical import canonical, sha256_hex
from .paths import PathError, check_no_links, is_link, safe_relpath

# Never copied into a materialized tree (state, VCS internals, environments, caches).
EXCLUDED_DIRS = {".git", ".oasis", ".venv", "__pycache__", ".pytest_cache", "node_modules"}


class OverlayError(Exception):
    pass


def overlay_dir(overlays_root: Path, cs_id: str) -> Path:
    return Path(overlays_root) / cs_id


def write_overlay(overlays_root: Path, cs_id: str, manifest: dict, blobs: dict[str, bytes]) -> str:
    """Atomically create the overlay directory. Returns the manifest sha256."""
    root = Path(overlays_root)
    root.mkdir(parents=True, exist_ok=True)
    final = overlay_dir(root, cs_id)
    if final.exists():
        raise OverlayError(f"overlay {cs_id} already exists")
    tmp = root / f".t-{uuid.uuid4().hex[:8]}"
    try:
        (tmp / "blobs").mkdir(parents=True)
        for digest, data in blobs.items():
            (tmp / "blobs" / digest).write_bytes(data)
        body = canonical(manifest)
        (tmp / "manifest.json").write_bytes(body)
        os.replace(tmp, final)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
    return sha256_hex(body)


def remove_overlay(overlays_root: Path, cs_id: str) -> None:
    shutil.rmtree(overlay_dir(overlays_root, cs_id), ignore_errors=True)


def load_manifest(overlays_root: Path, cs_id: str, expected_sha256: str) -> dict:
    p = overlay_dir(overlays_root, cs_id) / "manifest.json"
    if not p.is_file():
        raise OverlayError(f"overlay for {cs_id} is missing")
    body = p.read_bytes()
    if sha256_hex(body) != expected_sha256:
        raise OverlayError(f"overlay manifest for {cs_id} does not match the ledger")
    return json.loads(body)


def read_blob(overlays_root: Path, cs_id: str, digest: str) -> bytes:
    p = overlay_dir(overlays_root, cs_id) / "blobs" / digest
    if not p.is_file():
        raise OverlayError(f"overlay {cs_id}: blob {digest[:12]} is missing")
    data = p.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise OverlayError(f"overlay {cs_id}: blob {digest[:12]} does not match its hash")
    return data


def repo_files(repo: Path) -> list[str]:
    """Repository files to snapshot: git-tracked plus untracked-not-ignored when in a git work
    tree, otherwise every file outside EXCLUDED_DIRS. Returned as POSIX relpaths."""
    repo = Path(repo)
    rels: list[str] = []
    if (repo / ".git").exists():
        try:
            out = subprocess.run(
                ["git", "ls-files", "-co", "--exclude-standard", "-z"],
                cwd=repo, capture_output=True, check=True, timeout=60,
            ).stdout
            rels = [r for r in out.decode("utf-8").split("\0") if r]
        except (OSError, subprocess.SubprocessError) as exc:
            raise OverlayError(f"could not list repository files with git: {exc}") from exc
    else:
        for dirpath, dirnames, filenames in os.walk(repo):
            dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
            for fn in filenames:
                rels.append(Path(dirpath, fn).relative_to(repo).as_posix())
    keep = []
    for r in rels:
        parts = r.split("/")
        if any(p in EXCLUDED_DIRS or p.lower() in (".git", ".oasis", ".venv") for p in parts[:-1]):
            continue
        if (repo / r).is_file() or is_link(repo / r):  # skip files deleted but still in the index
            keep.append(r)
    return sorted(set(keep))


def materialize(repo: Path, manifest: dict, overlays_root: Path, dest: Path) -> dict:
    """Build dest = snapshot of repo + the changeset, verifying base hashes on the copy (what
    gets tested is exactly what was checked). dest must be new or empty, outside repo."""
    repo, dest = Path(repo).resolve(), Path(dest).resolve()
    if dest == repo or repo in dest.parents:
        raise OverlayError("the materialized tree must be outside the repository")
    if dest.exists() and any(dest.iterdir()):
        raise OverlayError(f"{dest} is not empty")
    created = not dest.exists()
    dest.mkdir(parents=True, exist_ok=True)
    try:
        return _materialize(repo, manifest, overlays_root, dest)
    except BaseException:
        # never leave a half-built tree that could be mistaken for a valid one
        if created:
            shutil.rmtree(dest, ignore_errors=True)
        else:
            for child in dest.iterdir():
                shutil.rmtree(child, ignore_errors=True) if child.is_dir() else child.unlink(missing_ok=True)
        raise


def _materialize(repo: Path, manifest: dict, overlays_root: Path, dest: Path) -> dict:
    copied = 0
    for rel in repo_files(repo):
        src = repo / rel
        if is_link(src) or any(is_link(p) for p in src.parents if repo in p.parents):
            raise OverlayError(f"{rel}: symlinks and junctions in the repository are not copied")
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out)
        copied += 1

    cs_id = manifest["changeset_id"]
    applied = []
    for ch in manifest["changes"]:
        try:
            rel = safe_relpath(ch["path"])
            target = check_no_links(dest, rel)
        except PathError as exc:
            raise OverlayError(str(exc)) from exc
        current = hashlib.sha256(target.read_bytes()).hexdigest() if target.is_file() else None
        if current != ch["base_sha256"]:
            raise OverlayError(
                f"{rel}: the repository has changed since the changeset was made "
                f"(base {str(ch['base_sha256'])[:12]}, now {str(current)[:12]}); resubmit it"
            )
        if ch["op"] == "delete":
            target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(read_blob(overlays_root, cs_id, ch["new_sha256"]))
        applied.append(rel)
    return {"dest": str(dest), "files_copied": copied, "changes_applied": len(applied)}

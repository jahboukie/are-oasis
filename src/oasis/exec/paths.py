"""Path safety for changesets and overlays.

A changeset path is a repository-relative POSIX path. Anything that could reach outside the
repository, alias another file, or touch OASIS's own state is refused before any file is read
or written:
  * empty, absolute, drive-qualified (C:), UNC, backslashes, '..', '.' segments, NUL/control chars
  * any segment named .oasis, .git or .venv (case-insensitive): OASIS state, git hooks, the
    interpreter the host runner trusts
  * Windows aliases: reserved device names (CON, NUL, COM1, ...), trailing dots or spaces,
    characters <>:"|?* (also blocks NTFS alternate data streams)
  * any existing component that is a symlink or junction (reparse point)
Paths are compared case-insensitively for duplicates, because Windows and macOS file systems
usually are.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

FORBIDDEN_SEGMENTS = {".oasis", ".git", ".venv"}
_WIN_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10))}
_WIN_BAD_CHARS = set('<>:"|?*')
MAX_RELPATH = 200  # leaves room under MAX_PATH for the directory a changeset is materialized in
MAX_SEGMENT = 255


class PathError(ValueError):
    pass


def safe_relpath(path: str) -> str:
    """Validate and return a normalised repo-relative POSIX path, or raise PathError."""
    if not isinstance(path, str) or not path:
        raise PathError("path must be a non-empty string")
    if "\\" in path:
        raise PathError(f"{path!r}: use '/' separators, not backslashes")
    if path.startswith("/") or (len(path) > 1 and path[1] == ":"):
        raise PathError(f"{path!r}: absolute paths are not allowed")
    if any(ord(ch) < 32 for ch in path):
        raise PathError(f"{path!r}: control characters are not allowed")
    if len(path) > MAX_RELPATH:
        raise PathError(f"{path!r}: longer than {MAX_RELPATH} characters")
    segments = path.split("/")
    for seg in segments:
        if seg in ("", ".", ".."):
            raise PathError(f"{path!r}: empty, '.' and '..' segments are not allowed")
        if len(seg) > MAX_SEGMENT:
            raise PathError(f"{path!r}: segment longer than {MAX_SEGMENT} characters")
        low = seg.lower()
        if low in FORBIDDEN_SEGMENTS:
            raise PathError(f"{path!r}: changes under {seg} are not allowed")
        if _WIN_BAD_CHARS & set(seg):
            raise PathError(f"{path!r}: characters <>:\"|?* are not allowed")
        if seg[-1] in ". ":
            raise PathError(f"{path!r}: segments may not end with a dot or space")
        if low.split(".")[0] in _WIN_RESERVED:
            raise PathError(f"{path!r}: {seg!r} is a reserved device name on Windows")
    return "/".join(segments)


def is_link(p: Path) -> bool:
    """True for symlinks and Windows junctions / other reparse points."""
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT


def check_no_links(root: Path, rel: str) -> Path:
    """Resolve root/rel refusing any existing symlink or junction along the way (root itself
    included). Returns the joined path; the final component may not exist yet."""
    root = Path(root)
    cur = root
    if is_link(cur):
        raise PathError(f"{root} is a symlink or junction")
    for seg in rel.split("/"):
        cur = cur / seg
        if is_link(cur):
            raise PathError(f"{rel!r}: {cur} is a symlink or junction")
    return cur


def casefold_key(rel: str) -> str:
    return rel.casefold()

"""L3 Ingestion & File Library: content-addressed, read-only file ingestion.

Every incoming file is hashed (SHA-256) and stored once in a hierarchical library:
  library/
    documents/{pdf,docx,odt,txt,md}/
    spreadsheets/{xlsx,xls,csv,ods}/
    email/{eml,msg}/
    images/{png,jpg,tiff}/          (OCR candidates)
    data/{json,xml}/
    archives/{zip}/                 (unpacked into their own entries)
    unknown/<ext>/

Archives are unpacked recursively; each extracted entry becomes its own ingested file.
Deduplication: same SHA-256 = same file, stored once, referenced many times.
Every ingestion is recorded as an `ingest.file` ledger event.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .identity import Session
from .ledger import Entry, Ledger

# File extension to (family, subfolder) mapping
EXTENSION_MAP: dict[str, tuple[str, str]] = {
    # Documents
    ".pdf": ("documents", "pdf"),
    ".docx": ("documents", "docx"),
    ".odt": ("documents", "odt"),
    ".txt": ("documents", "txt"),
    ".md": ("documents", "md"),
    # Spreadsheets
    ".xlsx": ("spreadsheets", "xlsx"),
    ".xls": ("spreadsheets", "xls"),
    ".csv": ("spreadsheets", "csv"),
    ".ods": ("spreadsheets", "ods"),
    # Email
    ".eml": ("email", "eml"),
    ".msg": ("email", "msg"),
    # Images
    ".png": ("images", "png"),
    ".jpg": ("images", "jpg"),
    ".jpeg": ("images", "jpg"),
    ".tiff": ("images", "tiff"),
    ".tif": ("images", "tiff"),
    # Data
    ".json": ("data", "json"),
    ".xml": ("data", "xml"),
    # Archives
    ".zip": ("archives", "zip"),
}

CHUNK_SIZE = 1024 * 1024  # 1 MiB chunks for hashing


class IngestError(Exception):
    pass


@dataclass(frozen=True)
class IngestResult:
    """Result of ingesting a single file."""
    sha256: str
    size: int
    family: str
    subfolder: str
    library_path: Path  # relative to library root
    is_archive: bool
    extracted: list["IngestResult"]  # for archives, the extracted entries


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    return h.hexdigest()


def _classify(ext: str) -> tuple[str, str]:
    """Return (family, subfolder) for an extension; default to unknown/<ext>."""
    ext = ext.lower()
    if ext in EXTENSION_MAP:
        return EXTENSION_MAP[ext]
    # No dot, or unknown extension
    clean = ext.lstrip(".")
    return ("unknown", clean or "noext")


def _library_root(config) -> Path:
    """Get the library root directory (OASIS_HOME/library)."""
    return config.home / "library"


def _content_addressed_path(library_root: Path, family: str, subfolder: str, sha256: str) -> Path:
    """Compute the content-addressed path for a file: library/family/subfolder/<sha256[:2]>/<sha256>"""
    return library_root / family / subfolder / sha256[:2] / sha256


def _ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def _store_file(library_root: Path, src: Path, sha256: str, family: str, subfolder: str) -> Path:
    """Store a file in the content-addressed library. Returns the library path (relative to library_root)."""
    dest = _content_addressed_path(library_root, family, subfolder, sha256)
    if not dest.exists():
        _ensure_parent(dest)
        # Atomic write: write to temp, then rename
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        shutil.copy2(src, tmp)
        tmp.rename(dest)
    return dest.relative_to(library_root)


def _unpack_zip(library_root: Path, zip_path: Path, sha256: str, session: Session, ledger: Ledger) -> list[IngestResult]:
    """Unpack a ZIP archive into the library. Each entry becomes its own ingested file."""
    results: list[IngestResult] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            # Extract to a temporary location
            with zf.open(info) as entry:
                data = entry.read()
            entry_sha = hashlib.sha256(data).hexdigest()
            # Determine family/subfolder from the entry's extension
            entry_ext = Path(info.filename).suffix
            family, subfolder = _classify(entry_ext)
            # Store the extracted file
            dest = _content_addressed_path(library_root, family, subfolder, entry_sha)
            if not dest.exists():
                _ensure_parent(dest)
                tmp = dest.with_suffix(dest.suffix + ".tmp")
                with open(tmp, "wb") as f:
                    f.write(data)
                tmp.rename(dest)
            rel_path = dest.relative_to(library_root)
            # Record ingestion for extracted file
            _record_ingest(ledger, session, entry_sha, len(data), family, subfolder, rel_path, False, [])
            results.append(IngestResult(
                sha256=entry_sha,
                size=len(data),
                family=family,
                subfolder=subfolder,
                library_path=rel_path,
                is_archive=False,
                extracted=[],
            ))
    return results


def _record_ingest(
    ledger: Ledger,
    session: Session,
    sha256: str,
    size: int,
    family: str,
    subfolder: str,
    library_path: Path,
    is_archive: bool,
    extracted: list[IngestResult],
) -> Entry:
    """Record an ingest.file ledger event."""
    payload = {
        "sha256": sha256,
        "size": size,
        "family": family,
        "subfolder": subfolder,
        "library_path": str(library_path),
        "is_archive": is_archive,
        "extracted": [
            {
                "sha256": r.sha256,
                "size": r.size,
                "family": r.family,
                "subfolder": r.subfolder,
                "library_path": str(r.library_path),
                "is_archive": r.is_archive,
            }
            for r in extracted
        ],
    }
    return ledger.append(
        session.signer,
        "ingest.file",
        payload=payload,
        attrs={
            "sha256": sha256,
            "family": family,
            "subfolder": subfolder,
            "size": str(size),
        },
        session_id=session.session_id,
    )


class Ingestor:
    def __init__(self, ledger: Ledger, config):
        self.ledger = ledger
        self.config = config
        self.library_root = _library_root(config)

    def ingest_file(self, session: Session, path: Path) -> IngestResult:
        """Ingest a single file into the library. Returns the IngestResult."""
        if not path.is_file():
            raise IngestError(f"not a file: {path}")

        sha256 = _sha256_file(path)
        size = path.stat().st_size
        ext = path.suffix
        family, subfolder = _classify(ext)
        is_archive = (family, subfolder) == ("archives", "zip")

        # Store the file (dedup by SHA-256)
        library_path = _store_file(self.library_root, path, sha256, family, subfolder)

        extracted: list[IngestResult] = []
        if is_archive:
            extracted = _unpack_zip(self.library_root, path, sha256, session, self.ledger)

        # Record the ingestion
        _record_ingest(self.ledger, session, sha256, size, family, subfolder, library_path, is_archive, extracted)

        return IngestResult(
            sha256=sha256,
            size=size,
            family=family,
            subfolder=subfolder,
            library_path=library_path,
            is_archive=is_archive,
            extracted=extracted,
        )

    def ingest_directory(self, session: Session, path: Path, recursive: bool = True) -> list[IngestResult]:
        """Ingest all files in a directory."""
        if not path.is_dir():
            raise IngestError(f"not a directory: {path}")

        results: list[IngestResult] = []
        pattern = "**/*" if recursive else "*"
        for p in path.glob(pattern):
            if p.is_file():
                try:
                    results.append(self.ingest_file(session, p))
                except IngestError as e:
                    # Record the failure but continue
                    self.ledger.append(
                        session.signer,
                        "ingest.error",
                        payload={"path": str(p), "error": str(e)},
                        attrs={"path": str(p)},
                        session_id=session.session_id,
                    )
        return results

    def list_library(self, family: str | None = None, subfolder: str | None = None) -> list[dict]:
        """List files in the library, optionally filtered by family/subfolder."""
        results: list[dict] = []
        root = self.library_root
        if not root.exists():
            return results

        for fam_dir in root.iterdir():
            if not fam_dir.is_dir():
                continue
            if family and fam_dir.name != family:
                continue
            for sub_dir in fam_dir.iterdir():
                if not sub_dir.is_dir():
                    continue
                if subfolder and sub_dir.name != subfolder:
                    continue
                # Walk the sha256 prefix directories
                for prefix_dir in sub_dir.iterdir():
                    if not prefix_dir.is_dir():
                        continue
                    for file_path in prefix_dir.iterdir():
                        if not file_path.is_file():
                            continue
                        stat = file_path.stat()
                        results.append({
                            "sha256": file_path.name,
                            "size": stat.st_size,
                            "family": fam_dir.name,
                            "subfolder": sub_dir.name,
                            "library_path": file_path.relative_to(root).as_posix(),
                            "mtime": stat.st_mtime,
                        })
        return sorted(results, key=lambda x: (x["family"], x["subfolder"], x["sha256"]))

    def get_file_path(self, sha256: str) -> Path | None:
        """Get the absolute path to a file in the library by its SHA-256."""
        # Search all family/subfolder combinations
        for fam_dir in self.library_root.iterdir():
            if not fam_dir.is_dir():
                continue
            for sub_dir in fam_dir.iterdir():
                if not sub_dir.is_dir():
                    continue
                candidate = sub_dir / sha256[:2] / sha256
                if candidate.exists():
                    return candidate
        return None
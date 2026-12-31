"""Runtime configuration for an OASIS instance.

An instance lives in one directory (OASIS_HOME), holding:
  ledger.db   - append-only audit ledger + payload store + anchors (source of truth)
  memory.db   - memory projection, rebuilt from the ledger at will
  keys/       - Ed25519 private keys, one per agent (Phase 1: files; production: keyring/HSM)
  anchors/    - RFC 3161 .tsq/.tsr pairs, verifiable with `openssl ts -verify`
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_TSA_URLS = [
    "http://timestamp.digicert.com",
    "https://freetsa.org/tsr",
]


@dataclass
class Config:
    home: Path
    tsa_urls: list[str] = field(default_factory=lambda: list(DEFAULT_TSA_URLS))
    tsa_timeout: float = 10.0
    anchor_every_entries: int = 100
    anchor_every_seconds: int = 600
    # Hook payloads larger than this are stored as hash + head only.
    max_payload_bytes: int = 256 * 1024
    # Where sandbox runtimes are installed; default OASIS_HOME/runtimes. Several instances
    # (e.g. test homes) may share one, because every load re-verifies the pinned hashes.
    runtimes_root: Path | None = None

    def __post_init__(self) -> None:
        self.home = Path(self.home)
        if self.runtimes_root is not None:
            self.runtimes_root = Path(self.runtimes_root)

    @property
    def ledger_path(self) -> Path:
        return self.home / "ledger.db"

    @property
    def memory_path(self) -> Path:
        return self.home / "memory.db"

    @property
    def keys_dir(self) -> Path:
        return self.home / "keys"

    @property
    def anchors_dir(self) -> Path:
        return self.home / "anchors"

    @property
    def runtimes_dir(self) -> Path:
        return self.runtimes_root or self.home / "runtimes"

    @property
    def overlays_dir(self) -> Path:
        return self.home / "overlays"

    @property
    def library_dir(self) -> Path:
        return self.home / "library"

    def ensure_dirs(self) -> None:
        for d in (self.home, self.keys_dir, self.anchors_dir, self.library_dir):
            d.mkdir(parents=True, exist_ok=True)


def _find_home(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / ".oasis").is_dir():
            return p / ".oasis"
    return start / ".oasis"


def load_config(home: str | os.PathLike | None = None) -> Config:
    """Resolve OASIS_HOME: explicit arg > $OASIS_HOME > nearest existing .oasis above cwd > ./.oasis."""
    if home is None:
        home = os.environ.get("OASIS_HOME")
    path = Path(home) if home else _find_home(Path.cwd())
    cfg = Config(home=path.resolve())
    if urls := os.environ.get("OASIS_TSA_URLS"):
        cfg.tsa_urls = [u.strip() for u in urls.split(",") if u.strip()]
    if n := os.environ.get("OASIS_ANCHOR_EVERY_ENTRIES"):
        cfg.anchor_every_entries = int(n)
    if s := os.environ.get("OASIS_ANCHOR_EVERY_SECONDS"):
        cfg.anchor_every_seconds = int(s)
    if r := os.environ.get("OASIS_RUNTIMES_DIR"):
        cfg.runtimes_root = Path(r)
    return cfg

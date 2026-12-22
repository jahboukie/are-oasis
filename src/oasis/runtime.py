"""The OASIS runtime: one object wiring the trust kernel and the layers built on it."""

from __future__ import annotations

from .anchor import Anchorer
from .config import Config, load_config
from .identity import Identity, Session
from .ledger import Ledger
from .memory import MemoryEngine


class Oasis:
    def __init__(self, home=None, cfg: Config | None = None, transport=None):
        self.cfg = cfg or load_config(home)
        self.ledger = Ledger(self.cfg)
        self.identity = Identity(self.ledger)
        self.memory = MemoryEngine(self.ledger)
        self.anchorer = Anchorer(self.ledger, transport)

    def enter(self, name: str, **kw) -> Session:
        return self.identity.enter(name, **kw)

    def status(self) -> dict:
        head = self.ledger.head()
        return {
            "home": str(self.cfg.home),
            "instance_id": self.ledger.instance_id,
            "head_seq": head.seq,
            "head_hash": head.entry_hash,
            "agents": self.identity.list(),
            "anchors": len(self.ledger.anchors()),
            "unanchored_entries": self.anchorer.pending(),
            "memory": self.memory.stats(),
        }

    def close(self) -> None:
        self.memory.close()
        self.ledger.close()

    def __enter__(self) -> "Oasis":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

"""The OASIS runtime: one object wiring the trust kernel and the layers built on it."""

from __future__ import annotations

from .anchor import Anchorer
from .config import Config, load_config
from .identity import Identity, Session
from .ingest import Ingestor
from .ledger import Ledger
from .memory import MemoryEngine


class Oasis:
    def __init__(self, home=None, cfg: Config | None = None, transport=None):
        self.cfg = cfg or load_config(home)
        self.ledger = Ledger(self.cfg)
        self.identity = Identity(self.ledger)
        self.memory = MemoryEngine(self.ledger)
        self.anchorer = Anchorer(self.ledger, transport)
        self._runtimes = None
        self._sandbox = None
        self._changesets = None
        self._gate = None
        self._promoter = None
        self._ingestor = None
        self._parse = None
        self._training = None

    @property
    def runtimes(self):
        """Sandbox runtime store (L2). Imported lazily: wasmtime is the optional [sandbox] extra."""
        if self._runtimes is None:
            from .exec.runtimes import RuntimeStore

            self._runtimes = RuntimeStore(self.ledger)
        return self._runtimes

    @property
    def changesets(self):
        """Changesets and overlays (L2). The default repository is the folder holding OASIS_HOME."""
        if self._changesets is None:
            from .exec.changeset import Changesets

            self._changesets = Changesets(self.ledger)
        return self._changesets

    @property
    def gate(self):
        """The 90 % gate (L2), with the host runner by default."""
        if self._gate is None:
            from .exec.gate import Gate

            self._gate = Gate(self.ledger, self.changesets)
        return self._gate

    @property
    def promoter(self):
        """Promotion, approval (L6 stub), rollback and crash recovery (L2)."""
        if self._promoter is None:
            from .exec.promote import Promoter

            self._promoter = Promoter(self.ledger, self.changesets, self.gate)
        return self._promoter

    @property
    def ingest(self):
        """File ingestion and library (L3)."""
        if self._ingestor is None:
            self._ingestor = Ingestor(self.ledger, self.cfg)
        return self._ingestor

    @property
    def parse(self):
        """Document parsing (L3): runs parsers in the sandbox or host."""
        if self._parse is None:
            from .parse import ParseEngine

            self._parse = ParseEngine(self.ledger, self.sandbox, self.ingest)
        return self._parse

    @property
    def training(self):
        """Training ground (L3): graded exercises with ground truth and
        procedure-memory capture for passing approaches."""
        if self._training is None:
            from .training import TrainingEngine

            self._training = TrainingEngine(self.ledger, self.ingest, self.memory)
        return self._training

    @property
    def sandbox(self):
        if self._sandbox is None:
            from .exec.sandbox import Sandbox

            self._sandbox = Sandbox(self.ledger, self.runtimes)
        return self._sandbox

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

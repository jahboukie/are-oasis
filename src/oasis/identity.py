"""Agent identity: every agent and sub-agent chooses its own name on entering OASIS.

A name is permanent and unique (case-insensitive). Registration generates an Ed25519
key; its public key is written into the signed `agent.register` entry, so every later
action can be attributed to that name by anyone holding only the ledger.
"""

from __future__ import annotations

import re
import sqlite3
import uuid
from dataclasses import dataclass

from .keys import Signer
from .ledger import Entry, Ledger, LedgerError

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,31}$")
RESERVED = {
    "oasis", "system", "root", "admin", "administrator", "auditor", "operator",
    "human", "user", "anonymous", "unknown", "nobody", "claude",
}
KINDS = ("agent", "subagent")


class IdentityError(Exception):
    pass


@dataclass
class Session:
    agent: str
    session_id: str
    signer: Signer
    kind: str = "agent"
    parent: str | None = None

    def to_dict(self) -> dict:
        return {"agent": self.agent, "session_id": self.session_id, "kind": self.kind, "parent": self.parent}


def validate_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise IdentityError(
            "agent name must be 3-32 characters, start with a letter, and use only letters, digits, '-' or '_'"
        )
    if name.lower() in RESERVED:
        raise IdentityError(f"{name!r} is reserved; choose another name")
    return name


class Identity:
    def __init__(self, ledger: Ledger):
        self.ledger = ledger

    # ------------------------------------------------------------------ queries
    def get(self, name: str) -> dict | None:
        with self.ledger._lock:
            r = self.ledger.conn.execute(
                "SELECT name, kind, parent, model, key_fpr, registered_seq, status FROM agents WHERE name = ?",
                (name,),
            ).fetchone()
        if r is None:
            return None
        return dict(zip(("name", "kind", "parent", "model", "key_fpr", "registered_seq", "status"), r))

    def list(self) -> list[dict]:
        with self.ledger._lock:
            rows = self.ledger.conn.execute(
                "SELECT name, kind, parent, model, key_fpr, registered_seq, status FROM agents ORDER BY registered_seq"
            ).fetchall()
        keys = ("name", "kind", "parent", "model", "key_fpr", "registered_seq", "status")
        return [dict(zip(keys, r)) for r in rows]

    def signer(self, name: str) -> Signer:
        info = self.get(name)
        if info is None:
            raise IdentityError(f"agent {name!r} is not registered")
        return self.ledger.keystore.load(info["name"])

    # ------------------------------------------------------------------ lifecycle
    def register(self, name: str, kind: str = "agent", parent: str | None = None, model: str | None = None) -> dict:
        validate_name(name)
        if kind not in KINDS:
            raise IdentityError(f"kind must be one of {KINDS}")
        if kind == "subagent":
            p = self.get(parent) if parent else None
            if p is None:
                raise IdentityError("a subagent must name a registered parent agent")
            if p["status"] != "active":
                raise IdentityError(f"parent {parent!r} is {p['status']}")
            parent = p["name"]
        elif parent is not None:
            raise IdentityError("only subagents have a parent")
        if self.get(name) is not None:
            raise IdentityError(f"agent name {name!r} is already taken")

        # A key without a registry row is left over from a failed registration, or is being
        # registered by another process right now; either way there is one key per name.
        signer = self.ledger.keystore.load_or_create(name)

        def _insert(c: sqlite3.Connection, e: Entry) -> None:
            c.execute(
                "INSERT INTO agents(name, kind, parent, model, pubkey, key_fpr, registered_seq, status, status_seq) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (name, kind, parent, model, signer.pubkey_hex, signer.fpr, e.seq, "active", e.seq),
            )

        try:
            self.ledger.append(
                signer,
                "agent.register",
                attrs={"pubkey": signer.pubkey_hex, "kind": kind, "parent": parent, "model": model},
                on_commit=_insert,
            )
        except (LedgerError, sqlite3.IntegrityError) as exc:
            raise IdentityError(str(exc)) from exc
        return self.get(name)  # type: ignore[return-value]

    def enter(
        self,
        name: str,
        kind: str = "agent",
        parent: str | None = None,
        model: str | None = None,
        session_id: str | None = None,
        client: str | None = None,
        detail: dict | None = None,
    ) -> Session:
        """Enter OASIS under a self-chosen name, registering it on first use."""
        info = self.get(name)
        if info is None:
            try:
                info = self.register(name, kind, parent, model)
            except IdentityError:
                # Another process (e.g. a hook and the MCP server on a new home) registered
                # this name first: enter the now-registered identity, as if it had existed.
                info = self.get(name)
                if info is None:
                    raise
        if info["status"] != "active":
            raise IdentityError(f"agent {info['name']!r} is {info['status']}")
        signer = self.ledger.keystore.load(info["name"])
        sid = session_id or f"s-{uuid.uuid4().hex[:16]}"
        attrs = {"kind": info["kind"], "parent": info["parent"], "model": model or info["model"], "client": client}
        if detail:
            attrs["detail"] = detail
        self.ledger.append(signer, "agent.enter", attrs=attrs, session_id=sid)
        return Session(info["name"], sid, signer, info["kind"], info["parent"])

    def resume(self, name: str, session_id: str) -> Session:
        """Act within an existing session (e.g. a hook process) without a new enter event."""
        info = self.get(name)
        if info is None:
            raise IdentityError(f"agent {name!r} is not registered")
        return Session(info["name"], session_id, self.ledger.keystore.load(info["name"]), info["kind"], info["parent"])

    def exit(self, session: Session, detail: dict | None = None) -> Entry:
        return self.ledger.append(session.signer, "agent.exit", attrs=detail or {}, session_id=session.session_id)

    def _set_status(self, target: str, status: str, action: str, reason: str, by: Signer) -> Entry:
        info = self.get(target)
        if info is None:
            raise IdentityError(f"agent {target!r} is not registered")

        def _upd(c: sqlite3.Connection, e: Entry) -> None:
            c.execute("UPDATE agents SET status = ?, status_seq = ? WHERE name = ?", (status, e.seq, info["name"]))

        return self.ledger.append(by, action, attrs={"target": info["name"], "reason": reason}, on_commit=_upd)

    def suspend(self, target: str, reason: str, by: Signer | None = None) -> Entry:
        """Kill switch (EU AI Act Art. 14): a suspended agent can no longer act."""
        return self._set_status(target, "suspended", "agent.suspend", reason, by or self.ledger.system_signer())

    def reinstate(self, target: str, reason: str, by: Signer | None = None) -> Entry:
        return self._set_status(target, "active", "agent.reinstate", reason, by or self.ledger.system_signer())

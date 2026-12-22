"""Memory projection schema.

memory.db is *derived* state: it can be deleted at any time and rebuilt, exactly, from
the ledger. Its `projection_meta.last_seq` records the last ledger entry applied.
"""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from ..canonical import canonical
from ..ledger import connect

SCHEMA = """
CREATE TABLE IF NOT EXISTS projection_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS memories (
    id            TEXT PRIMARY KEY,
    kind          TEXT NOT NULL,
    content       TEXT NOT NULL,
    tags          TEXT NOT NULL,
    confidence    REAL NOT NULL,
    agent         TEXT NOT NULL,
    session_id    TEXT,
    created_seq   INTEGER NOT NULL,
    created_ts    TEXT NOT NULL,
    status        TEXT NOT NULL,          -- active | superseded | retracted | erased
    supersedes    TEXT,
    superseded_by TEXT,
    status_seq    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS memories_status ON memories(status, kind);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts
    USING fts5(id UNINDEXED, content, tags, tokenize = 'porter unicode61');

CREATE TABLE IF NOT EXISTS sources (
    memory_id    TEXT NOT NULL,
    ord          INTEGER NOT NULL,
    uri          TEXT NOT NULL,
    sha256       TEXT,
    locator      TEXT,
    retrieved_at TEXT,
    note         TEXT,
    PRIMARY KEY (memory_id, ord)
);

CREATE TABLE IF NOT EXISTS entities (
    key       TEXT PRIMARY KEY,
    name      TEXT NOT NULL,
    type      TEXT NOT NULL,
    first_seq INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mentions (
    memory_id  TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    PRIMARY KEY (memory_id, entity_key)
);
CREATE INDEX IF NOT EXISTS mentions_entity ON mentions(entity_key);

CREATE TABLE IF NOT EXISTS relations (
    id          TEXT PRIMARY KEY,
    subj        TEXT NOT NULL,
    pred        TEXT NOT NULL,
    obj         TEXT NOT NULL,
    confidence  REAL NOT NULL,
    agent       TEXT NOT NULL,
    created_seq INTEGER NOT NULL,
    created_ts  TEXT NOT NULL,
    sources     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS relations_subj ON relations(subj);
CREATE INDEX IF NOT EXISTS relations_obj ON relations(obj);
"""

# Tables whose content defines the memory state (FTS is derived from memories).
STATE_TABLES = {
    "memories": "id",
    "sources": "memory_id, ord",
    "entities": "key",
    "mentions": "memory_id, entity_key",
    "relations": "id",
}


def open_store(path: str | Path) -> sqlite3.Connection:
    conn = connect(path, synchronous="NORMAL")
    conn.executescript(SCHEMA)
    return conn


def last_seq(conn: sqlite3.Connection) -> int:
    r = conn.execute("SELECT value FROM projection_meta WHERE key = 'last_seq'").fetchone()
    return int(r[0]) if r else -1


def set_last_seq(conn: sqlite3.Connection, seq: int) -> None:
    conn.execute(
        "INSERT INTO projection_meta(key, value) VALUES ('last_seq', ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (str(seq),),
    )


def clear(conn: sqlite3.Connection) -> None:
    for t in (*STATE_TABLES, "memories_fts", "projection_meta"):
        conn.execute(f"DELETE FROM {t}")


def state_digest(conn: sqlite3.Connection) -> str:
    """SHA-256 over every row of every state table, in a fixed order."""
    h = hashlib.sha256()
    for table, order in STATE_TABLES.items():
        h.update(table.encode())
        for row in conn.execute(f"SELECT * FROM {table} ORDER BY {order}"):
            h.update(canonical(list(row)))
    return h.hexdigest()

"""L3 Parser base types, result model, and parser registry.

Every parser produces a :class:`ParseResult` with extracted text, typed
structure, and locators (page / cell / line references pointing back into
the source document). Parsers can run in-process (host, for tests) or in
the WASM sandbox (production, for untrusted business documents).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass(frozen=True)
class Locator:
    """A pointer into a source document: what text was found, where, and
    the hash of the document it came from."""
    text: str
    locator: str          # e.g. "p.3 §2.1", "Sheet1!C5:C12", "line 42"
    sha256: str           # SHA-256 of the source document


@dataclass
class ParseResult:
    """The result of parsing one file."""
    file_sha256: str
    family: str           # documents | spreadsheets | email | images | data | archives | unknown
    subfolder: str        # pdf | docx | xlsx | csv | eml | ...
    parser: str           # parser name, e.g. "csv", "pdf"
    text: str = ""        # full extracted plain text
    structure: dict = field(default_factory=dict)   # type-specific structure
    locators: list[Locator] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)    # title, author, created, ...
    parse_errors: list[str] = field(default_factory=list)  # non-fatal issues
    engine: str = "host"  # "host" or "wasm"

    def to_dict(self) -> dict:
        return {
            "file_sha256": self.file_sha256,
            "family": self.family,
            "subfolder": self.subfolder,
            "parser": self.parser,
            "text": self.text,
            "structure": self.structure,
            "locators": [asdict(l) for l in self.locators],
            "metadata": self.metadata,
            "parse_errors": self.parse_errors,
            "engine": self.engine,
        }


class ParserError(Exception):
    """A parser could not parse the file (fatal)."""


class Parser:
    """Base class for all document parsers.

    Subclasses implement :meth:`parse_bytes` and declare the extensions
    they handle via :attr:`extensions`.
    """

    extensions: tuple[str, ...] = ()
    name: str = "base"

    def parse_bytes(self, data: bytes, file_sha256: str) -> ParseResult:
        """Parse raw file bytes. Returns a ParseResult."""
        raise NotImplementedError

    def parse_file(self, path) -> ParseResult:
        """Parse a file from disk."""
        from pathlib import Path
        p = Path(path)
        data = p.read_bytes()
        return self.parse_bytes(data, _sha256_bytes(data))


# ------------------------------------------------------------------ registry

_PARSERS: dict[str, Parser] = {}   # extension (lowercase, with dot) -> Parser


def register(parser: Parser) -> None:
    """Register a parser for its extensions."""
    for ext in parser.extensions:
        _PARSERS[ext.lower()] = parser


def get(ext: str) -> Parser | None:
    """Return the parser registered for an extension, or None."""
    return _PARSERS.get(ext.lower())


def list_parsers() -> list[dict]:
    """List all registered parsers with their extensions."""
    out: dict[str, dict] = {}
    for ext, p in _PARSERS.items():
        out.setdefault(p.name, {"name": p.name, "extensions": []})
        out[p.name]["extensions"].append(ext)
    return sorted(out.values(), key=lambda x: x["name"])


def _sha256_bytes(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()
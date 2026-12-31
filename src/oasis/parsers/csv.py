"""CSV parser (L3): stdlib-only, emits rows as structure with cell locators."""

from __future__ import annotations

import csv
import io
import json

from ..parsers.base import Parser, ParseResult, Locator, register


class CsvParser(Parser):
    name = "csv"
    extensions = (".csv",)

    def parse_bytes(self, data: bytes, file_sha256: str) -> ParseResult:
        text = data.decode("utf-8", errors="replace")
        reader = csv.reader(io.StringIO(text))
        rows = list(reader)

        # Structure: list of rows, each row is a list of cell strings
        structure = {"rows": rows, "n_rows": len(rows), "n_cols": max((len(r) for r in rows), default=0)}

        # Build plain text: rows joined by newlines, cells by tabs
        text_lines = ["\t".join(row) for row in rows]
        plain_text = "\n".join(text_lines)

        # Locators: each cell gets a locator like "row 3, col 2"
        locators: list[Locator] = []
        for ri, row in enumerate(rows):
            for ci, cell in enumerate(row):
                if cell.strip():
                    locators.append(Locator(
                        text=cell,
                        locator=f"row {ri + 1}, col {ci + 1}",
                        sha256=file_sha256,
                    ))

        # Header row as metadata
        metadata = {}
        if rows:
            metadata["header"] = rows[0]
            metadata["n_data_rows"] = len(rows) - 1

        return ParseResult(
            file_sha256=file_sha256,
            family="spreadsheets",
            subfolder="csv",
            parser="csv",
            text=plain_text,
            structure=structure,
            locators=locators,
            metadata=metadata,
            engine="host",
        )

    @classmethod
    def to_sandbox_script(cls) -> str:
        """Self-contained script that runs in the WASM sandbox: reads a file
        from sys.argv[1], parses it as CSV, prints ParseResult JSON to stdout."""
        return r'''
import csv, io, json, sys, hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

@dataclass
class Locator:
    text: str
    locator: str
    sha256: str

@dataclass
class ParseResult:
    file_sha256: str
    family: str
    subfolder: str
    parser: str
    text: str = ""
    structure: dict = field(default_factory=dict)
    locators: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    parse_errors: list = field(default_factory=list)
    engine: str = "wasm"

    def to_dict(self):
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

def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()
    file_sha256 = hashlib.sha256(data).hexdigest()
    text = data.decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(text))
    rows = list(reader)
    structure = {"rows": rows, "n_rows": len(rows),
                 "n_cols": max((len(r) for r in rows), default=0)}
    text_lines = ["\t".join(row) for row in rows]
    plain_text = "\n".join(text_lines)
    locators = []
    for ri, row in enumerate(rows):
        for ci, cell in enumerate(row):
            if cell.strip():
                locators.append({"text": cell, "locator": f"row {ri + 1}, col {ci + 1}",
                                 "sha256": file_sha256})
    metadata = {}
    if rows:
        metadata["header"] = rows[0]
        metadata["n_data_rows"] = len(rows) - 1
    result = ParseResult(
        file_sha256=file_sha256,
        family="spreadsheets",
        subfolder="csv",
        parser="csv",
        text=plain_text,
        structure=structure,
        locators=locators,
        metadata=metadata,
    )
    print(json.dumps(result.to_dict()))

if __name__ == "__main__":
    main()
'''


register(CsvParser())
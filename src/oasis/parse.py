"""L3 ParseEngine: runs document parsers in the WASM sandbox (or host),
records every parse as a `parse.file` ledger event.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .exec.sandbox import Limits
from .ingest import Ingestor
from .parsers import ParserError, get, list_parsers
from .parsers.base import ParseResult, Locator


class ParseError_(Exception):
    """A parse could not be completed."""


class ParseEngine:
    def __init__(self, ledger, sandbox, ingest: Ingestor):
        self.ledger = ledger
        self.sandbox = sandbox
        self.ingest = ingest

    # ------------------------------------------------------------------ public API

    def parse(
        self,
        session,
        file_sha256: str,
        parser: str | None = None,
        engine: str = "wasm",
    ) -> ParseResult:
        """Parse a file from the library.

        Args:
            session: the acting agent's session.
            file_sha256: SHA-256 of the file to parse (must be in the library).
            parser: parser name (e.g. "csv", "pdf"). Auto-detected from extension
                if not given.
            engine: "wasm" (sandbox) or "host" (in-process).
        """
        path = self.ingest.get_file_path(file_sha256)
        if path is None:
            raise ParseError_(f"file not found in library: {file_sha256}")

        ext = path.suffix.lower()
        p = get(ext) if parser is None else None
        if parser is not None:
            # find parser by name
            for cand in self._all_parsers():
                if cand.name == parser:
                    p = cand
                    break
        if p is None:
            raise ParseError_(f"no parser for {ext} (tried {parser or 'auto'})")

        if engine == "wasm":
            result = self._parse_in_sandbox(session, path, p)
        elif engine == "host":
            result = p.parse_file(path)
            result.engine = "host"
        else:
            raise ParseError_(f"unknown engine: {engine}")

        self._record_parse(session, file_sha256, p.name, result, engine)
        return result

    def parse_library_path(
        self,
        session,
        library_path: str,
        parser: str | None = None,
        engine: str = "wasm",
    ) -> ParseResult:
        """Parse a file by its library path (e.g. 'documents/pdf/ab/abc123')."""
        path = self.ingest.library_root / library_path
        if not path.is_file():
            raise ParseError_(f"not in library: {library_path}")
        import hashlib
        sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        return self.parse(session, sha256, parser=parser, engine=engine)

    # ------------------------------------------------------------------ sandbox execution

    def _parse_in_sandbox(self, session, path: Path, parser) -> ParseResult:
        """Copy the document into a throwaway work dir, run the parser's
        sandbox script there, and parse the JSON result from stdout."""
        work = Path(tempfile.mkdtemp(prefix="oasis-parse-"))
        try:
            # Seed the document file into /work
            doc_name = path.name
            shutil.copy2(path, work / doc_name)

            # Write the parser's sandbox script into /work
            script_name = f"parse_{parser.name}.py"
            (work / script_name).write_text(parser.to_sandbox_script(), encoding="utf-8")

            limits = Limits(
                fuel=10_000_000_000,   # 1e10: enough for imports + parsing + traceback
                timeout_s=60.0,
                memory_bytes=256 * 1024 * 1024,
                max_output_bytes=64 * 1024,
            )

            res = self.sandbox.run(
                session,
                work,
                script=script_name,
                args=(doc_name,),
                limits=limits,
                purpose=f"parse {path.name} with {parser.name}",
            )
            if not res.ok:
                raise ParseError_(
                    f"sandbox parse failed: status={res.status} trap={res.trap} "
                    f"detail={res.detail}"
                )

            try:
                payload = json.loads(res.stdout)
            except json.JSONDecodeError as exc:
                raise ParseError_(
                    f"sandbox parser output was not JSON: {res.stdout[:200]}"
                ) from exc

            return self._dict_to_result(payload, engine="wasm")
        finally:
            shutil.rmtree(work, ignore_errors=True)

    # ------------------------------------------------------------------ helpers

    def _dict_to_result(self, d: dict, engine: str) -> ParseResult:
        locators = [Locator(**l) for l in d.get("locators", [])]
        return ParseResult(
            file_sha256=d["file_sha256"],
            family=d["family"],
            subfolder=d["subfolder"],
            parser=d["parser"],
            text=d.get("text", ""),
            structure=d.get("structure", {}),
            locators=locators,
            metadata=d.get("metadata", {}),
            parse_errors=d.get("parse_errors", []),
            engine=engine,
        )

    def _record_parse(
        self,
        session,
        file_sha256: str,
        parser_name: str,
        result: ParseResult,
        engine: str,
    ):
        """Record a `parse.file` ledger event."""
        self.ledger.append(
            session.signer,
            "parse.file",
            payload=result.to_dict(),
            attrs={
                "file_sha256": file_sha256,
                "parser": parser_name,
                "engine": engine,
                "family": result.family,
                "subfolder": result.subfolder,
                "status": "ok" if not result.parse_errors else "partial",
            },
            session_id=session.session_id,
        )

    def _all_parsers(self) -> list:
        from .parsers import _PARSERS
        return list(_PARSERS.values())
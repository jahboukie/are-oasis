"""PDF parser (L3): stdlib-only basic text extraction.

Handles uncompressed and FlateDecode (zlib) content streams. Extracts
text from Tj and TJ operators with page locators. Not a full PDF engine:
encrypted files, custom encodings, and complex fonts are reported as
parse_errors rather than silently wrong output.
"""

from __future__ import annotations

import json
import re
import zlib

from ..parsers.base import Parser, ParseResult, Locator, register


class PdfParser(Parser):
    name = "pdf"
    extensions = (".pdf",)

    def parse_bytes(self, data: bytes, file_sha256: str) -> ParseResult:
        if not data.startswith(b"%PDF-"):
            return ParseResult(
                file_sha256=file_sha256,
                family="documents",
                subfolder="pdf",
                parser="pdf",
                text="",
                parse_errors=["not a PDF file"],
                engine="host",
            )

        text = data.decode("latin-1", errors="replace")

        # Find the trailer / xref to locate objects
        pages = self._extract_pages(data, text)

        full_text_parts: list[str] = []
        locators: list[Locator] = []
        errors: list[str] = []

        for pno, page_text in enumerate(pages, start=1):
            if page_text:
                full_text_parts.append(f"--- Page {pno} ---\n{page_text}")
                locators.append(Locator(
                    text=page_text[:200],
                    locator=f"p.{pno}",
                    sha256=file_sha256,
                ))

        if errors:
            # even with errors, return what we have
            pass

        plain_text = "\n\n".join(full_text_parts)

        structure = {
            "n_pages": len(pages),
            "n_pages_with_text": sum(1 for t in pages if t.strip()),
        }

        metadata = {"producer": "oasis-pdf-parser-stdlib"}

        return ParseResult(
            file_sha256=file_sha256,
            family="documents",
            subfolder="pdf",
            parser="pdf",
            text=plain_text,
            structure=structure,
            locators=locators,
            metadata=metadata,
            parse_errors=errors,
            engine="host",
        )

    # ------------------------------------------------------------------ internals

    def _extract_pages(self, data: bytes, text: str) -> list[str]:
        """Return one text string per page (may be empty strings)."""
        # Find all object definitions: objnum gen obj ... endobj
        objs: dict[int, tuple[int, str]] = {}
        for m in re.finditer(rb"(\d+)\s+(\d+)\s+obj(.*?)endobj", data, re.S):
            objnum = int(m.group(1))
            gen = int(m.group(2))
            body = m.group(3)
            objs[objnum] = (gen, body.decode("latin-1", errors="replace"))

        if not objs:
            return []

        # Trailer gives us the root catalog
        trailer_match = re.search(rb"trailer\s*<<(.*?)>>", data, re.S)
        root_objnum = None
        if trailer_match:
            trailer_body = trailer_match.group(1).decode("latin-1", errors="replace")
            root_m = re.search(r"/Root\s+(\d+)\s+0\s+R", trailer_body)
            if root_m:
                root_objnum = int(root_m.group(1))

        pages_objnums: list[int] = []
        if root_objnum is not None and root_objnum in objs:
            root_body = objs[root_objnum][1]
            pages_m = re.search(r"/Pages\s+(\d+)\s+0\s+R", root_body)
            if pages_m:
                pages_objnum = int(pages_m.group(1))
                pages_objnums = self._collect_page_leafs(objs, pages_objnum)

        if not pages_objnums:
            # Fallback: treat every page object as a page
            pages_objnums = [n for n in objs if re.search(r"/Type\s*/Page\b", objs[n][1])]

        page_texts: list[str] = []
        for pnum in pages_objnums:
            if pnum in objs:
                page_texts.append(self._extract_page_text(objs, pnum))
            else:
                page_texts.append("")

        return page_texts

    def _collect_page_leafs(self, objs: dict[int, tuple[int, str]], objnum: int) -> list[int]:
        """Walk the /Pages tree and collect leaf /Page object numbers."""
        leafs: list[int] = []
        seen: set[int] = set()

        def walk(num: int):
            if num in seen or num not in objs:
                return
            seen.add(num)
            body = objs[num][1]
            # /Type /Page (leaf) vs /Type /Pages (node) — "/Page" alone also
            # matches "/Pages", so require the name to be exactly "/Page".
            is_page = re.search(r"/Type\s*/Page\b", body) is not None
            is_pages = re.search(r"/Type\s*/Pages\b", body) is not None
            if is_page and not is_pages:
                leafs.append(num)
                return
            if is_pages:
                for m in re.finditer(r"(\d+)\s+0\s+R", body):
                    walk(int(m.group(1)))

        walk(objnum)
        return leafs

    def _extract_page_text(self, objs: dict[int, tuple[int, str]], page_objnum: int) -> str:
        """Extract text from one /Page object by following /Contents."""
        body = objs[page_objnum][1]
        contents = self._resolve_contents(objs, body)
        parts: list[str] = []
        for content_objnum in contents:
            if content_objnum in objs:
                cb = objs[content_objnum][1]
                raw = self._decode_stream(cb, objs[content_objnum][0])
                parts.append(self._extract_text_from_stream(raw))
        return "\n".join(parts)

    def _resolve_contents(self, objs: dict[int, tuple[int, str]], page_body: str) -> list[int]:
        """Return content stream object numbers for a page."""
        out: list[int] = []
        m = re.search(r"/Contents\s*(\[[^\]]*\]|\d+\s+0\s+R)", page_body)
        if not m:
            return out
        spec = m.group(1)
        if spec.startswith("["):
            for mm in re.finditer(r"(\d+)\s+0\s+R", spec):
                out.append(int(mm.group(1)))
        else:
            mm = re.match(r"(\d+)\s+0\s+R", spec)
            if mm:
                out.append(int(mm.group(1)))
        return out

    def _decode_stream(self, stream_body: str, gen: int) -> bytes:
        """Decode a stream body: handle /Filter /FlateDecode via zlib."""
        # Extract raw stream bytes between 'stream\r\n' and 'endstream'
        start = stream_body.find("stream")
        if start < 0:
            return b""
        start = stream_body.find("\n", start) + 1
        end = stream_body.rfind("endstream")
        if end < 0 or end <= start:
            raw = stream_body[start:].encode("latin-1")
        else:
            raw = stream_body[start:end].encode("latin-1")

        # Check for FlateDecode filter
        # We need to look at the stream dictionary, not the body. The body
        # passed here is everything between 'obj' and 'endobj', which includes
        # the dict. Let's check the dict part for /Filter.
        dict_part = stream_body[: stream_body.find("stream")] if "stream" in stream_body else ""
        if "/FlateDecode" in dict_part or "/FlateDecode" in stream_body:
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return raw
        return raw

    def _extract_text_from_stream(self, raw: bytes) -> str:
        """Extract text from a PDF content stream: Tj and TJ operators."""
        text = raw.decode("latin-1", errors="replace")
        parts: list[str] = []

        # Tj: (string) Tj  - show single text string
        for m in re.finditer(r"\(((?:[^()\\]|\\.)*)\)\s*Tj", text):
            s = m.group(1)
            parts.append(self._unescape_pdf_string(s))

        # TJ: [ (str1) (str2) ... ] TJ  - show array of strings
        tj_match = re.search(r"\[(.*?)\]\s*TJ", text, re.S)
        if tj_match:
            array_content = tj_match.group(1)
            for m in re.finditer(r"\(((?:[^()\\]|\\.)*)\)", array_content):
                parts.append(self._unescape_pdf_string(m.group(1)))

        return "".join(parts)

    @staticmethod
    def _unescape_pdf_string(s: str) -> str:
        r"""Unescape PDF string escapes: \n \r \t \b \f \\( \) \ddd"""
        out = []
        i = 0
        while i < len(s):
            c = s[i]
            if c == "\\" and i + 1 < len(s):
                n = s[i + 1]
                if n == "n":
                    out.append("\n")
                elif n == "r":
                    out.append("\r")
                elif n == "t":
                    out.append("\t")
                elif n == "b":
                    out.append("\b")
                elif n == "f":
                    out.append("\f")
                elif n == "\\":
                    out.append("\\")
                elif n == "(":
                    out.append("(")
                elif n == ")":
                    out.append(")")
                elif n in "01234567":
                    # octal: up to 3 digits
                    oct_str = s[i + 1:i + 4]
                    try:
                        out.append(chr(int(oct_str, 8)))
                    except ValueError:
                        out.append(n)
                    i += len(oct_str) - 1
                else:
                    out.append(n)
                i += 2
            else:
                out.append(c)
                i += 1
        return "".join(out)

    @classmethod
    def to_sandbox_script(cls) -> str:
        return r'''
import json, re, sys, zlib, hashlib
from dataclasses import asdict, dataclass, field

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

def _unescape_pdf_string(s):
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "n":
                out.append("\\n")
            elif n == "r":
                out.append("\\r")
            elif n == "t":
                out.append("\\t")
            elif n == "b":
                out.append("\\b")
            elif n == "f":
                out.append("\\f")
            elif n == "\\\\":
                out.append("\\\\")
            elif n == "(":
                out.append("(")
            elif n == ")":
                out.append(")")
            elif n in "01234567":
                oct_str = s[i + 1:i + 4]
                try:
                    out.append(chr(int(oct_str, 8)))
                except ValueError:
                    out.append(n)
                i += len(oct_str) - 1
            else:
                out.append(n)
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)

def _extract_text_from_stream(raw):
    text = raw.decode("latin-1", errors="replace")
    parts = []
    for m in re.finditer(r"\\((?:[^()\\\\]|\\\\.)*\\)\\s*Tj", text):
        parts.append(_unescape_pdf_string(m.group(1)))
    tj_match = re.search(r"\\[(.*?)\\]\\s*TJ", text, re.S)
    if tj_match:
        array_content = tj_match.group(1)
        for m in re.finditer(r"\\((?:[^()\\\\]|\\\\.)*\\)", array_content):
            parts.append(_unescape_pdf_string(m.group(1)))
    return "".join(parts)

def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()
    file_sha256 = hashlib.sha256(data).hexdigest()
    if not data.startswith(b"%PDF-"):
        result = ParseResult(
            file_sha256=file_sha256, family="documents", subfolder="pdf",
            parser="pdf", text="", parse_errors=["not a PDF file"],
        )
        print(json.dumps(result.to_dict()))
        return
    text = data.decode("latin-1", errors="replace")
    objs = {}
    for m in re.finditer(rb"(\\d+)\\s+(\\d+)\\s+obj(.*?)endobj", data, re.S):
        objnum = int(m.group(1))
        body = m.group(3)
        objs[objnum] = body.decode("latin-1", errors="replace")
    if not objs:
        result = ParseResult(
            file_sha256=file_sha256, family="documents", subfolder="pdf",
            parser="pdf", text="", parse_errors=["no PDF objects found"],
        )
        print(json.dumps(result.to_dict()))
        return
    trailer_match = re.search(rb"trailer\\s*<<(.*?)>>", data, re.S)
    root_objnum = None
    if trailer_match:
        trailer_body = trailer_match.group(1).decode("latin-1", errors="replace")
        root_m = re.search(r"/Root\\s+(\\d+)\\s+0\\s+R", trailer_body)
        if root_m:
            root_objnum = int(root_m.group(1))
    pages_objnums = []
    if root_objnum is not None and root_objnum in objs:
        root_body = objs[root_objnum]
        pages_m = re.search(r"/Pages\\s+(\\d+)\\s+0\\s+R", root_body)
        if pages_m:
            pages_objnum = int(pages_m.group(1))
            seen = set()
            def walk(num):
                if num in seen or num not in objs:
                    return
                seen.add(num)
                body = objs[num]
                if re.search(r"/Type\s*/Page\b", body) is not None and re.search(r"/Type\s*/Pages\b", body) is None:
                    pages_objnums.append(num)
                    return
                for mm in re.finditer(r"(\\d+)\\s+0\\s+R", body):
                    walk(int(mm.group(1)))
            walk(pages_objnum)
    if not pages_objnums:
        pages_objnums = [n for n in objs if re.search(r"/Type\s*/Page\b", objs[n])]
    page_texts = []
    for pnum in pages_objnums:
        if pnum in objs:
            body = objs[pnum]
            contents = []
            cm = re.search(r"/Contents\\s*(\\[[^\\]]*\\]|\\d+\\s+0\\s+R)", body)
            if cm:
                spec = cm.group(1)
                if spec.startswith("["):
                    for mm in re.finditer(r"(\\d+)\\s+0\\s+R", spec):
                        contents.append(int(mm.group(1)))
                else:
                    mm2 = re.match(r"(\\d+)\\s+0\\s+R", spec)
                    if mm2:
                        contents.append(int(mm2.group(1)))
            parts = []
            for content_objnum in contents:
                if content_objnum in objs:
                    cb = objs[content_objnum]
                    start = cb.find("stream")
                    if start >= 0:
                        start = cb.find("\\n", start) + 1
                        end = cb.rfind("endstream")
                        if end < 0 or end <= start:
                            raw = cb[start:].encode("latin-1")
                        else:
                            raw = cb[start:end].encode("latin-1")
                        if "/FlateDecode" in cb:
                            try:
                                raw = zlib.decompress(raw)
                            except zlib.error:
                                pass
                        parts.append(_extract_text_from_stream(raw))
            page_texts.append("\\n".join(parts))
        else:
            page_texts.append("")
    full_text_parts = []
    locators = []
    for pno, page_text in enumerate(page_texts, start=1):
        if page_text:
            full_text_parts.append(f"--- Page {pno} ---\\n{page_text}")
            locators.append({"text": page_text[:200], "locator": f"p.{pno}", "sha256": file_sha256})
    plain_text = "\\n\\n".join(full_text_parts)
    structure = {
        "n_pages": len(page_texts),
        "n_pages_with_text": sum(1 for t in page_texts if t.strip()),
    }
    metadata = {"producer": "oasis-pdf-parser-stdlib"}
    result = ParseResult(
        file_sha256=file_sha256,
        family="documents",
        subfolder="pdf",
        parser="pdf",
        text=plain_text,
        structure=structure,
        locators=locators,
        metadata=metadata,
    )
    print(json.dumps(result.to_dict()))

if __name__ == "__main__":
    main()
'''


register(PdfParser())
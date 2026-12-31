"""DOCX parser (L3): stdlib-only (zipfile + xml.etree), extracts paragraphs
with style and page/paragraph locators from word/document.xml."""

from __future__ import annotations

import io
import json
import zipfile
import xml.etree.ElementTree as ET

from ..parsers.base import Parser, ParseResult, Locator, register


W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


class DocxParser(Parser):
    name = "docx"
    extensions = (".docx",)

    def parse_bytes(self, data: bytes, file_sha256: str) -> ParseResult:
        errors: list[str] = []
        try:
            zf = zipfile.ZipFile(__import__("io").BytesIO(data))
        except zipfile.BadZipFile as exc:
            return ParseResult(
                file_sha256=file_sha256,
                family="documents",
                subfolder="docx",
                parser="docx",
                text="",
                parse_errors=[f"not a valid DOCX (zip): {exc}"],
                engine="host",
            )

        # Read document.xml
        try:
            doc_xml = zf.read("word/document.xml")
        except KeyError:
            return ParseResult(
                file_sha256=file_sha256,
                family="documents",
                subfolder="docx",
                parser="docx",
                text="",
                parse_errors=["word/document.xml not found in DOCX"],
                engine="host",
            )

        try:
            root = ET.fromstring(doc_xml)
        except ET.ParseError as exc:
            return ParseResult(
                file_sha256=file_sha256,
                family="documents",
                subfolder="docx",
                parser="docx",
                text="",
                parse_errors=[f"word/document.xml is not valid XML: {exc}"],
                engine="host",
            )

        # Extract paragraphs
        paragraphs: list[dict] = []
        for p in root.iter(f"{W_NS}p"):
            texts = []
            for t in p.iter(f"{W_NS}t"):
                texts.append(t.text or "")
            para_text = "".join(texts)
            # Style
            pstyle = p.find(f"{W_NS}pPr/{W_NS}pStyle")
            style = pstyle.get(f"{W_NS}val") if pstyle is not None else "Normal"
            paragraphs.append({"text": para_text, "style": style})

        plain_text = "\n".join(p["text"] for p in paragraphs if p["text"].strip())

        # Structure
        structure = {
            "n_paragraphs": len(paragraphs),
            "n_non_empty": sum(1 for p in paragraphs if p["text"].strip()),
            "styles": list({p["style"] for p in paragraphs}),
        }

        # Locators: one per paragraph
        locators: list[Locator] = []
        for i, p in enumerate(paragraphs, start=1):
            if p["text"].strip():
                locators.append(Locator(
                    text=p["text"][:200],
                    locator=f"para {i} [{p['style']}]",
                    sha256=file_sha256,
                ))

        metadata = {
            "n_paragraphs": len(paragraphs),
            "styles": structure["styles"],
        }

        return ParseResult(
            file_sha256=file_sha256,
            family="documents",
            subfolder="docx",
            parser="docx",
            text=plain_text,
            structure=structure,
            locators=locators,
            metadata=metadata,
            parse_errors=errors,
            engine="host",
        )

    @classmethod
    def to_sandbox_script(cls) -> str:
        return r'''
import json, sys, zipfile, hashlib
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field

W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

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
    errors = []
    try:
        zf = zipfile.ZipFile(__import__("io").BytesIO(data))
    except zipfile.BadZipFile as exc:
        result = ParseResult(
            file_sha256=file_sha256, family="documents", subfolder="docx",
            parser="docx", text="",
            parse_errors=[f"not a valid DOCX (zip): {exc}"],
        )
        print(json.dumps(result.to_dict()))
        return
    try:
        doc_xml = zf.read("word/document.xml")
    except KeyError:
        result = ParseResult(
            file_sha256=file_sha256, family="documents", subfolder="docx",
            parser="docx", text="",
            parse_errors=["word/document.xml not found in DOCX"],
        )
        print(json.dumps(result.to_dict()))
        return
    try:
        root = ET.fromstring(doc_xml)
    except ET.ParseError as exc:
        result = ParseResult(
            file_sha256=file_sha256, family="documents", subfolder="docx",
            parser="docx", text="",
            parse_errors=[f"word/document.xml is not valid XML: {exc}"],
        )
        print(json.dumps(result.to_dict()))
        return
    paragraphs = []
    for p in root.iter(f"{W_NS}p"):
        texts = []
        for t in p.iter(f"{W_NS}t"):
            texts.append(t.text or "")
        para_text = "".join(texts)
        pstyle = p.find(f"{W_NS}pPr/{W_NS}pStyle")
        style = pstyle.get(f"{W_NS}val") if pstyle is not None else "Normal"
        paragraphs.append({"text": para_text, "style": style})
    plain_text = "\\n".join(p["text"] for p in paragraphs if p["text"].strip())
    structure = {
        "n_paragraphs": len(paragraphs),
        "n_non_empty": sum(1 for p in paragraphs if p["text"].strip()),
        "styles": list({p["style"] for p in paragraphs}),
    }
    locators = []
    for i, p in enumerate(paragraphs, start=1):
        if p["text"].strip():
            locators.append({"text": p["text"][:200], "locator": f"para {i} [{p['style']}]", "sha256": file_sha256})
    metadata = {
        "n_paragraphs": len(paragraphs),
        "styles": structure["styles"],
    }
    result = ParseResult(
        file_sha256=file_sha256,
        family="documents",
        subfolder="docx",
        parser="docx",
        text=plain_text,
        structure=structure,
        locators=locators,
        metadata=metadata,
        parse_errors=errors,
    )
    print(json.dumps(result.to_dict()))

if __name__ == "__main__":
    main()
'''


register(DocxParser())
"""Tests for L3 parsers (host engine)."""

import io
import zipfile
import xml.etree.ElementTree as ET

import pytest

from oasis.parsers import get, list_parsers
from oasis.parsers.csv import CsvParser
from oasis.parsers.eml import EmlParser
from oasis.parsers.pdf import PdfParser
from oasis.parsers.docx import DocxParser
from oasis.parsers.xlsx import XlsxParser


# ------------------------------------------------------------------ registry

def test_parser_registry():
    parsers = list_parsers()
    names = {p["name"] for p in parsers}
    assert {"csv", "eml", "pdf", "docx", "xlsx"} <= names

    assert get(".csv") is not None
    assert get(".eml") is not None
    assert get(".pdf") is not None
    assert get(".docx") is not None
    assert get(".xlsx") is not None
    assert get(".xyz") is None


# ------------------------------------------------------------------ CSV

def test_csv_parser_basic():
    p = CsvParser()
    data = b"name,amount,date\nAlice,100,2024-01-01\nBob,200,2024-01-02\n"
    sha = "deadbeef" * 8
    result = p.parse_bytes(data, sha)
    assert result.family == "spreadsheets"
    assert result.subfolder == "csv"
    assert result.parser == "csv"
    assert result.engine == "host"
    assert result.structure["n_rows"] == 3
    assert result.structure["n_cols"] == 3
    assert "Alice" in result.text
    assert "Bob" in result.text
    assert len(result.locators) == 9  # 9 non-empty cells (3 rows x 3 cols)
    assert result.metadata["header"] == ["name", "amount", "date"]


def test_csv_parser_empty():
    p = CsvParser()
    data = b""
    result = p.parse_bytes(data, "0000" * 8)
    assert result.text == ""
    assert result.structure["n_rows"] == 0


# ------------------------------------------------------------------ EML

def test_eml_parser_basic():
    p = EmlParser()
    data = (
        b"From: alice@example.com\n"
        b"To: bob@example.com\n"
        b"Subject: Invoice #123\n"
        b"Date: Mon, 01 Jan 2024 00:00:00 +0000\n"
        b"\n"
        b"Hello Bob,\n"
        b"Please pay the attached invoice.\n"
    )
    result = p.parse_bytes(data, "0000" * 8)
    assert result.family == "email"
    assert result.subfolder == "eml"
    assert result.parser == "eml"
    assert result.structure["subject"] == "Invoice #123"
    assert result.structure["from"] == "alice@example.com"
    assert result.structure["to"] == "bob@example.com"
    assert "Hello Bob" in result.text
    assert "Invoice #123" in result.text


# ------------------------------------------------------------------ PDF

def _make_minimal_pdf() -> bytes:
    """Create a minimal PDF with one page containing "Hello World" text."""
    # A simple PDF: header, one page object, one content stream
    content = b"(Hello World) Tj\n"
    content_len = len(content)

    pdf = b"""%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>
endobj
4 0 obj
<< /Length """ + str(content_len).encode() + b""" >>
stream
(Hello World) Tj
endstream
endobj
xref
0 5
0000000000 65535 f 
0000000009 00000 n 
0000000058 00000 n 
0000000097 00000 n 
0000000145 00000 n 
trailer
<< /Size 5 /Root 1 0 R >>
startxref
""" + str(200).encode() + b"""
%%EOF
"""
    # Fix xref offsets - they need to be accurate for our parser
    # Actually our parser doesn't use xref, it uses regex to find objects
    # So this is fine for testing
    return pdf


def test_pdf_parser_basic():
    p = PdfParser()
    data = _make_minimal_pdf()
    sha = "0000" * 8
    result = p.parse_bytes(data, sha)
    assert result.family == "documents"
    assert result.subfolder == "pdf"
    assert result.parser == "pdf"
    assert result.engine == "host"
    assert "Hello World" in result.text
    assert result.structure["n_pages"] == 1
    assert len(result.locators) == 1
    assert result.locators[0].locator == "p.1"


def test_pdf_parser_not_pdf():
    p = PdfParser()
    result = p.parse_bytes(b"not a pdf", "0000" * 8)
    assert result.text == ""
    assert len(result.parse_errors) == 1
    assert "not a PDF file" in result.parse_errors[0]


# ------------------------------------------------------------------ DOCX

def _make_minimal_docx() -> bytes:
    """Create a minimal DOCX with one paragraph."""
    content_types = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""

    rels = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

    doc_xml = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>
<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Hello World</w:t></w:r></w:p>
<w:p><w:r><w:t>Second paragraph</w:t></w:r></w:p>
</w:body>
</w:document>"""

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def test_docx_parser_basic():
    p = DocxParser()
    data = _make_minimal_docx()
    sha = "0000" * 8
    result = p.parse_bytes(data, sha)
    assert result.family == "documents"
    assert result.subfolder == "docx"
    assert result.parser == "docx"
    assert result.engine == "host"
    assert "Hello World" in result.text
    assert "Second paragraph" in result.text
    assert result.structure["n_paragraphs"] == 2
    assert "Heading1" in result.structure["styles"]
    assert len(result.locators) == 2


def test_docx_parser_invalid():
    p = DocxParser()
    result = p.parse_bytes(b"not a zip", "0000" * 8)
    assert result.text == ""
    assert len(result.parse_errors) == 1


# ------------------------------------------------------------------ XLSX

def _make_minimal_xlsx() -> bytes:
    """Create a minimal XLSX with one sheet and a few cells."""
    content_types = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"""

    rels = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
</Relationships>"""

    workbook = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheets>
<sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>
</sheets>
</workbook>"""

    sheet1 = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>100</v></c></row>
<row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2"><v>200</v></c></row>
</sheetData>
</worksheet>"""

    shared_strings = b"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
<si><t>Item</t></si>
<si><t>Amount</t></si>
</sst>"""

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)
        zf.writestr("xl/sharedStrings.xml", shared_strings)
    return buf.getvalue()


def test_xlsx_parser_basic():
    p = XlsxParser()
    data = _make_minimal_xlsx()
    sha = "0000" * 8
    result = p.parse_bytes(data, sha)
    assert result.family == "spreadsheets"
    assert result.subfolder == "xlsx"
    assert result.parser == "xlsx"
    assert result.engine == "host"
    assert result.structure["n_sheets"] == 1
    assert "Sheet1" in result.structure["sheets"]
    assert "Item" in result.text
    assert "Amount" in result.text
    assert "100" in result.text
    assert "200" in result.text
    # Locators for shared string cells
    sheet_locators = [l for l in result.locators if l.locator.startswith("Sheet1!")]
    assert len(sheet_locators) >= 2


def test_xlsx_parser_invalid():
    p = XlsxParser()
    result = p.parse_bytes(b"not a zip", "0000" * 8)
    assert result.text == ""
    assert len(result.parse_errors) == 1


# ------------------------------------------------------------------ integration: parse engine host

def test_parse_engine_host_csv(rt, agent, tmp_path):
    from oasis.runtime import Oasis
    from oasis.config import Config

    # Create a temp OASIS home
    cfg = Config(home=tmp_path / ".oasis")
    cfg.ensure_dirs()
    o = Oasis(cfg=cfg)
    try:
        # Ingest a CSV file
        csv_file = tmp_path / "data.csv"
        csv_file.write_bytes(b"name,amount\nAlice,100\nBob,200\n")
        ingest_res = o.ingest.ingest_file(agent, csv_file)
        assert ingest_res.family == "spreadsheets"

        # Parse it with host engine
        result = o.parse.parse(agent, ingest_res.sha256, parser="csv", engine="host")
        assert result.parser == "csv"
        assert result.engine == "host"
        assert "Alice" in result.text
        assert "Bob" in result.text

        # Verify ledger event was recorded
        events = o.ledger.tail(n=5, agent="Tester", action="parse.file")
        assert len(events) >= 1
        e = events[-1]
        assert e.attrs["parser"] == "csv"
        assert e.attrs["engine"] == "host"
    finally:
        o.close()
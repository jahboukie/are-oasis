"""XLSX parser (L3): stdlib-only (zipfile + xml.etree), extracts cell values
with sheet!cell locators from xl/worksheets/sheetN.xml."""

from __future__ import annotations

import io
import json
import re
import zipfile
import xml.etree.ElementTree as ET

from ..parsers.base import Parser, ParseResult, Locator, register


MAIN_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


class XlsxParser(Parser):
    name = "xlsx"
    extensions = (".xlsx", ".xls")

    def parse_bytes(self, data: bytes, file_sha256: str) -> ParseResult:
        errors: list[str] = []
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            return ParseResult(
                file_sha256=file_sha256,
                family="spreadsheets",
                subfolder="xlsx",
                parser="xlsx",
                text="",
                parse_errors=[f"not a valid XLSX (zip): {exc}"],
                engine="host",
            )

        # Shared string table
        shared_strings: list[str] = []
        try:
            sst_xml = zf.read("xl/sharedStrings.xml")
            sst_root = ET.fromstring(sst_xml)
            for si in sst_root.iter(f"{MAIN_NS}si"):
                parts = [t.text or "" for t in si.iter(f"{MAIN_NS}t")]
                shared_strings.append("".join(parts))
        except KeyError:
            pass  # no shared strings - files may use inline strings
        except ET.ParseError as exc:
            errors.append(f"xl/sharedStrings.xml is not valid XML: {exc}")

        # Workbook: sheet names
        sheet_names: list[str] = []
        try:
            wb_xml = zf.read("xl/workbook.xml")
            wb_root = ET.fromstring(wb_xml)
            for sh in wb_root.iter(f"{MAIN_NS}sheet"):
                sheet_names.append(sh.get("name", f"sheet{len(sheet_names) + 1}"))
        except KeyError:
            errors.append("xl/workbook.xml not found")
        except ET.ParseError as exc:
            errors.append(f"xl/workbook.xml is not valid XML: {exc}")

        # Worksheets
        sheets: dict[str, list[list[str]]] = {}
        sheet_files = sorted(zf.namelist(), key=lambda n: n)
        sheet_pattern = re.compile(r"xl/worksheets/sheet(\d+)\.xml")

        for fname in sheet_files:
            m = sheet_pattern.fullmatch(fname)
            if not m:
                continue
            idx = int(m.group(1)) - 1
            sheet_name = sheet_names[idx] if idx < len(sheet_names) else f"Sheet{idx + 1}"
            try:
                ws_xml = zf.read(fname)
                ws_root = ET.fromstring(ws_xml)
            except ET.ParseError as exc:
                errors.append(f"{fname} is not valid XML: {exc}")
                continue

            rows: dict[int, dict[int, str]] = {}
            for row in ws_root.iter(f"{MAIN_NS}row"):
                r = int(row.get("r", "0"))
                if r == 0:
                    continue
                rows[r] = {}
                for c in row.iter(f"{MAIN_NS}c"):
                    col_letter = re.match(r"([A-Z]+)", c.get("r", "")).group(1)
                    col = self._col_to_num(col_letter)
                    cell_type = c.get("t")
                    v = c.find(f"{MAIN_NS}v")
                    val = v.text if v is not None else ""
                    if cell_type == "s":
                        try:
                            val = shared_strings[int(val)]
                        except (IndexError, ValueError):
                            val = ""
                    elif cell_type == "inlineStr":
                        is_el = c.find(f"{MAIN_NS}is")
                        if is_el is not None:
                            val = "".join(t.text or "" for t in is_el.iter(f"{MAIN_NS}t"))
                    elif cell_type == "str":
                        pass  # formula string, keep raw
                    rows[r][col] = val

            # Convert to row-aligned list of lists
            if rows:
                max_row = max(rows)
                max_col = max((max(r.keys()) for r in rows.values() if r), default=0)
                grid: list[list[str]] = []
                for r in range(1, max_row + 1):
                    row_vals = []
                    for c in range(1, max_col + 1):
                        row_vals.append(rows.get(r, {}).get(c, ""))
                    grid.append(row_vals)
                sheets[sheet_name] = grid

        # Plain text: all cells row by row
        text_parts: list[str] = []
        for sname in sheet_names or list(sheets.keys()):
            grid = sheets.get(sname, [])
            if grid:
                text_parts.append(f"=== {sname} ===")
                for row in grid:
                    text_parts.append("\t".join(row))

        plain_text = "\n".join(text_parts)

        # Structure
        structure = {
            "sheets": list(sheets.keys()),
            "n_sheets": len(sheets),
            "sheet_dims": {s: {"n_rows": len(g), "n_cols": max((len(r) for r in g), default=0)} for s, g in sheets.items()},
        }

        # Locators: each non-empty cell
        locators: list[Locator] = []
        for sname, grid in sheets.items():
            for ri, row in enumerate(grid, start=1):
                for ci, cell in enumerate(row, start=1):
                    if cell.strip():
                        col_letter = self._num_to_col(ci)
                        locators.append(Locator(
                            text=cell[:200],
                            locator=f"{sname}!{col_letter}{ri}",
                            sha256=file_sha256,
                        ))

        metadata = {
            "sheets": list(sheets.keys()),
            "n_sheets": len(sheets),
        }

        return ParseResult(
            file_sha256=file_sha256,
            family="spreadsheets",
            subfolder="xlsx",
            parser="xlsx",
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
import json, sys, zipfile, hashlib, re
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field

MAIN_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"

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

def _col_to_num(letter):
    num = 0
    for c in letter:
        num = num * 26 + (ord(c.upper()) - ord("A") + 1)
    return num

def _num_to_col(num):
    letters = []
    while num > 0:
        num, rem = divmod(num - 1, 26)
        letters.append(chr(ord("A") + rem))
    return "".join(reversed(letters))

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
            file_sha256=file_sha256, family="spreadsheets", subfolder="xlsx",
            parser="xlsx", text="",
            parse_errors=[f"not a valid XLSX (zip): {exc}"],
        )
        print(json.dumps(result.to_dict()))
        return
    shared_strings = []
    try:
        sst_xml = zf.read("xl/sharedStrings.xml")
        sst_root = ET.fromstring(sst_xml)
        for si in sst_root.iter(f"{MAIN_NS}si"):
            parts = [t.text or "" for t in si.iter(f"{MAIN_NS}t")]
            shared_strings.append("".join(parts))
    except KeyError:
        pass
    except ET.ParseError as exc:
        errors.append(f"xl/sharedStrings.xml is not valid XML: {exc}")
    sheet_names = []
    try:
        wb_xml = zf.read("xl/workbook.xml")
        wb_root = ET.fromstring(wb_xml)
        for sh in wb_root.iter(f"{MAIN_NS}sheet"):
            sheet_names.append(sh.get("name", f"sheet{len(sheet_names) + 1}"))
    except KeyError:
        errors.append("xl/workbook.xml not found")
    except ET.ParseError as exc:
        errors.append(f"xl/workbook.xml is not valid XML: {exc}")
    sheets = {}
    sheet_files = sorted(zf.namelist(), key=lambda n: n)
    sheet_pattern = re.compile(r"xl/worksheets/sheet(\\d+)\\.xml")
    for fname in sheet_files:
        m = sheet_pattern.fullmatch(fname)
        if not m:
            continue
        idx = int(m.group(1)) - 1
        sheet_name = sheet_names[idx] if idx < len(sheet_names) else f"Sheet{idx + 1}"
        try:
            ws_xml = zf.read(fname)
            ws_root = ET.fromstring(ws_xml)
        except ET.ParseError as exc:
            errors.append(f"{fname} is not valid XML: {exc}")
            continue
        rows = {}
        for row in ws_root.iter(f"{MAIN_NS}row"):
            r = int(row.get("r", "0"))
            if r == 0:
                continue
            rows[r] = {}
            for c in row.iter(f"{MAIN_NS}c"):
                col_letter = re.match(r"([A-Z]+)", c.get("r", "")).group(1)
                col = _col_to_num(col_letter)
                cell_type = c.get("t")
                v = c.find(f"{MAIN_NS}v")
                val = v.text if v is not None else ""
                if cell_type == "s":
                    try:
                        val = shared_strings[int(val)]
                    except (IndexError, ValueError):
                        val = ""
                elif cell_type == "inlineStr":
                    is_el = c.find(f"{MAIN_NS}is")
                    if is_el is not None:
                        val = "".join(t.text or "" for t in is_el.iter(f"{MAIN_NS}t"))
                rows[r][col] = val
        if rows:
            max_row = max(rows)
            max_col = max((max(r.keys()) for r in rows.values() if r), default=0)
            grid = []
            for r in range(1, max_row + 1):
                row_vals = []
                for c in range(1, max_col + 1):
                    row_vals.append(rows.get(r, {}).get(c, ""))
                grid.append(row_vals)
            sheets[sheet_name] = grid
    text_parts = []
    for sname in sheet_names or list(sheets.keys()):
        grid = sheets.get(sname, [])
        if grid:
            text_parts.append(f"=== {sname} ===")
            for row in grid:
                text_parts.append("\\t".join(row))
    plain_text = "\\n".join(text_parts)
    structure = {
        "sheets": list(sheets.keys()),
        "n_sheets": len(sheets),
        "sheet_dims": {s: {"n_rows": len(g), "n_cols": max((len(r) for r in g), default=0)} for s, g in sheets.items()},
    }
    locators = []
    for sname, grid in sheets.items():
        for ri, row in enumerate(grid, start=1):
            for ci, cell in enumerate(row, start=1):
                if cell.strip():
                    col_letter = _num_to_col(ci)
                    locators.append({"text": cell[:200], "locator": f"{sname}!{col_letter}{ri}", "sha256": file_sha256})
    metadata = {
        "sheets": list(sheets.keys()),
        "n_sheets": len(sheets),
    }
    result = ParseResult(
        file_sha256=file_sha256,
        family="spreadsheets",
        subfolder="xlsx",
        parser="xlsx",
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

    # ------------------------------------------------------------------ column helpers

    @staticmethod
    def _col_to_num(letter: str) -> int:
        num = 0
        for c in letter:
            num = num * 26 + (ord(c.upper()) - ord("A") + 1)
        return num

    @staticmethod
    def _num_to_col(num: int) -> str:
        letters = []
        while num > 0:
            num, rem = divmod(num - 1, 26)
            letters.append(chr(ord("A") + rem))
        return "".join(reversed(letters))


register(XlsxParser())
"""Tests for L3 Ingestion & File Library.

Covers: content-addressed storage, dedup, library hierarchy, archive unpacking,
ledger events for every ingestion.
"""

import hashlib
import zipfile
from pathlib import Path

import pytest

from oasis.ingest import IngestError, Ingestor


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestIngestFile:
    def test_ingest_single_file(self, rt, agent, tmp_path):
        f = tmp_path / "invoice.pdf"
        _write(f, b"%PDF-1.4 fake invoice content")
        res = rt.ingest.ingest_file(agent, f)
        assert res.size == len(b"%PDF-1.4 fake invoice content")
        assert res.sha256 == _sha256(b"%PDF-1.4 fake invoice content")
        assert res.family == "documents"
        assert res.subfolder == "pdf"
        assert res.is_archive is False
        assert res.extracted == []
        # File exists in library
        assert rt.ingest.get_file_path(res.sha256).exists()

    def test_ingest_dedupes_by_sha256(self, rt, agent, tmp_path):
        data = b"same content twice"
        f1 = tmp_path / "a.txt"
        f2 = tmp_path / "b.txt"
        _write(f1, data)
        _write(f2, data)
        r1 = rt.ingest.ingest_file(agent, f1)
        r2 = rt.ingest.ingest_file(agent, f2)
        assert r1.sha256 == r2.sha256
        # Same library path - deduped
        assert r1.library_path == r2.library_path
        # Only one file on disk
        lib = rt.ingest.library_root
        files = list(lib.rglob("*"))
        assert len([fp for fp in files if fp.is_file()]) == 1

    def test_ingest_unknown_extension(self, rt, agent, tmp_path):
        f = tmp_path / "data.weirdext"
        _write(f, b"unknown type content")
        res = rt.ingest.ingest_file(agent, f)
        assert res.family == "unknown"
        assert res.subfolder == "weirdext"

    def test_ingest_no_extension(self, rt, agent, tmp_path):
        f = tmp_path / "Makefile"
        _write(f, b"build:\n\techo hi\n")
        res = rt.ingest.ingest_file(agent, f)
        assert res.family == "unknown"
        assert res.subfolder == "noext"

    def test_ingest_csv_classification(self, rt, agent, tmp_path):
        f = tmp_path / "sales.csv"
        _write(f, b"date,amount\n2024-01-01,100\n")
        res = rt.ingest.ingest_file(agent, f)
        assert res.family == "spreadsheets"
        assert res.subfolder == "csv"

    def test_ingest_eml_classification(self, rt, agent, tmp_path):
        f = tmp_path / "message.eml"
        _write(f, b"From: a@b.com\nTo: c@d.com\nSubject: hi\n")
        res = rt.ingest.ingest_file(agent, f)
        assert res.family == "email"
        assert res.subfolder == "eml"

    def test_ingest_nonexistent_file_refused(self, rt, agent, tmp_path):
        f = tmp_path / "does-not-exist.txt"
        with pytest.raises(IngestError):
            rt.ingest.ingest_file(agent, f)

    def test_ingest_records_ledger_event(self, rt, agent, tmp_path):
        f = tmp_path / "doc.txt"
        _write(f, b"document content")
        head_before = rt.ledger.head().seq
        rt.ingest.ingest_file(agent, f)
        head_after = rt.ledger.head().seq
        assert head_after > head_before
        # Find the ingest.file event
        events = rt.ledger.tail(n=10, agent="Tester", action="ingest.file")
        assert len(events) >= 1
        e = events[-1]
        assert e.attrs["family"] == "documents"
        assert e.attrs["subfolder"] == "txt"
        assert e.attrs["size"] == str(len(b"document content"))


class TestIngestArchive:
    def test_ingest_zip_archive(self, rt, agent, tmp_path):
        zip_path = tmp_path / "bundle.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("invoice1.pdf", b"%PDF-1.4 invoice one")
            zf.writestr("invoice2.pdf", b"%PDF-1.4 invoice two")
            zf.writestr("data.csv", b"col1,col2\n1,2\n")
        res = rt.ingest.ingest_file(agent, zip_path)
        assert res.is_archive is True
        assert len(res.extracted) == 3
        # All extracted files stored
        for e in res.extracted:
            assert rt.ingest.get_file_path(e.sha256).exists()
            assert e.family in ("documents", "spreadsheets")
        # Archive itself stored too
        assert rt.ingest.get_file_path(res.sha256).exists()

    def test_ingest_zip_dedupes_extracted(self, rt, agent, tmp_path):
        zip_path = tmp_path / "dup.zip"
        data = b"same content"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("a.txt", data)
            zf.writestr("b.txt", data)
        res = rt.ingest.ingest_file(agent, zip_path)
        assert len(res.extracted) == 2
        assert res.extracted[0].sha256 == res.extracted[1].sha256
        # Only one copy on disk
        lib = rt.ingest.library_root
        files = [fp for fp in lib.rglob("*") if fp.is_file()]
        assert len(files) == 2  # archive + one deduped extracted file


class TestIngestDirectory:
    def test_ingest_directory_recursive(self, rt, agent, tmp_path):
        src = tmp_path / "src"
        _write(src / "a.txt", b"file a")
        _write(src / "sub" / "b.csv", b"x,y\n1,2\n")
        results = rt.ingest.ingest_directory(agent, src, recursive=True)
        assert len(results) == 2
        families = {r.family for r in results}
        assert families == {"documents", "spreadsheets"}

    def test_ingest_directory_non_recursive(self, rt, agent, tmp_path):
        src = tmp_path / "src"
        _write(src / "a.txt", b"file a")
        _write(src / "sub" / "b.csv", b"x,y\n1,2\n")
        results = rt.ingest.ingest_directory(agent, src, recursive=False)
        assert len(results) == 1
        assert results[0].family == "documents"


class TestLibraryList:
    def test_list_library(self, rt, agent, tmp_path):
        _write(tmp_path / "a.pdf", b"pdf content")
        _write(tmp_path / "b.csv", b"csv content")
        rt.ingest.ingest_file(agent, tmp_path / "a.pdf")
        rt.ingest.ingest_file(agent, tmp_path / "b.csv")
        files = rt.ingest.list_library()
        assert len(files) == 2
        assert files[0]["family"] in ("documents", "spreadsheets")

    def test_list_library_filter_family(self, rt, agent, tmp_path):
        _write(tmp_path / "a.pdf", b"pdf content")
        _write(tmp_path / "b.csv", b"csv content")
        rt.ingest.ingest_file(agent, tmp_path / "a.pdf")
        rt.ingest.ingest_file(agent, tmp_path / "b.csv")
        docs = rt.ingest.list_library(family="documents")
        assert len(docs) == 1
        assert docs[0]["family"] == "documents"
        sheets = rt.ingest.list_library(family="spreadsheets")
        assert len(sheets) == 1
        assert sheets[0]["family"] == "spreadsheets"

    def test_list_library_filter_subfolder(self, rt, agent, tmp_path):
        _write(tmp_path / "a.pdf", b"pdf content")
        _write(tmp_path / "b.pdf", b"another pdf")
        rt.ingest.ingest_file(agent, tmp_path / "a.pdf")
        rt.ingest.ingest_file(agent, tmp_path / "b.pdf")
        pdfs = rt.ingest.list_library(family="documents", subfolder="pdf")
        assert len(pdfs) == 2


class TestLibraryGet:
    def test_get_file_path(self, rt, agent, tmp_path):
        f = tmp_path / "doc.pdf"
        _write(f, b"content")
        res = rt.ingest.ingest_file(agent, f)
        path = rt.ingest.get_file_path(res.sha256)
        assert path is not None
        assert path.read_bytes() == b"content"

    def test_get_nonexistent(self, rt, agent):
        assert rt.ingest.get_file_path("0000" * 16) is None


class TestIngestorLedgerIntegration:
    def test_ingest_creates_ledger_event_with_payload(self, rt, agent, tmp_path):
        f = tmp_path / "test.pdf"
        _write(f, b"test content")
        res = rt.ingest.ingest_file(agent, f)
        # Find the ingest event
        for e in rt.ledger.tail(n=20, agent="Tester"):
            if e.action == "ingest.file":
                p = rt.ledger.payload(e)
                assert p["sha256"] == res.sha256
                assert p["family"] == "documents"
                assert p["size"] == len(b"test content")
                assert p["library_path"] is not None
                return
        pytest.fail("no ingest.file ledger event found")
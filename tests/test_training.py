"""Tests for L3 Training Ground."""

import pytest

from oasis.training import TrainingError, _score_answer


# ------------------------------------------------------------------ scoring

def test_score_exact_match():
    score, detail = _score_answer("42", "42", "exact")
    assert score == 1.0
    assert detail == "exact match"


def test_score_exact_no_match():
    score, detail = _score_answer("43", "42", "exact")
    assert score == 0.0


def test_score_contains():
    score, detail = _score_answer("The total is 42 dollars", "42", "contains")
    assert score == 1.0

    score, detail = _score_answer("No match here", "42", "contains")
    assert score == 0.0


def test_score_fuzzy():
    score, detail = _score_answer("hello world", "hello world", "fuzzy")
    assert score == 1.0

    score, detail = _score_answer("hello", "hello world", "fuzzy")
    assert 0.0 < score < 1.0


def test_score_numeric():
    score, detail = _score_answer("100", "100", "numeric")
    assert score == 1.0

    score, detail = _score_answer("100.5", "100", "numeric")
    assert score == 0.9  # within 1%

    score, detail = _score_answer("200", "100", "numeric")
    assert score == 0.0


def test_score_numeric_invalid():
    score, detail = _score_answer("abc", "100", "numeric")
    assert score == 0.0


def test_score_unknown_method():
    with pytest.raises(TrainingError):
        _score_answer("x", "y", "bogus")


# ------------------------------------------------------------------ training engine

def test_define_and_list_exercise(rt, agent, tmp_path):
    from oasis.runtime import Oasis
    from oasis.config import Config

    cfg = Config(home=tmp_path / ".oasis")
    cfg.ensure_dirs()
    o = Oasis(cfg=cfg)
    try:
        # Ingest a CSV file first
        csv_file = tmp_path / "data.csv"
        csv_file.write_bytes(b"name,amount\nAlice,100\nBob,200\n")
        ingest_res = o.ingest.ingest_file(agent, csv_file)
        assert ingest_res.family == "spreadsheets"

        # Define an exercise
        ex = o.training.define_exercise(
            agent,
            exercise_id="csv-total-001",
            file_sha256=ingest_res.sha256,
            task="Total the Amount column",
            ground_truth="300",
            scoring="numeric",
            threshold=0.90,
        )
        assert ex.exercise_id == "csv-total-001"
        assert ex.file_sha256 == ingest_res.sha256
        assert ex.scoring == "numeric"
        assert ex.threshold == 0.90
        assert ex.defined_by == "Tester"
        assert ex.defined_seq > 0

        # List exercises
        exs = o.training.list_exercises()
        assert len(exs) == 1
        assert exs[0].exercise_id == "csv-total-001"

        # Get one exercise
        e = o.training.get_exercise("csv-total-001")
        assert e is not None
        assert e.task == "Total the Amount column"

        # Non-existent exercise
        assert o.training.get_exercise("no-such") is None
    finally:
        o.close()


def test_define_duplicate_exercise(rt, agent, tmp_path):
    from oasis.runtime import Oasis
    from oasis.config import Config

    cfg = Config(home=tmp_path / ".oasis")
    cfg.ensure_dirs()
    o = Oasis(cfg=cfg)
    try:
        csv_file = tmp_path / "data.csv"
        csv_file.write_bytes(b"name,amount\nAlice,100\nBob,200\n")
        ingest_res = o.ingest.ingest_file(agent, csv_file)

        o.training.define_exercise(
            agent, "dup-001", ingest_res.sha256, "task", "truth", scoring="exact"
        )
        with pytest.raises(TrainingError):
            o.training.define_exercise(
                agent, "dup-001", ingest_res.sha256, "task2", "truth2", scoring="exact"
            )
    finally:
        o.close()


def test_define_nonexistent_file(rt, agent):
    with pytest.raises(TrainingError):
        rt.training.define_exercise(
            agent, "bad-001", "0000" * 8, "task", "truth", scoring="exact"
        )


def test_submit_answer_pass(rt, agent, tmp_path):
    from oasis.runtime import Oasis
    from oasis.config import Config

    cfg = Config(home=tmp_path / ".oasis")
    cfg.ensure_dirs()
    o = Oasis(cfg=cfg)
    try:
        csv_file = tmp_path / "data.csv"
        csv_file.write_bytes(b"name,amount\nAlice,100\nBob,200\n")
        ingest_res = o.ingest.ingest_file(agent, csv_file)

        o.training.define_exercise(
            agent, "csv-total-001", ingest_res.sha256,
            "Total the Amount column", "300", scoring="numeric", threshold=0.90,
        )

        # Submit correct answer
        result = o.training.submit_answer(agent, "csv-total-001", "300")
        assert result.passed is True
        assert result.score == 1.0
        assert result.exercise_id == "csv-total-001"

        # Submit wrong answer
        result = o.training.submit_answer(agent, "csv-total-001", "500")
        assert result.passed is False
        assert result.score == 0.0
    finally:
        o.close()


def test_submit_answer_unknown_exercise(rt, agent):
    with pytest.raises(TrainingError):
        rt.training.submit_answer(agent, "no-such-exercise", "answer")


def test_score_ledger_event(rt, agent, tmp_path):
    from oasis.runtime import Oasis
    from oasis.config import Config

    cfg = Config(home=tmp_path / ".oasis")
    cfg.ensure_dirs()
    o = Oasis(cfg=cfg)
    try:
        csv_file = tmp_path / "data.csv"
        csv_file.write_bytes(b"name,amount\nAlice,100\nBob,200\n")
        ingest_res = o.ingest.ingest_file(agent, csv_file)

        o.training.define_exercise(
            agent, "csv-total-001", ingest_res.sha256,
            "Total the Amount column", "300", scoring="numeric", threshold=0.90,
        )
        o.training.submit_answer(agent, "csv-total-001", "300")

        # Find the training.score ledger event
        events = o.ledger.tail(n=10, agent="Tester", action="training.score")
        assert len(events) >= 1
        e = events[-1]
        assert e.attrs["exercise_id"] == "csv-total-001"
        assert e.attrs["passed"] == "True"
        assert float(e.attrs["score"]) == 1.0
        assert float(e.attrs["threshold"]) == 0.90
    finally:
        o.close()


def test_scores_for_exercise(rt, agent, tmp_path):
    from oasis.runtime import Oasis
    from oasis.config import Config

    cfg = Config(home=tmp_path / ".oasis")
    cfg.ensure_dirs()
    o = Oasis(cfg=cfg)
    try:
        csv_file = tmp_path / "data.csv"
        csv_file.write_bytes(b"name,amount\nAlice,100\nBob,200\n")
        ingest_res = o.ingest.ingest_file(agent, csv_file)

        o.training.define_exercise(
            agent, "csv-total-001", ingest_res.sha256,
            "Total the Amount column", "300", scoring="numeric", threshold=0.90,
        )
        o.training.submit_answer(agent, "csv-total-001", "300")
        o.training.submit_answer(agent, "csv-total-001", "500")

        scores = o.training.scores_for_exercise("csv-total-001")
        assert len(scores) == 2
        assert scores[0]["passed"] is False  # most recent first: 500 (failed)
        assert scores[0]["score"] == 0.0
        assert scores[1]["passed"] is True  # older: 300 (passed)
        assert scores[1]["score"] == 1.0
    finally:
        o.close()


def test_procedure_memory_on_pass(rt, agent, tmp_path):
    from oasis.runtime import Oasis
    from oasis.config import Config

    cfg = Config(home=tmp_path / ".oasis")
    cfg.ensure_dirs()
    o = Oasis(cfg=cfg)
    try:
        csv_file = tmp_path / "data.csv"
        csv_file.write_bytes(b"name,amount\nAlice,100\nBob,200\n")
        ingest_res = o.ingest.ingest_file(agent, csv_file)

        o.training.define_exercise(
            agent, "csv-total-001", ingest_res.sha256,
            "Total the Amount column", "300", scoring="numeric", threshold=0.90,
        )
        o.training.submit_answer(agent, "csv-total-001", "300")

        # Recall the procedure memory
        results = o.memory.recall(agent, "csv-total-001", kinds=["procedure"])
        assert len(results) >= 1
        assert results[0]["kind"] == "procedure"
        assert "training" in results[0]["tags"]
        assert "csv-total-001" in results[0]["tags"]
    finally:
        o.close()


def test_no_procedure_memory_on_fail(rt, agent, tmp_path):
    from oasis.runtime import Oasis
    from oasis.config import Config

    cfg = Config(home=tmp_path / ".oasis")
    cfg.ensure_dirs()
    o = Oasis(cfg=cfg)
    try:
        csv_file = tmp_path / "data.csv"
        csv_file.write_bytes(b"name,amount\nAlice,100\nBob,200\n")
        ingest_res = o.ingest.ingest_file(agent, csv_file)

        o.training.define_exercise(
            agent, "csv-total-001", ingest_res.sha256,
            "Total the Amount column", "300", scoring="numeric", threshold=0.90,
        )
        o.training.submit_answer(agent, "csv-total-001", "500")  # fails

        # No procedure memory should be created
        results = o.memory.recall(agent, "csv-total-001", kinds=["procedure"])
        assert len(results) == 0
    finally:
        o.close()
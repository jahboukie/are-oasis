"""L3 Training Ground: graded exercises per file type with ground truth.

Agents practise on ingested library files. Each exercise defines:
  * a file in the content-addressed library
  * a task description
  * ground truth answer
  * a scoring method (exact, contains, fuzzy, numeric) and threshold

An agent submits an answer; it is scored against ground truth and the
result is recorded as a `training.score` ledger event. When the score
meets the threshold, the approach is stored as a `procedure` memory
citing the exercise — so what worked becomes reusable knowledge.
"""

from __future__ import annotations

import difflib
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .ingest import Ingestor
from .ledger import Ledger
from .memory import MemoryEngine


class TrainingError(Exception):
    pass


@dataclass(frozen=True)
class Exercise:
    """A graded training exercise."""
    exercise_id: str
    file_sha256: str
    family: str
    subfolder: str
    task: str
    ground_truth: str
    scoring: str          # exact | contains | fuzzy | numeric
    threshold: float      # 0.0 - 1.0
    parser: str | None    # parser name (auto-detected if None)
    defined_by: str       # agent name who created the exercise
    defined_seq: int      # ledger seq of the define event


@dataclass
class ScoreResult:
    """Result of scoring an answer."""
    exercise_id: str
    answer: str
    score: float          # 0.0 - 1.0
    passed: bool          # score >= threshold
    threshold: float
    scoring: str
    ground_truth: str
    detail: str           # human-readable explanation


SCORING_METHODS = ("exact", "contains", "fuzzy", "numeric")


def _score_answer(answer: str, ground_truth: str, scoring: str) -> tuple[float, str]:
    """Score an answer against ground truth using the given method.
    Returns (score, detail)."""
    answer = answer or ""
    ground_truth = ground_truth or ""

    if scoring == "exact":
        if answer.strip() == ground_truth.strip():
            return 1.0, "exact match"
        return 0.0, f"expected {ground_truth!r}, got {answer!r}"

    if scoring == "contains":
        if ground_truth.strip() in answer:
            return 1.0, f"ground truth found in answer"
        return 0.0, f"ground truth {ground_truth!r} not found in answer"

    if scoring == "fuzzy":
        ratio = difflib.SequenceMatcher(None, answer, ground_truth).ratio()
        return ratio, f"similarity {ratio:.2f}"

    if scoring == "numeric":
        try:
            a = float(answer.strip())
            g = float(ground_truth.strip())
            if a == g:
                return 1.0, "numeric match"
            # within 1% is close enough for partial credit
            diff = abs(a - g)
            rel = diff / abs(g) if g != 0 else diff
            if rel <= 0.01:
                return 0.9, f"within 1% (expected {g}, got {a})"
            return 0.0, f"expected {g}, got {a}"
        except ValueError:
            return 0.0, f"could not parse answer as number: {answer!r}"

    raise TrainingError(f"unknown scoring method: {scoring}")


class TrainingEngine:
    def __init__(self, ledger: Ledger, ingest: Ingestor, memory: MemoryEngine):
        self.ledger = ledger
        self.ingest = ingest
        self.memory = memory

    # ------------------------------------------------------------------ exercises

    def define_exercise(
        self,
        session,
        exercise_id: str,
        file_sha256: str,
        task: str,
        ground_truth: str,
        scoring: str = "exact",
        threshold: float = 0.90,
        parser: str | None = None,
    ) -> Exercise:
        """Define a new training exercise. Records a `training.define` ledger event."""
        if scoring not in SCORING_METHODS:
            raise TrainingError(f"scoring must be one of {SCORING_METHODS}, got {scoring!r}")
        if not (0.0 <= threshold <= 1.0):
            raise TrainingError("threshold must be between 0 and 1")

        # Verify the file exists in the library
        path = self.ingest.get_file_path(file_sha256)
        if path is None:
            raise TrainingError(f"file not in library: {file_sha256}")

        # Determine family/subfolder from the stored file
        family = subfolder = None
        for f in self.ingest.list_library():
            if f["sha256"] == file_sha256:
                family = f["family"]
                subfolder = f["subfolder"]
                break

        # Check for duplicate exercise id
        for e in self._all_exercises():
            if e.exercise_id == exercise_id:
                raise TrainingError(f"exercise {exercise_id!r} already defined")

        e = Exercise(
            exercise_id=exercise_id,
            file_sha256=file_sha256,
            family=family or "unknown",
            subfolder=subfolder or "unknown",
            task=task,
            ground_truth=ground_truth,
            scoring=scoring,
            threshold=threshold,
            parser=parser,
            defined_by=session.agent,
            defined_seq=0,  # filled in after ledger append
        )

        payload = {
            "exercise_id": exercise_id,
            "file_sha256": file_sha256,
            "family": e.family,
            "subfolder": e.subfolder,
            "task": task,
            "ground_truth": ground_truth,
            "scoring": scoring,
            "threshold": threshold,
            "parser": parser,
        }

        entry = self.ledger.append(
            session.signer,
            "training.define",
            payload=payload,
            attrs={
                "exercise_id": exercise_id,
                "file_sha256": file_sha256,
                "scoring": scoring,
                "threshold": str(threshold),
            },
            session_id=session.session_id,
        )
        e = Exercise(
            exercise_id=exercise_id,
            file_sha256=file_sha256,
            family=e.family,
            subfolder=e.subfolder,
            task=task,
            ground_truth=ground_truth,
            scoring=scoring,
            threshold=threshold,
            parser=parser,
            defined_by=session.agent,
            defined_seq=entry.seq,
        )
        return e

    def list_exercises(self) -> list[Exercise]:
        """List all defined exercises."""
        return self._all_exercises()

    def get_exercise(self, exercise_id: str) -> Exercise | None:
        """Get one exercise by id."""
        for e in self._all_exercises():
            if e.exercise_id == exercise_id:
                return e
        return None

    def _all_exercises(self) -> list[Exercise]:
        """Rebuild all exercises from the ledger."""
        exercises: dict[str, Exercise] = {}
        for entry in self.ledger.iter_entries(1, self.ledger.head().seq):
            if entry.action != "training.define":
                continue
            p = self.ledger.payload(entry) or {}
            exercises[p["exercise_id"]] = Exercise(
                exercise_id=p["exercise_id"],
                file_sha256=p["file_sha256"],
                family=p.get("family", "unknown"),
                subfolder=p.get("subfolder", "unknown"),
                task=p["task"],
                ground_truth=p["ground_truth"],
                scoring=p.get("scoring", "exact"),
                threshold=float(p.get("threshold", 0.90)),
                parser=p.get("parser"),
                defined_by=entry.agent,
                defined_seq=entry.seq,
            )
        # Order by definition seq
        return sorted(exercises.values(), key=lambda e: e.defined_seq)

    # ------------------------------------------------------------------ answers

    def submit_answer(
        self,
        session,
        exercise_id: str,
        answer: str,
    ) -> ScoreResult:
        """Submit an answer to an exercise. Scores it against ground truth,
        records a `training.score` ledger event, and if passed, stores a
        `procedure` memory citing the exercise."""
        exercise = self.get_exercise(exercise_id)
        if exercise is None:
            raise TrainingError(f"no such exercise: {exercise_id}")

        score, detail = _score_answer(answer, exercise.ground_truth, exercise.scoring)
        passed = score >= exercise.threshold

        payload = {
            "exercise_id": exercise_id,
            "answer": answer,
            "score": score,
            "passed": passed,
            "threshold": exercise.threshold,
            "scoring": exercise.scoring,
            "ground_truth": exercise.ground_truth,
            "detail": detail,
        }

        entry = self.ledger.append(
            session.signer,
            "training.score",
            payload=payload,
            attrs={
                "exercise_id": exercise_id,
                "score": str(score),
                "passed": str(passed),
                "threshold": str(exercise.threshold),
            },
            session_id=session.session_id,
        )

        result = ScoreResult(
            exercise_id=exercise_id,
            answer=answer,
            score=score,
            passed=passed,
            threshold=exercise.threshold,
            scoring=exercise.scoring,
            ground_truth=exercise.ground_truth,
            detail=detail,
        )

        # If passed, store as a procedure memory
        if passed:
            self._record_procedure(session, exercise, result, entry.seq)

        return result

    def _record_procedure(
        self,
        session,
        exercise: Exercise,
        result: ScoreResult,
        score_seq: int,
    ) -> None:
        """Store a passing approach as a procedure memory citing the exercise."""
        content = (
            f"Exercise {exercise.exercise_id}: {exercise.task}\n"
            f"Answer: {result.answer}\n"
            f"Score: {result.score:.2f} (threshold {exercise.threshold})\n"
            f"Scoring: {exercise.scoring}\n"
            f"Source document: {exercise.file_sha256}"
        )
        sources = [
            {
                "uri": f"oasis-ledger:seq/{score_seq}",
                "locator": f"training.score for exercise {exercise.exercise_id}",
                "note": f"passed training exercise with score {result.score:.2f}",
            },
            {
                "uri": f"library/{exercise.family}/{exercise.subfolder}/",
                "locator": exercise.file_sha256,
                "note": f"source document for exercise {exercise.exercise_id}",
            },
        ]
        entities = [
            {"name": exercise.exercise_id, "type": "training-exercise"},
            {"name": exercise.task, "type": "task"},
        ]
        self.memory.remember(
            session,
            content,
            kind="procedure",
            tags=["training", "procedure", exercise.exercise_id, exercise.scoring],
            sources=sources,
            entities=entities,
            confidence=result.score,
        )

    # ------------------------------------------------------------------ history

    def scores_for_exercise(self, exercise_id: str) -> list[dict]:
        """All score events for an exercise, most recent first."""
        out: list[dict] = []
        for entry in self.ledger.iter_entries(1, self.ledger.head().seq):
            if entry.action != "training.score":
                continue
            p = self.ledger.payload(entry) or {}
            if p.get("exercise_id") != exercise_id:
                continue
            out.append({
                "seq": entry.seq,
                "ts": entry.ts,
                "agent": entry.agent,
                "score": p.get("score"),
                "passed": p.get("passed"),
                "detail": p.get("detail"),
            })
        out.sort(key=lambda x: x["seq"], reverse=True)
        return out

    def scores_by_agent(self, agent: str | None = None) -> list[dict]:
        """All score events by an agent, most recent first. If agent is None,
        returns all scores."""
        out: list[dict] = []
        for entry in self.ledger.iter_entries(1, self.ledger.head().seq):
            if entry.action != "training.score":
                continue
            if agent is not None and entry.agent != agent:
                continue
            p = self.ledger.payload(entry) or {}
            out.append({
                "seq": entry.seq,
                "ts": entry.ts,
                "exercise_id": p.get("exercise_id"),
                "score": p.get("score"),
                "passed": p.get("passed"),
                "detail": p.get("detail"),
            })
        out.sort(key=lambda x: x["seq"], reverse=True)
        return out
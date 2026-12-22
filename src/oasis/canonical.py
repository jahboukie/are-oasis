"""Deterministic serialisation and hashing.

Every hash in OASIS is computed over canonical JSON: sorted keys, no insignificant
whitespace, UTF-8, NaN/Infinity rejected. The same input always yields the same bytes,
on any machine, so outside auditors can recompute every hash independently.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


def canonical(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utc_now() -> str:
    """RFC 3339 UTC timestamp with microseconds, e.g. 2026-12-21T20:36:42.123456Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)

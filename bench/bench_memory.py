"""Memory engine benchmark: audited writes, retrieval latency, audited recall latency.

    python bench/bench_memory.py [N]        (default N = 10000)

Phase 1 target: p95 retrieval < 50 ms at 10k memories.
"""

from __future__ import annotations

import random
import statistics
import sys
import tempfile
import time
from pathlib import Path

from oasis.config import Config
from oasis.memory import retrieval
from oasis.runtime import Oasis

WORDS = (
    "invoice purchase order contract payment supplier customer ledger account vat reconciliation "
    "shipment warehouse delivery quote discount refund credit debit balance audit policy clause "
    "renewal termination penalty schedule milestone budget forecast expense receipt approval"
).split()
COMPANIES = [f"Company{i}" for i in range(300)]


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def main(n: int) -> None:
    rnd = random.Random(42)
    with tempfile.TemporaryDirectory(prefix="oasis-bench-") as tmp:
        rt = Oasis(cfg=Config(home=Path(tmp) / ".oasis", anchor_every_entries=10**9, anchor_every_seconds=10**9))
        s = rt.enter("Benchmarker")

        t0 = time.perf_counter()
        write_ms = []
        for i in range(n):
            co = rnd.choice(COMPANIES)
            text = f"{co} " + " ".join(rnd.choices(WORDS, k=12)) + f" ref {i}"
            w = time.perf_counter()
            rt.memory.remember(s, text, kind=rnd.choice(["fact", "observation", "decision"]),
                               tags=[rnd.choice(WORDS)], entities=[f"{co}:company"],
                               sources=[f"library/documents/pdf/doc{i % 500}.pdf#p{i % 9 + 1}"])
            write_ms.append((time.perf_counter() - w) * 1000)
        total = time.perf_counter() - t0

        queries = [f"{rnd.choice(COMPANIES)} {rnd.choice(WORDS)} {rnd.choice(WORDS)}" for _ in range(300)]
        pure = []
        for q in queries:
            t = time.perf_counter()
            retrieval.recall(rt.memory.conn, q, limit=10)
            pure.append((time.perf_counter() - t) * 1000)
        audited = []
        for q in queries[:100]:
            t = time.perf_counter()
            rt.memory.recall(s, q, limit=10)
            audited.append((time.perf_counter() - t) * 1000)

        t = time.perf_counter()
        rep = rt.ledger.verify(check_tsa=False)
        verify_s = time.perf_counter() - t

        print(f"memories: {n}  (ledger entries: {rt.ledger.head().seq + 1})")
        print(f"audited write   : {n / total:7.0f}/s   p50 {statistics.median(write_ms):6.2f} ms   p95 {pct(write_ms, 95):6.2f} ms")
        print(f"retrieval       : p50 {statistics.median(pure):6.2f} ms   p95 {pct(pure, 95):6.2f} ms   (target p95 < 50 ms)")
        print(f"audited recall  : p50 {statistics.median(audited):6.2f} ms   p95 {pct(audited, 95):6.2f} ms   (retrieval + signed ledger entry)")
        print(f"full verify     : {verify_s:6.2f} s  ok={rep.ok}")
        rt.close()


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10000)

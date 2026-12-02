"""
pgAudit P95 Latency Benchmark Script

Measures P95 query execution latency against a PostgreSQL instance with the
`pgaudit` extension active (configured via `shared_preload_libraries = 'pgaudit'`
and session-level `pgaudit.log`). Only P95 tail latency is computed and reported.
"""

import random
import sys
import time
from pathlib import Path
from typing import List

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from src.vault_db.storage.postgres import PostgresStorage

PGAUDIT_QUERIES = [
    "SELECT id, account_number, name, balance FROM app_data.accounts;",
    "SELECT id, account_id, amount, merchant, status FROM app_data.transactions WHERE account_id = 1;",
    "SELECT name, account_type, balance FROM app_data.accounts WHERE balance > 50000;",
    "UPDATE app_data.transactions SET status = 'completed' WHERE id = 1;",
    "SELECT email, full_name, role FROM app_data.users;",
]


def _verify_pgaudit_enabled(storage: PostgresStorage) -> None:
    """Checks whether pgaudit is loaded in PostgreSQL and enables session logging."""
    rows, _, _ = storage.execute_query("SHOW shared_preload_libraries;")
    loaded = rows[0][0] if rows and rows[0][0] else ""
    if "pgaudit" not in loaded.lower():
        raise RuntimeError(
            "pgAudit is not loaded in PostgreSQL (shared_preload_libraries="
            f"'{loaded}'). Enable pgaudit in postgresql.conf before running this benchmark."
        )
    storage.execute_query("SET pgaudit.log = 'all';")


def percentile_p95(samples_ms: List[float]) -> float:
    """Returns the 95th percentile latency in milliseconds."""
    ordered = sorted(samples_ms)
    idx = min(len(ordered) - 1, int(len(ordered) * 0.95))
    return ordered[idx]


def run_pgaudit_p95_benchmark(num_queries: int = 1000, warmup: int = 50) -> float:
    """Runs warmup + measured queries under pgAudit and prints only P95 latency."""
    storage = PostgresStorage()
    try:
        _verify_pgaudit_enabled(storage)

        for _ in range(warmup):
            storage.execute_query(random.choice(PGAUDIT_QUERIES))

        latencies_ms: List[float] = []
        for _ in range(num_queries):
            sql = random.choice(PGAUDIT_QUERIES)
            t0 = time.perf_counter()
            storage.execute_query(sql)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        p95_ms = percentile_p95(latencies_ms)
        print(f"PostgreSQL + pgAudit P95 Latency ({num_queries} queries): {p95_ms:.2f} ms")
        return p95_ms
    finally:
        storage.close()


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    run_pgaudit_p95_benchmark(num_queries=count)

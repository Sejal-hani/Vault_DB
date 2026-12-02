"""
Raw PostgreSQL Baseline vs. VaultDB Middleware Overhead Benchmark

Measures throughput (QPS) and latency percentiles (P50, P95, P99) for:
1. Raw PostgreSQL execution (no security middleware or cryptographic audit)
2. Full VaultDB middleware execution (SQLParser, RBAC, RLS, masking, ledger commit)
"""

import logging
import random
import sys
import time
from pathlib import Path
from typing import Dict, List

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from src.vault_db.core.engine import VaultEngine
from src.vault_db.core.rbac import AccessDeniedError, QueryExecutionError
from src.vault_db.storage.postgres import PostgresStorage

logging.basicConfig(level=logging.WARNING)

BASELINE_QUERIES = [
    "SELECT id, account_number, name, balance FROM app_data.accounts;",
    "SELECT id, account_id, amount, merchant, status FROM app_data.transactions WHERE account_id = 1;",
    "SELECT name, balance FROM app_data.accounts;",
    "UPDATE app_data.transactions SET status = 'completed' WHERE id = 1;",
    "SELECT email, role FROM app_data.users;",
]

VAULTDB_WORKLOAD = [
    ("alice@bank.com", "SELECT * FROM app_data.accounts;"),
    ("alice@bank.com", "SELECT * FROM app_data.transactions WHERE account_id = 1;"),
    ("john@bank.com", "SELECT name, balance FROM app_data.accounts;"),
    ("john@bank.com", "UPDATE app_data.transactions SET status = 'pending' WHERE id = 1;"),
    ("admin@bank.com", "SELECT email, role FROM app_data.users;"),
    ("john@bank.com", "UPDATE app_data.accounts SET balance = 99999 WHERE id = 1;"),
    ("alice@bank.com", "INSERT INTO app_data.transactions (account_id, amount) VALUES (1, 500);"),
    ("admin@bank.com", "SELECT email, password_hash FROM app_data.users;"),
]


def _summarize_latencies(latencies_ms: List[float], duration_sec: float) -> Dict[str, float]:
    ordered = sorted(latencies_ms)
    n = len(ordered)
    return {
        "qps": n / duration_sec if duration_sec > 0 else 0.0,
        "p50_ms": ordered[min(n - 1, int(n * 0.50))],
        "p95_ms": ordered[min(n - 1, int(n * 0.95))],
        "p99_ms": ordered[min(n - 1, int(n * 0.99))],
        "duration_sec": duration_sec,
    }


def benchmark_raw_postgres(num_queries: int = 500, warmup: int = 25) -> Dict[str, float]:
    """Measures direct PostgreSQL query latency and throughput without middleware."""
    storage = PostgresStorage()
    try:
        for _ in range(warmup):
            storage.execute_query(random.choice(BASELINE_QUERIES))

        latencies_ms: List[float] = []
        t_start = time.perf_counter()
        for _ in range(num_queries):
            sql = random.choice(BASELINE_QUERIES)
            t0 = time.perf_counter()
            storage.execute_query(sql)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        duration = time.perf_counter() - t_start
        return _summarize_latencies(latencies_ms, duration)
    finally:
        storage.close()


def benchmark_vaultdb(num_queries: int = 1000, warmup: int = 25) -> Dict[str, float]:
    """Measures end-to-end VaultDB middleware latency, throughput, and policy counts."""
    engine = VaultEngine()
    try:
        for _ in range(warmup):
            user, sql = random.choice(VAULTDB_WORKLOAD)
            try:
                engine.execute(query=sql, app_user=user)
            except (AccessDeniedError, QueryExecutionError):
                pass

        latencies_ms: List[float] = []
        success_count = 0
        denied_count = 0

        t_start = time.perf_counter()
        for _ in range(num_queries):
            user, sql = random.choice(VAULTDB_WORKLOAD)
            t0 = time.perf_counter()
            try:
                engine.execute(query=sql, app_user=user)
                success_count += 1
            except AccessDeniedError:
                denied_count += 1
            except QueryExecutionError:
                pass
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        duration = time.perf_counter() - t_start
        metrics = _summarize_latencies(latencies_ms, duration)
        metrics["success_count"] = success_count
        metrics["denied_count"] = denied_count
        return metrics
    finally:
        engine.close()


def run_comparison(vaultdb_queries: int = 1000, baseline_queries: int = 500) -> None:
    raw = benchmark_raw_postgres(num_queries=baseline_queries)
    vdb = benchmark_vaultdb(num_queries=vaultdb_queries)

    p50_overhead = max(0.0, vdb["p50_ms"] - raw["p50_ms"])
    p95_overhead = max(0.0, vdb["p95_ms"] - raw["p95_ms"])

    print(f"Raw PostgreSQL ({baseline_queries} queries): "
          f"P50={raw['p50_ms']:.2f} ms | P95={raw['p95_ms']:.2f} ms | "
          f"P99={raw['p99_ms']:.2f} ms | {raw['qps']:.2f} QPS")
    print(f"VaultDB Middleware ({vaultdb_queries} queries): "
          f"P50={vdb['p50_ms']:.2f} ms | P95={vdb['p95_ms']:.2f} ms | "
          f"P99={vdb['p99_ms']:.2f} ms | {vdb['qps']:.2f} QPS "
          f"(SUCCESS={int(vdb['success_count'])}, DENIED={int(vdb['denied_count'])})")
    print(f"Middleware Overhead: P50=+{p50_overhead:.2f} ms | P95=+{p95_overhead:.2f} ms")


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    run_comparison(vaultdb_queries=count, baseline_queries=min(count, 500))

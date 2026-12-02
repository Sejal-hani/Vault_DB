# VaultDB High-Volume Benchmark & Architectural Evaluation

## 1. Original Submitted Benchmarks (Preserved Baseline Runs)

These two runs represent the original baseline measurements recorded prior to engine-level DB RLS and transactional dual-commit hardening:

### Run 1 (`2026-11-20` — Python 3.12.7, `immudb 1.5.0`):
* **Total Queries Executed**: 1,000 (`50.87 seconds`)
* **Sustained Throughput**: **19.70 queries/second**
* **Latency Percentiles**: **49.70 ms** P50, **145.80 ms** P95, **159.67 ms** P99
* **immudb Ledger Advancement**: `#72` → `#974` (`902` transactions committed, Root `4bb320154fdcd866...`)

### Run 2 Corrected (`2026-11-29` — Windows 10, Python 3.14.0, PostgreSQL 16.4, `immudb 1.9.5`):
* **Total Queries Executed**: 1,000 (`90.92 seconds`, `0` SQL errors)
* **Sustained Throughput**: **11.00 queries/second**
* **Latency Percentiles**: **83.28 ms** P50, **168.16 ms** P95, **187.52 ms** P99
* **Workload Breakdown**: 741 SUCCESS / 259 DENIED / 123 Sensitive flagged
* **immudb Ledger Advancement**: `#49` → `#1049` (`1,000` transactions committed, Root `6ce547db5346a594...`)

---

## 2. New Post-Hardening Benchmark Results (`2026-12-01`)

A fresh 1,000-query benchmark was executed after security hardening (enforcing strict per-query JWT verification, DB-backed RBAC policy lookup, PostgreSQL `FORCE ROW LEVEL SECURITY` with transaction-local `set_config` RLS context, and synchronous pre-commit `immudb` gRPC dual-writes before PostgreSQL `COMMIT`):

* **Total Queries Executed**: 1,000 (`1,000` classified, `0` SQL errors)
* **Total Execution Time**: `141.78 seconds`
* **Sustained Throughput**: **7.1 queries/second**
* **Latency Percentiles**: **120.35 ms** P50, **234.13 ms** P95, **415.27 ms** P99
* **Workload Breakdown**: 737 SUCCESS / 263 DENIED (100% blocked) / 238 Sensitive flagged
* **immudb Ledger Advancement**: `#18154` → `#19154` (`1,000` committed, Root `416463054a7cc1c315164900c8a0ab04e712f1df8a162b95a02a05af2d1a8499`, Proof Valid `True`)

### Why Did the New Results Change Like This?
Throughput shifted from `11.00–19.70 QPS` (`49.70–83.28 ms` P50) down to **`7.1 QPS` (`120.35 ms` P50, `234.13 ms` P95)** because every single query now executes per-query server-side token validation, PostgreSQL `role_permissions` checks, transactional `set_config` RLS enforcement at the database engine layer, and synchronous pre-commit `immudb` gRPC commits on a ledger that now exceeds **19,154+ transactions**—prioritizing strict fail-closed cryptographic durability over raw async speed.

---

## 3. Architectural Comparison: VaultDB vs. pgAudit

| Capability | PostgreSQL with pgAudit | VaultDB Security Middleware |
| :--- | :--- | :--- |
| **Architecture Layer** | Internal PostgreSQL executor C-hook (`ExecutorRun_hook`) | External Zero-Trust Security Proxy & Middleware |
| **Audit Log Destination** | Plaintext files (`syslog`, `csvlog`, `stderr`) | Synchronized Dual-Storage: PostgreSQL + immudb Merkle Tree |
| **Tamper Resistance** | ❌ **None** (Mutable by DBA/root) | ✅ **Mathematically Immutable** (Append-only Merkle tree with SHA-256 state roots) |
| **Cryptographic Inclusion Proofs** | ❌ **None** | ✅ **Yes** (`verifiedGet` cryptographic proofs) |
| **Client Identity Spoofing Protection** | ❌ **None** (Trusts pool session claims) | ✅ **Server-Derived Identity** (RFC 7519 JWT tokens & salted PBKDF2 hashes) |
| **In-Flight Dynamic PII Masking** | ❌ **None** (SSNs and secrets written in plaintext) | ✅ **Yes** (SSNs masked as `***-**-1234`; secrets stripped) |
| **Row-Level Security (Tenant Isolation)** | ❌ **Manual** | ✅ **Automatic** (Python RLS + PG `CREATE POLICY` + `FORCE RLS`) |
| **SQL Injection Firewall** | ❌ **None** (Logs post-execution) | ✅ **Pre-Execution Lexical Firewall** |
| **Compliance UI & Reports** | ❌ **None** | ✅ **Web Workstation & Certified PDF Exporter** |
| **Median Latency (P50)** | **~0.5 - 1.0 ms** (syllabus ref.) | **49.70 ms** (Run 1) / **83.28 ms** (Rerun) / **120.35 ms** (Post-hardening) |

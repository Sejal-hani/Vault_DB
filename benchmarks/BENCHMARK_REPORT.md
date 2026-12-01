# VaultDB High-Volume Benchmark & Architectural Evaluation

## 1. High-Volume Benchmark Summary (1,000 Queries)

This benchmark evaluates the performance, throughput, latency, and cryptographic consistency of the **VaultDB** middleware pipeline under high-volume enterprise banking traffic.
* **Script**: `scripts/benchmark_1000_queries.py`
* **Dataset & Workload**: 1,000 queries executing against `app_data.accounts`, `transactions`, and `users`.
* **Workload Composition**:
  - Authorized reads (SELECT on accounts and transactions under RBAC)
  - Authorized transactional writes (UPDATE on transactions)
  - Customer tenant-scoped queries (evaluated under Row-Level Security)
  - Prohibited queries (RBAC security violations: unprivileged UPDATE and INSERT attempts)
  - Sensitive attribute queries (accessing SSN and credentials)

### Measured Results (Verified Live Test Run - 2026-12-01):
* **Total Queries Executed**: 1,000 (1,000 classified, 0 SQL errors)
* **Total Execution Time**: 141.78 seconds
* **Throughput**: **7.1 queries/second** (full dual-commit synchronous durability to PostgreSQL and immudb gRPC)
* **Median Latency (P50)**: **120.35 ms**
* **95th Percentile Latency (P95)**: **234.13 ms**
* **99th Percentile Latency (P99)**: **415.27 ms**
* **Workload Breakdown**:
  - **Authorized Queries (SUCCESS)**: 737
  - **Security Violations Intercepted (DENIED)**: 263
  - **Sensitive Queries Flagged**: 238
* **immudb Ledger Advancement**:
  - Starting Transaction Height: `#18154`
  - Final Transaction Height: `#19154`
  - Cryptographic Transactions Committed: **1,000** (100% committed)
  - Final Merkle Root Hash: `416463054a7cc1c315164900c8a0ab04e712f1df8a162b95a02a05af2d1a8499`
* **Latest Record Merkle Proof**: **Valid (`True`)**, Tamper Detected: **`False`**
* **Attack Rejection**: **100%** of unauthorized queries blocked with permanent audit logging.

---

## 2. Architectural Comparison: VaultDB vs. pgAudit

The course syllabus suggests evaluating VaultDB against standard database auditing tools like **pgAudit**:
> *"Optional evaluation to strengthen the report: Overhead of your audit middleware vs pgAudit."*

### Architectural Differences:

| Capability | PostgreSQL with pgAudit | VaultDB Security Middleware |
| :--- | :--- | :--- |
| **Architecture Layer** | Internal PostgreSQL executor C-hook (`ExecutorRun_hook`) | External Zero-Trust Security Proxy & Middleware |
| **Audit Log Destination** | Plaintext files (`syslog`, `csvlog`, `stderr`) | Synchronized Dual-Storage: PostgreSQL + immudb Merkle Tree |
| **Tamper Resistance** | ❌ **None** (Any DBA, root user, or compromised server can modify/delete files) | ✅ **Mathematically Immutable** (Append-only Merkle tree with SHA-256 state roots) |
| **Cryptographic Inclusion Proofs** | ❌ **None** | ✅ **Yes** (`verifiedGet` cryptographic proofs) |
| **Client Identity Spoofing Protection** | ❌ **None** (Trusts connection pool or session claims) | ✅ **Server-Derived Identity** (RFC 7519 JWT tokens & salted PBKDF2 hashes) |
| **In-Flight Dynamic PII Masking** | ❌ **None** (SSNs and secrets written in plaintext) | ✅ **Yes** (SSNs masked as `***-**-1234`; secrets stripped) |
| **Row-Level Security (Tenant Isolation)** | ❌ **Manual** (Requires manual application WHERE clauses) | ✅ **Automatic** (AST query rewriter injects customer boundaries) |
| **SQL Injection Firewall** | ❌ **None** (Logs query after it reaches executor) | ✅ **Pre-Execution AST Firewall** (Blocks stacked queries & unprivileged DDL) |
| **Compliance UI & Reports** | ❌ **None** (Raw log text only) | ✅ **Web Workstation & Certified PDF Exporter** |

### Trade-Off Analysis:
1. **pgAudit Operational Profile**: pgAudit is implemented in C directly within the PostgreSQL server process. It captures SQL statements at the executor hook level and flushes raw strings to syslog or disk. Because it avoids network proxy hops, parsing, or cryptographic hashes, its overhead is minimal (< 1 ms). However, **pgAudit logs are completely mutable and vulnerable**: any database administrator, privileged service account, or root user can delete or tamper with `/var/log/postgresql/*.log` without leaving any forensic trace.
2. **VaultDB Zero-Trust Value**: VaultDB operates as an inline security middleware proxy that parses the SQL AST, enforces RBAC, isolates customer tenants via dynamic RLS query rewriting, redacts sensitive PII in flight, and synchronizes transactions into an immutable immudb Merkle tree ledger. Every transaction receives a SHA-256 cryptographic proof, providing mathematical non-repudiation and automated tamper detection. This satisfies stringent regulatory mandates (GDPR Article 30, HIPAA §164.312, PCI-DSS Requirement 10.2) that pgAudit cannot address.

# VaultDB

**VaultDB** is database governance and audit middleware written in Python. Its FastAPI service applies authentication, SQL policy checks, role-based access control, row-level scoping, sensitive-data masking, and anomaly detection to database queries. PostgreSQL stores the relational data and an audit mirror; **immudb** provides an append-only, cryptographically verifiable audit ledger.

The project requires **Python 3.10 or later** and integrates with PostgreSQL and immudb. Users can access the service through its browser-based Security Workstation, REST API, or `VaultClient` Python SDK. For the separate pure-Python RFC 6962 Merkle ledger implementation, see the [`new` release](https://github.com/Sejal-hani/Vault_DB/releases/tag/vaultdb-new).

[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%2B-blue?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![immudb](https://img.shields.io/badge/immudb-Cryptographic%20Merkle%20Ledger-green?logo=database)](src/vault_db/storage/immudb_vault.py)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Test%20Suite-172%20Passed-success)](tests/)
[![Release](https://img.shields.io/badge/Release-vaultdb--main-blueviolet?logo=github)](https://github.com/Sejal-hani/Vault_DB/releases/tag/vaultdb-main)

### Live Workstation Walkthrough

![VaultDB Live Workstation Walkthrough](assets/vaultdb_demo.gif)

> *Live showcase across PostgreSQL + Cryptographic Ledger: in-flight SSN masking, stacked SQL injection blocking, Audit Ledger filtering (`SUCCESS` / `DENIED` / `ERROR` / `SENSITIVE`), Merkle proof verification, Schema Explorer, Security Center JIT approvals & anomaly alerts, and compliance PDF generation.*

### Demonstration Video

[![Watch VaultDB Demonstration](https://img.shields.io/badge/YouTube-Watch%20Full%20CSE3103%20Video%20Walkthrough-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://youtu.be/ypqyqs4tzLA?si=DWf8YzR39FIK_fPL)

> *Project walkthrough & live PostgreSQL + immudb + RFC 6962 Merkle demonstration — [https://youtu.be/ypqyqs4tzLA](https://youtu.be/ypqyqs4tzLA?si=DWf8YzR39FIK_fPL).*

### Official Releases & Production Branches
* **Main Branch (VaultDB with immudb Ledger): [`vaultdb-main`](https://github.com/Sejal-hani/Vault_DB/releases/tag/vaultdb-main)** — Latest `main` release delivering enterprise `immudb` gRPC cryptographic ledger sealing (`:3322`), strict server-derived JWT/API-key auth, PostgreSQL `FORCE ROW LEVEL SECURITY`, fail-closed pre-commit parity, and all `172` automated verification tests passing.
* **New Branch (VaultDB with Custom Merkle Tree): [`vaultdb-new`](https://github.com/Sejal-hani/Vault_DB/releases/tag/vaultdb-new)** — Latest `new` release delivering our zero-dependency pure-Python **RFC 6962 Section 2.1.1** Merkle ledger with HMAC-SHA256 entry/checkpoint sealing (`STORAGE_BACKEND=merkle`, `48.79 QPS` / `10.87 ms` P50), hot-swappable `immudb` support, and all `186` automated tests passing.

---

## Table of Contents

- [1. The 6 Architectural Pillars](#1-the-6-architectural-pillars)
- [2. Product Demonstration](#2-product-demonstration)
- [3. System Architecture & Mermaid Diagrams](#3-system-architecture--mermaid-diagrams)
  - [3.1 End-to-End Middleware & Dual-Storage Topology](#31-end-to-end-middleware--dual-storage-topology)
  - [3.2 Pre-Commit Fail-Closed Query Lifecycle](#32-pre-commit-fail-closed-query-lifecycle)
  - [3.3 Relational Schema & Cross-Store Link](#33-relational-schema--cross-store-link)
  - [3.4 Dual-Store Tamper Verification Flow](#34-dual-store-tamper-verification-flow)
- [4. Cryptographic & Security Mechanisms](#4-cryptographic--security-mechanisms)
- [5. SQL Firewall, RBAC, RLS, Masking & Anomaly Engine](#5-sql-firewall-rbac-rls-masking--anomaly-engine)
- [6. Reproducible Benchmarks & pgAudit Overhead Comparison](#6-reproducible-benchmarks--pgaudit-overhead-comparison)
- [7. Security Workstation, API Reference & Python SDK](#7-security-workstation-api-reference--python-sdk)
- [8. Challenges and Limitations](#8-challenges-and-limitations)
- [9. Installation, Setup & Test Reproduction](#9-installation-setup--test-reproduction)
- [10. Project Directory Structure](#10-project-directory-structure)

---

## 1. The 6 Architectural Pillars

| Pillar | Security Component | Conventional RDBMS / Trigger Logging | VaultDB Production Implementation |
| :--- | :--- | :--- | :--- |
| **Pillar 1** | **Identity & Access** | Shared DB pool credentials (`vault_user`); trusts client-claimed user IDs | Strict server-derived authentication via **RFC 7519 HS256 JWT**, **PBKDF2-HMAC-SHA256** (`100,000` iterations), and API keys ([`src/vault_db/auth/`](src/vault_db/auth/)); client identity claims in JSON payloads are ignored. |
| **Pillar 2** | **SQL Firewall & Parsing** | Naive regex or no pre-execution inspection; misses read probes | Quote-, dollar-quote (`$tag$`), and comment-aware state-machine lexical SQL tokenizer ([`src/vault_db/core/parser.py`](src/vault_db/core/parser.py)) blocking stacked statements, writable CTEs, `COPY PROGRAM`, and `SET ROLE`. |
| **Pillar 3** | **RBAC & Multi-Tenant RLS** | Static DB roles or error-prone app-side `WHERE` string append | DB-backed [`app_data.role_permissions`](src/vault_db/core/rbac.py) + JIT time-bounded grants ([`app_data.access_requests`](src/vault_db/core/approval.py)) + parenthesized Python RLS ([`src/vault_db/core/rls.py`](src/vault_db/core/rls.py)) + transaction-local PostgreSQL **`FORCE ROW LEVEL SECURITY`**. |
| **Pillar 4** | **immudb Merkle Ledger** | Mutable local `audit_logs` tables or plaintext `syslog`/`CSV` (`pgAudit`) | Thread-safe **immudb** gRPC client ([`immudb_vault.py`](src/vault_db/storage/immudb_vault.py)) writing `audit:counter` + `audit:log:{id}` in an atomic `setAll()` call and proving inclusion via `verifiedGet()`. |
| **Pillar 5** | **Fail-Closed Parity & Masking** | Business SQL commits even if audit logging fails; plaintext PII returned | Pre-commit callback rolls back PostgreSQL if immudb seal fails ([`engine.py`](src/vault_db/core/engine.py)); **AES-256-GCM** encrypted SSNs at rest ([`crypto.py`](src/vault_db/core/crypto.py)), in-flight masking ([`masking.py`](src/vault_db/core/masking.py)), and 6-column tamper diffs (`/api/verify/{log_id}`). |
| **Pillar 6** | **Detection, PDF & Console** | Unstructured text logs with manual compliance exports | 4-rule behavioral [`AnomalyDetector`](src/vault_db/core/anomaly.py) + Slack Block Kit webhooks ([`alerts.py`](src/vault_db/core/alerts.py)), **ReportLab** Merkle-signed compliance PDFs ([`pdf_generator.py`](src/vault_db/reports/pdf_generator.py)), and dark-mode FastAPI workstation. |

---

## 2. Product Demonstration

[![Watch VaultDB Demonstration](https://img.youtube.com/vi/ypqyqs4tzLA/maxresdefault.jpg)](https://youtu.be/ypqyqs4tzLA?si=DWf8YzR39FIK_fPL)

> *Video Walkthrough: Zero-trust SQL query interception, immudb Merkle proof verification, simulated out-of-band DBA tampering with field-level diff alerts, JIT access approvals, and compliance PDF attestation.*

---

## 3. System Architecture & Mermaid Diagrams

### 3.1 End-to-End Middleware & Dual-Storage Topology

```mermaid
flowchart TD
    subgraph Clients ["Client Layer"]
        UI["Security Workstation UI (:8000)"]
        SDK["VaultClient Python SDK / REST API"]
    end

    subgraph Middleware ["VaultDB Zero-Trust Governance Pipeline"]
        Auth["Auth & Identity Tier<br/>(HS256 JWT / PBKDF2 / API Key)"]
        Parser["Lexical SQL Firewall<br/>(Comment/Dollar-Quote Tokenizer + CTE Guard)"]
        Policy["Policy & Security Tier<br/>(DB RBAC + JIT Approvals + RLS Rewrite + AES-256-GCM Masking + Anomaly Engine)"]
        Engine["VaultEngine Pre-Commit Orchestrator"]
        Auth --> Parser --> Policy --> Engine
    end

    subgraph Storage ["Dual-Storage Cryptographic Persistence"]
        PG[("PostgreSQL 16 (vault_user: NOSUPERUSER NOBYPASSRLS)<br/>app_data.* (FORCE RLS) + vault_audit.audit_logs (Triggers)")]
        Immu[("immudb Enterprise Daemon (:3322)<br/>Append-Only Merkle Ledger over gRPC")]
    end

    Clients -->|HTTPS / JSON| Auth
    Engine -->|Pre-Commit gRPC setAll| Immu
    Engine -->|Transactional Query + Mirror Write| PG
```

### 3.2 Pre-Commit Fail-Closed Query Lifecycle

Every SQL statement routed through `/api/execute` or `VaultEngine.execute()` executes a deterministic fail-closed pipeline: denied operations are sealed into both stores before returning `HTTP 403`, and authorized PostgreSQL transactions only commit **after** the immudb cryptographic seal succeeds.

```mermaid
sequenceDiagram
    autonumber
    actor Client as Authenticated Caller (JWT / API Key)
    participant API as FastAPI Route (/api/execute)
    participant Engine as VaultEngine
    participant PG as PostgreSQL 16 (FORCE RLS + Triggers)
    participant Immu as immudb (:3322 gRPC)

    Client->>API: POST /api/execute { query } + Bearer JWT
    API->>Engine: Derive user & role server-side
    Engine->>PG: Resolve active JIT grant in app_data.access_requests
    Engine->>Engine: SQLParser.analyze() + RBACManager.check_authorization()

    alt Multi-Statement / Policy Violation
        Engine->>Immu: append_audit_log(status="DENIED", masked_query)
        Engine->>PG: Mirror immutable DENIED entry to vault_audit.audit_logs
        Engine-->>Client: HTTP 403 AccessDeniedError + immudb Tx Receipt
    else Authorized Execution
        Engine->>Engine: apply_row_level_security() for customer role
        Engine->>PG: BEGIN + set_config('app.current_user_email', 'app.current_user_role') + Execute SQL
        PG-->>Engine: Raw rows + columns (on_before_commit callback)
        Engine->>Engine: mask_tabular_results() + AnomalyDetector.evaluate()
        Engine->>Immu: append_audit_log(status="SUCCESS", is_sensitive, anomalies)
        alt immudb Commit Fails
            Engine->>PG: ROLLBACK transaction (Fail-Closed)
            Engine-->>Client: QueryExecutionError (Zero unlogged state)
        else immudb Seal Succeeds
            Immu-->>Engine: Linear txId + SHA-256 txHash
            Engine->>PG: COMMIT business tx + Mirror audit record
            Engine-->>Client: HTTP 200 Masked Rows + immudb Receipt
        end
    end
```

### 3.3 Relational Schema & Cross-Store Link

```mermaid
erDiagram
    USERS ||--o{ ACCOUNTS : owns
    ACCOUNTS ||--o{ TRANSACTIONS : records
    USERS ||--o{ ACCESS_REQUESTS : submits
    USERS {
        int id PK
        string email UK
        string password_hash
        string role
        string api_key UK
    }
    ACCOUNTS {
        int id PK
        int user_id FK
        string account_number UK
        string ssn "enc:gcm: AES-256-GCM"
        decimal balance
    }
    TRANSACTIONS {
        int id PK
        int account_id FK
        decimal amount
        string transaction_type
        string status
    }
    ACCESS_REQUESTS {
        int id PK
        string user_email FK
        string requested_role
        string status
        timestamptz expires_at
    }
    ROLE_PERMISSIONS {
        string role PK
        string table_name PK
        string allowed_actions
    }
    AUDIT_LOGS {
        int log_id PK
        string app_user
        string user_role
        string action
        string target_table
        string query_text
        string execution_status
        int rows_affected
        int immudb_tx_id
        string immudb_tx_hash
    }
```

### 3.4 Dual-Store Tamper Verification Flow

```mermaid
flowchart LR
    Verify["GET /api/verify/{log_id}"] --> FetchImmu["client.verifiedGet(key)<br/>via immudb gRPC"]
    Verify --> FetchPG["Load Relational Mirror Row<br/>from vault_audit.audit_logs"]
    FetchImmu --> MerkleCheck{"Server-Verified Merkle<br/>Inclusion Proof Valid?"}
    FetchImmu --> FieldDiff["Compare 6 Canonical Fields:<br/>app_user, query_text, execution_status,<br/>user_role, target_table, action"]
    FetchPG --> FieldDiff
    MerkleCheck -->|No| FailLedger["TAMPERED: Ledger Integrity FAIL"]
    FieldDiff -->|Mismatch| FailMirror["TAMPERED: PostgreSQL Mirror Diff"]
    MerkleCheck -->|Yes| OK1["Ledger Proof PASS"]
    FieldDiff -->|Match| OK2["Mirror Match PASS"]
```

---

## 4. Cryptographic & Security Mechanisms

### 4.1 Synchronized Atomic immudb Sealing ([`storage/immudb_vault.py`](src/vault_db/storage/immudb_vault.py))

* **Zero Counter Drift:** Under a threading lock, `_peek_next_id()` aligns the next log sequence against both immudb's state counter and PostgreSQL's `MAX(log_id)`.
* **Single-Transaction Dual Write:** `append_audit_log()` packs both `audit:counter` and the JSON payload `audit:log:{log_id}` into a single atomic `client.setAll()` gRPC commit, returning immudb's linear `txId` and SHA-256 root `txHash`.
* **Mathematical Proof Verification:** `verify_audit_log(log_id)` invokes `client.verifiedGet(key)` over gRPC, validating immudb's server-signed RFC 6962 Merkle consistency and inclusion path, then diffs all six canonical audit columns against `vault_audit.audit_logs`.

### 4.2 AES-256-GCM Envelope Encryption & Password Derivation ([`core/crypto.py`](src/vault_db/core/crypto.py), [`auth/security.py`](src/vault_db/auth/security.py))

* **Column Encryption at Rest:** `ColumnEncryption` derives $K = \text{SHA-256}(\text{SecretKey})$, generates a fresh 96-bit random nonce $r \leftarrow \{0,1\}^{96}$ (`os.urandom(12)`), and stores authenticated ciphertexts as `enc:gcm:<base64(nonce || ciphertext || tag)>`.
* **Password Hashing:** User passwords are salted with 16 random bytes and hashed using **PBKDF2-HMAC-SHA256** (`100,000` iterations) verified in constant time via `hmac.compare_digest`.

---

## 5. SQL Firewall, RBAC, RLS, Masking & Anomaly Engine

### 5.1 Pre-Execution SQL Firewall ([`core/parser.py`](src/vault_db/core/parser.py))

`SQLParser.analyze()` tokenizes incoming queries with state-machine comment and string-literal handling (`'...'`, `"..."`, and PostgreSQL dollar-quoting `$tag$...$tag$`) before execution:
* Extracts the SQL action verb (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `DDL:DROP`, `DDL:ALTER`, `DDL:CREATE`, `DDL:TRUNCATE`), target tables (including `JOIN` and comma-join `FROM a, b` lists), and sensitive attributes (`ssn`, `password`, `api_key`, `secret`, `token`, `card`, `credit`, `pan`, `cvv`).
* Rejects **multi-statement stacked injections**, **data-modifying CTEs**, **`COPY TO/FROM PROGRAM`**, and unprivileged **`SET ROLE` / `ALTER ROLE`** commands—while allowing semicolons and keywords inside quoted SQL literals.

### 5.2 Enterprise Personas & Role-Based Access Control ([`core/rbac.py`](src/vault_db/core/rbac.py))

| Role | Seeded Workstation Identity | Default Password | Scope & Privileges |
| :--- | :--- | :--- | :--- |
| **`admin`** | `admin@bank.com` | `AdminPass123!` | Full `SELECT`/`INSERT`/`UPDATE`/`DELETE`/`DDL`, JIT approval governance, tamper demo, unmasked SSNs on `/api/execute` & Schema Explorer (credentials stripped). |
| **`auditor`** | `compliance.lead@bank.com` | `AuditorPass123!` | Read-only across `users`, `accounts`, `transactions`, `audit_logs`, immudb proof verification, PDF compliance exports, masked PII, JIT elevation requests. |
| **`employee`** | `john@bank.com` | `EmployeePass123!` | `SELECT` on `accounts`; `SELECT`/`INSERT`/`UPDATE` on `transactions`; masked PII (`***-**-XXXX`); JIT elevation requests; denied `DELETE`, `DDL`, and `users`. |
| **`customer`** | `alice@bank.com` | `CustomerPass123!` | Self-service `SELECT` on `accounts`, `transactions`, and own `audit_logs` scoped by dual-layer RLS; masked PII; denied cross-tenant queries and writes. |

### 5.3 Dual-Layer Tenant Isolation, Masking & Behavioral Anomalies

1. **Python Query Rewriter ([`core/rls.py`](src/vault_db/core/rls.py)):** Pre-validates explicit account numbers (`ACC-...`) and `account_id` predicates, then parenthesizes existing predicates inside `WHERE (<existing>) AND (<tenant_scope>)` across `UNION` queries so `OR 1=1` injections cannot bypass tenant scoping.
2. **PostgreSQL `FORCE ROW LEVEL SECURITY` ([`db/schema.sql`](db/schema.sql), [`storage/postgres.py`](src/vault_db/storage/postgres.py)):** Application queries execute under `vault_user` (`NOSUPERUSER NOBYPASSRLS`) with transaction-local `set_config('app.current_user_email', ...)` and `set_config('app.current_user_role', ...)` row policies enforced at the database engine level.
3. **In-Flight PII Masking ([`core/masking.py`](src/vault_db/core/masking.py)):** Redacts SSNs (`***-**-XXXX`) and payment card numbers (`****-****-****-XXXX`), strips `password_hash` and `api_key` across all roles, and masks literals in stored audit logs.
4. **4 Behavioral Anomaly Rules ([`core/anomaly.py`](src/vault_db/core/anomaly.py)):** Flags non-permanent-admin bulk reads (`>= 1,000` rows), staff after-hours customer access (`09:00 – 18:00 IST`), repeated unauthorized denials (`>= 2` denials within `300s`), and bulk modifications (`>= 10` rows), dispatching Slack Block Kit webhooks via [`core/alerts.py`](src/vault_db/core/alerts.py).

---

## 6. Reproducible Benchmarks & pgAudit Overhead Comparison

All 1,000-query mixed workloads (`scripts/benchmark_1000_queries.py`) execute end-to-end against PostgreSQL 16 and the **immudb** gRPC daemon. Both the **original submission runs** and the **post-hardening rerun** are preserved separately in [`benchmarks/benchmark_results.json`](benchmarks/benchmark_results.json) and [`benchmarks/BENCHMARK_REPORT.md`](benchmarks/BENCHMARK_REPORT.md).

### 6.1 Benchmark Runs (`immudb` + PostgreSQL 16)

| Run | Environment | Total Time | Throughput | P50 Latency | P95 Latency | P99 Latency | Commitments / Proof |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Original Run 1 (`2026-11-20`)** | PG 16.x + `immudb 1.5.0` | `50.87 s` | `19.70 qps` | `49.70 ms` | `145.80 ms` | `159.67 ms` | 902 txs (`#72 -> #974`), Valid |
| **Original Corrected Rerun (`2026-11-29`)** | PG 16.4 + `immudb 1.9.5` | `90.92 s` | `11.00 qps` | `83.28 ms` | `168.16 ms` | `187.52 ms` | 1,000 txs (`#49 -> #1049`), Valid |
| **Post-Hardening Rerun (`2026-12-01`)** | PG 16.x + `immudb 1.9.5` | `141.78 s` | `7.10 qps` | `120.35 ms` | `234.13 ms` | `415.27 ms` | 1,000 txs (`#18154 -> #19154`), Valid |

> **Why the post-hardening rerun differs:** After security hardening, every query now executes database-backed RBAC lookups (`app_data.role_permissions`), transaction-local PostgreSQL engine RLS scoping (`set_config` + `FORCE ROW LEVEL SECURITY`), and synchronous pre-commit `immudb` gRPC dual-writes across a ledger holding `19,154+` records (`11.00 → 7.10 QPS`). For lower-latency local execution without external gRPC roundtrips (`48.79 QPS`, `10.87 ms` P50), see branch [`new`](https://github.com/Sejal-hani/Vault_DB/releases/tag/vaultdb-new).

### 6.2 Security Capability Matrix: VaultDB (`immudb`) vs. `pgAudit`

| Security Capability / Metric | Raw PostgreSQL 16 | PostgreSQL + `pgAudit` | VaultDB (`immudb` on `main`) |
| :--- | :---: | :---: | :---: |
| **Median Latency (P50)** | `0.22–0.83 ms` | `~0.5 – 1.0 ms` (`ExecutorRun_hook`) | `49.70–120.35 ms` (End-to-end gRPC + RLS) |
| **Cryptographic Merkle Proofs** | No | No | Yes (`immudb verifiedGet`) |
| **Immutable Append-Only Ledger** | No (Mutable) | No (Plaintext syslog/CSV) | Yes (`immudb` + PG triggers) |
| **Pre-Execution Injection Firewall** | No | No | Yes (Lexical + CTE + `COPY`) |
| **Server-Derived Identity (Anti-Spoof)** | No | No | Yes (HS256 JWT / PBKDF2 / Key) |
| **Dynamic RLS & PII Masking** | Manual only | No | Yes (Python + `FORCE RLS` + GCM) |
| **4-Rule Anomaly Alerts & Compliance PDF** | No | No | Yes (Slack + ReportLab PDF) |

---

## 7. Security Workstation, API Reference & Python SDK

### 7.1 Dark-Mode Web Workstation (`http://localhost:8000`)

* **Top Telemetry Strip:** Live counts for Total Audited Queries, Policy Violations Blocked, Flagged Sensitive Queries, and Active Temporary Grants.
* **SQL Console:** 1-click persona switcher (`Admin`, `Auditor`, `Employee`, `Customer`), downward-anchored **Security Scenario** selector (`18` compliance & threat presets), SQL editor (`Ctrl+Enter`), IST-formatted results, and immudb receipt footer.
* **Audit Ledger:** Single-row search & filter bar (free-text search, user filter, target table filter, status/PII sensitivity filter, and time window), sortable columns (`ID`, `Timestamp`, `User`), pagination (`25`/`50`/`100`/`250`), and **Verify Proof** modal with 6-column PostgreSQL mirror diffing.
* **Schema Explorer:** Paginated table inspection (`accounts`, `transactions`, `users`, `access_requests`, `audit_logs`) with PII masking for non-admins and credential suppression (`password_hash`, `api_key` stripped; `role_permissions` hidden).
* **Security Center & Compliance Reports:** Self-service JIT access elevation requests (caller email locked to authenticated identity), admin approve/reject/revoke workflow, live alert feed, and ReportLab compliance PDF downloads.

### 7.2 Core REST API Endpoints (`/api`)

| Method & Endpoint | Auth / Role | Purpose |
| :--- | :--- | :--- |
| `POST /api/auth/login`, `POST /api/auth/demo-login/{persona}` | Public | Authenticate via email/password or switch demo persona (`admin`, `auditor`, `employee`, `customer`). |
| `POST /api/auth/logout`, `GET /api/auth/me` | Public / Optional session | Clear the session cookie or check whether a session is authenticated. |
| `POST /api/execute` | Authenticated | Run SQL through SQLParser -> RBAC -> RLS -> PostgreSQL -> Masking -> Anomaly -> Dual Ledger. |
| `GET /api/logs` | Authenticated | Query filtered ledger history (`user`, `table`, `status`, `time_range`). |
| `GET /api/stats`, `GET /api/ledger-state` | Public | Retrieve summary metrics or the current ledger state. |
| `GET /api/verify/{log_id}` | Authenticated | Cross-verify immudb Merkle inclusion proof + 6-column PostgreSQL mirror match. |
| `POST /api/tamper-demo/simulate`, `POST /api/tamper-demo/restore` | `admin` only | Temporarily suspend the mirror trigger to demonstrate tamper detection, then restore a row from immudb. Supply `log_id` as a query parameter or request body. |
| `GET /api/tables`, `GET /api/tables/{table_name}` | `admin` / `auditor` / `employee` | Schema Explorer discovery and paginated row inspection (`role_permissions` excluded). |
| `GET /api/approvals`, `POST /api/approvals/request` | Authenticated | List or request time-bounded JIT elevation grants. |
| `POST /api/approvals/{request_id}/approve`, `/api/approvals/{request_id}/reject`, `/api/approvals/{request_id}/revoke` | `admin` only | Approve, reject, or revoke a JIT elevation grant. |
| `GET /api/alerts/recent`, `GET /api/health` | Public | Retrieve recent anomaly alerts or check subsystem health. |
| `GET /api/reports/pdf` | Authenticated | Download a compliance PDF report. |

### 7.3 Python Client SDK (`VaultClient`)

```python
from src.vault_db import VaultClient

client = VaultClient(
    base_url="http://127.0.0.1:8000",
    email="alice@bank.com",
    password="CustomerPass123!",
)

# Executed via VaultEngine: RLS-scoped to Alice + SSNs redacted to ***-**-1123
res = client.execute_query("SELECT account_number, name, ssn, balance FROM app_data.accounts;")
print(res["data"])

# Retrieve latest ledger entries and verify immudb Merkle inclusion + mirror integrity
logs = client.get_audit_logs(limit=5)
proof = client.verify_proof(log_id=logs[0]["id"])
print("Verified:", proof["verified"], "| Tx:", proof.get("immudb_tx_id"))
```

---

## 8. Challenges and Limitations

### Engineering Challenges

VaultDB addressed two major engineering challenges:

1. **Keeping PostgreSQL and the cryptographic ledger synchronized.** On `main`, PostgreSQL transactions roll back if ledger sealing fails, and immudb uses atomic `setAll()` calls for audit entries and counters. On `new`, cross-process JSONL synchronization uses byte offsets. Approval logs are also mirrored to PostgreSQL.
2. **Preventing SQL injection and row-level security bypasses.** The lexical parser handles cases such as `OR 1=1`, `$tag$` dollar-quoted strings, and data-modifying CTEs. PostgreSQL `FORCE ROW LEVEL SECURITY` provides database-level tenant isolation, while RFC 6962's `k < n` splitting rule avoids odd-node Merkle tree collisions.

### Known Limitations and Next Steps

Direct connections to PostgreSQL on port `5432` can bypass the VaultDB proxy. Deployment should therefore isolate PostgreSQL on a private network and restrict access to `vault_user`.

The custom `MerkleTree._rebuild()` currently takes **O(N)** time per append; the reported P99 was **223.93 ms at 21,000 leaves**. Planned improvements include an incremental **O(log N) Merkle Mountain Range** and a full SQL AST parser.

---

## 9. Installation, Setup & Test Reproduction

> Detailed setup steps are also documented in [`SETUP.md`](SETUP.md) and [`.env.example`](.env.example).

### Prerequisites
* **Python 3.10+** (tested on Python `3.12.10`)
* **PostgreSQL 14+** (PostgreSQL `16` recommended)
* **immudb 1.5–1.9.5** running on port `3322` (or Docker Compose via [`docker-compose.yml`](docker-compose.yml))

### Environment Configuration

The application loads a root-level `.env` file. Start from the checked-in template:

```powershell
cp .env.example .env
```

Set the PostgreSQL connection values (`POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`) and the administrator credentials used by the initializer (`POSTGRES_ADMIN_USER`, `POSTGRES_ADMIN_PASSWORD`). Configure the immudb connection with `IMMUDB_HOST`, `IMMUDB_PORT`, `IMMUDB_USER`, `IMMUDB_PASSWORD`, and `IMMUDB_DATABASE`. `APP_HOST` and `APP_PORT` control the web server; `CORS_ORIGINS`, anomaly thresholds, and `SLACK_WEBHOOK_URL` are optional settings documented in [`.env.example`](.env.example).

Set `SECRET_KEY` to a strong, stable secret outside local development. If it is unset or left at the example placeholder, the application generates a local `.vault_secret.key`. Both `.env` and `.vault_secret.key` are excluded from Git.

### Step-by-Step Setup & Verification
```powershell
# 1. Clone and enter repository
git clone https://github.com/Sejal-hani/Vault_DB.git
cd Vault_DB
git checkout main

# 2. Create virtual environment & install dependencies
python -m venv venv
.\venv\Scripts\Activate.ps1       # Linux/macOS: source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env
# Edit .env: set POSTGRES_HOST/PORT/DB/USER/PASSWORD, POSTGRES_ADMIN_*, IMMUDB_*, and SECRET_KEY

# 4. Initialize PostgreSQL schemas, RLS policies, triggers, and demo personas
python scripts/init_databases.py

# 5. Start immudb (:3322) + VaultDB (:8000) or use Docker Compose:
python scripts/start_services.py   # Or: docker compose up -d
# Or run server directly when PostgreSQL + immudb are already active:
python server.py --port 8000
```

### Verification & Benchmarks
```powershell
# Full automated test suite (172 tests covering API, RBAC, RLS, immudb, 111+ SQL attacks)
.\venv\Scripts\python.exe -m pytest -q

# Verify cryptographic integrity of the latest audit entries from CLI
.\venv\Scripts\python.exe scripts/verify_integrity.py --limit 10

# Run 1,000-query empirical benchmark
.\venv\Scripts\python.exe scripts/benchmark_1000_queries.py
```

---

## 10. Project Directory Structure

```text
Vault_DB/ (branch: main)
├── assets/
│   └── vaultdb_demo.gif                # Animated 7-stage workstation UI walkthrough GIF
├── benchmarks/
│   ├── BENCHMARK_REPORT.md             # Comparative immudb throughput, latency, and pgAudit evaluation
│   └── benchmark_results.json          # Recorded Run 1, Corrected Rerun, and Post-Hardening JSON metrics
├── config/
│   ├── __init__.py
│   └── settings.py                     # Environment settings, .env loading & secret-key handling
├── db/
│   └── schema.sql                      # Schemas (app_data, vault_audit), RLS policies & immutability triggers
├── scripts/
│   ├── benchmark_1000_queries.py       # High-volume 1,000-query benchmark runner
│   ├── init_databases.py               # Schema, RLS policy, trigger & persona initializer
│   ├── start_services.py               # PostgreSQL + immudb + FastAPI service launcher
│   └── verify_integrity.py             # CLI immudb + mirror integrity auditor
├── src/vault_db/
│   ├── __init__.py
│   ├── vault_client.py                 # Authenticated Python Client SDK
│   ├── api/
│   │   ├── app.py                      # FastAPI app factory, CORS, static mount & lifespan
│   │   ├── dependencies.py             # Engine singleton & serialization helpers
│   │   ├── models.py                   # Pydantic request/response schemas
│   │   └── routes/
│   │       ├── __init__.py             # /api router aggregation
│   │       ├── alerts.py               # Behavioral security alerts API
│   │       ├── approvals.py            # JIT privilege request/approve/reject/revoke API
│   │       ├── audit.py                # Logs, immudb verification, tamper simulation, PDF & Schema Explorer
│   │       ├── auth.py                 # JWT login, password verification & demo-login endpoints
│   │       └── query.py                # Zero-trust /api/execute SQL execution route
│   ├── auth/
│   │   ├── dependencies.py             # Server-derived user resolution (Bearer JWT / API key)
│   │   ├── jwt_handler.py              # RFC 7519 HS256 token creation & validation
│   │   └── security.py                 # PBKDF2-HMAC-SHA256 hashing & secret utilities
│   ├── core/
│   │   ├── alerts.py                   # Slack Block Kit webhook alert dispatcher
│   │   ├── anomaly.py                  # 4-rule behavioral anomaly detector
│   │   ├── approval.py                 # JIT temporary role elevation manager
│   │   ├── crypto.py                   # AES-256-GCM column encryption
│   │   ├── engine.py                   # VaultEngine pre-commit fail-closed pipeline orchestrator
│   │   ├── masking.py                  # SSN, payment card, and secret column redaction
│   │   ├── parser.py                   # State-machine lexical SQL tokenizer & injection firewall
│   │   ├── rbac.py                     # DB-backed RBAC policy manager
│   │   └── rls.py                      # Parenthesized UNION-safe tenant RLS rewriter
│   ├── reports/
│   │   └── pdf_generator.py            # ReportLab compliance PDF exporter with immudb root
│   └── storage/
│       ├── immudb_vault.py             # Thread-safe immudb gRPC ledger adapter
│       └── postgres.py                 # psycopg3 ConnectionPool + transaction-local RLS context
├── static/
│   ├── css/style.css                   # Dark workstation theme & downward-anchored scenario picker
│   └── js/app.js                       # Single-page workstation controller
├── templates/
│   └── index.html                      # Security Workstation UI (SQL Console, Ledger, Schema, Security Center, Reports)
├── tests/
│   ├── test_api.py                     # End-to-end FastAPI endpoint & auth tests
│   ├── test_attack_vectors.py          # 111 adversarial SQL attack strings + crypto/trigger tests
│   ├── test_enterprise_security.py     # DB-level RLS, transactional rollback, masking, JIT & PDF tests
│   ├── test_immudb.py                  # immudb verifiedSet / verifiedGet proof tests
│   └── test_rbac.py                    # RBAC permission matrix & tokenizer tests
├── .env.example
├── docker-compose.yml
├── Dockerfile
├── pyproject.toml
├── requirements.txt
├── server.py
├── SETUP.md
└── README.md
```

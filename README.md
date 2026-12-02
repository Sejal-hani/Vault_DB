# VaultDB: Zero-Trust SQL Governance Proxy, Native RFC 6962 Merkle Engine, and Tamper-Evident PostgreSQL Audit Platform

**VaultDB** is an enterprise zero-trust database security middleware and cryptographic audit system engineered in **Python 3.12** and **FastAPI** in front of **PostgreSQL 16**. Rather than treating database logging as a passive, mutable side effect inside the relational trust boundary, VaultDB intercepts every SQL query pre-execution, derives human caller identity server-side via RFC 7519 HS256 JWTs and API keys, enforces database-backed RBAC with Just-in-Time (JIT) time-bounded elevation, applies dual-layer Row-Level Security (Python query rewriting plus PostgreSQL `FORCE ROW LEVEL SECURITY`), redacts sensitive PII in flight via AES-256-GCM envelope decryption, evaluates four behavioral anomaly rules, and commits every query attempt atomically into a **pure-Python RFC 6962 binary Merkle tree ledger** paired with an **immutable trigger-protected PostgreSQL mirror**.

VaultDB runs natively on **Windows, macOS, and Linux** with zero external daemon dependencies using the built-in Merkle ledger (`STORAGE_BACKEND=merkle`), while preserving a hot-swappable adapter (`STORAGE_BACKEND=immudb`) for enterprise **immudb** gRPC clusters. Operators interact through a dark-themed Security Workstation at `:8000`, the `VaultClient` Python SDK, or REST APIs.

[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16%2B-blue?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Merkle Ledger](https://img.shields.io/badge/Merkle%20Ledger-RFC%206962%20%2B%20HMAC--SHA256-blueviolet?logo=git)](src/vault_db/core/merkle.py)
[![immudb](https://img.shields.io/badge/immudb-Pluggable%20gRPC%20Adapter-green?logo=database)](src/vault_db/storage/immudb_vault.py)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Test%20Suite-186%20Passed-success)](tests/)
[![Release](https://img.shields.io/badge/Release-vaultdb--new-blueviolet?logo=github)](https://github.com/Sejal-hani/Vault_DB/releases/tag/vaultdb-new)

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
- [4. Cryptographic & Mathematical Foundations](#4-cryptographic--mathematical-foundations)
- [5. SQL Firewall, RBAC, RLS, Masking & Anomaly Engine](#5-sql-firewall-rbac-rls-masking--anomaly-engine)
- [6. Reproducible Benchmarks & pgAudit Overhead Comparison](#6-reproducible-benchmarks--pgaudit-overhead-comparison)
- [7. Security Workstation, API Reference & Python SDK](#7-security-workstation-api-reference--python-sdk)
- [8. Installation, Quickstart & Test Reproduction](#8-installation-quickstart--test-reproduction)
- [9. Project Directory Structure](#9-project-directory-structure)

---

## 1. The 6 Architectural Pillars

| Pillar | Security Component | Conventional RDBMS / Trigger Logging | VaultDB Production Implementation |
| :--- | :--- | :--- | :--- |
| **Pillar 1** | **Identity & Access** | Shared DB pool credentials (`vault_user`); trusts client-claimed user IDs | Server-derived authentication via **RFC 7519 HS256 JWT**, **PBKDF2-HMAC-SHA256** (`100,000` iterations), and API keys ([`src/vault_db/auth/`](src/vault_db/auth/)); client identity fields in JSON payloads are ignored. |
| **Pillar 2** | **SQL Firewall & Parsing** | Naive regex or no pre-execution inspection; misses read probes | Quote-, dollar-quote (`$tag$`), and comment-aware state-machine lexical SQL tokenizer ([`src/vault_db/core/parser.py`](src/vault_db/core/parser.py)) blocking stacked statements, writable CTEs, `COPY PROGRAM`, and `SET ROLE`. |
| **Pillar 3** | **RBAC & Multi-Tenant RLS** | Static DB roles or error-prone app-side `WHERE` string append | DB-backed [`app_data.role_permissions`](src/vault_db/core/rbac.py) + JIT time-bounded grants ([`app_data.access_requests`](src/vault_db/core/approval.py)) + parenthesized Python RLS ([`src/vault_db/core/rls.py`](src/vault_db/core/rls.py)) + transaction-local PostgreSQL **`FORCE ROW LEVEL SECURITY`**. |
| **Pillar 4** | **Cryptographic Ledger** | Mutable local `audit_logs` tables or plaintext `syslog`/`CSV` (`pgAudit`) | Pure-Python **RFC 6962 Section 2.1.1** binary Merkle tree ([`src/vault_db/core/merkle.py`](src/vault_db/core/merkle.py)), mandatory **HMAC-SHA256** entry signatures & atomic `state_hmac` checkpoints ([`merkle_vault.py`](src/vault_db/storage/merkle_vault.py)), and hot-swappable **immudb** gRPC ([`immudb_vault.py`](src/vault_db/storage/immudb_vault.py)). |
| **Pillar 5** | **Fail-Closed Parity & Masking** | Business SQL commits even if audit logging fails; plaintext PII returned | Pre-commit callback rolls back PostgreSQL if ledger seal fails ([`engine.py`](src/vault_db/core/engine.py)); **AES-256-GCM** encrypted SSNs at rest ([`crypto.py`](src/vault_db/core/crypto.py)), in-flight masking ([`masking.py`](src/vault_db/core/masking.py)), and 6-column tamper diffs (`/api/verify/{log_id}`). |
| **Pillar 6** | **Detection, PDF & Console** | Unstructured text logs with manual compliance exports | 4-rule behavioral [`AnomalyDetector`](src/vault_db/core/anomaly.py) + Slack Block Kit webhooks ([`alerts.py`](src/vault_db/core/alerts.py)), **ReportLab** Merkle-signed compliance PDFs ([`pdf_generator.py`](src/vault_db/reports/pdf_generator.py)), and dark-mode FastAPI workstation. |

---

## 2. Product Demonstration

[![Watch VaultDB Demonstration](https://img.youtube.com/vi/ypqyqs4tzLA/maxresdefault.jpg)](https://youtu.be/ypqyqs4tzLA?si=DWf8YzR39FIK_fPL)

> *Video Walkthrough: Zero-trust SQL query interception, RFC 6962 Merkle proof verification, simulated out-of-band DBA tampering with field-level diff alerts, JIT access approvals, and compliance PDF attestation.*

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

    subgraph Storage ["Dual-Store Cryptographic Persistence"]
        PG[("PostgreSQL 16 (vault_user: NOSUPERUSER NOBYPASSRLS)<br/>app_data.* (FORCE RLS) + vault_audit.audit_logs (Triggers)")]
        subgraph Ledger ["Pluggable Cryptographic Ledger (STORAGE_BACKEND)"]
            Native[("Native RFC 6962 MerkleVault (Default)<br/>audit_ledger.jsonl + ledger_state.json (HMAC)")]
            Immu[("immudb Enterprise Daemon (:3322)<br/>Optional gRPC Adapter")]
        end
    end

    Clients -->|HTTPS / JSON| Auth
    Engine -->|Pre-Commit Hook| Native
    Engine -.->|STORAGE_BACKEND=immudb| Immu
    Engine -->|Transactional Query + Mirror Write| PG
```

### 3.2 Pre-Commit Fail-Closed Query Lifecycle

Every SQL statement routed through `/api/execute` or `VaultEngine.execute()` runs a deterministic fail-closed pipeline: denied operations are sealed into both stores before returning `HTTP 403`, and authorized PostgreSQL transactions only commit **after** the cryptographic ledger seal succeeds.

```mermaid
sequenceDiagram
    autonumber
    actor Client as Authenticated Caller (JWT / API Key)
    participant API as FastAPI Route (/api/execute)
    participant Engine as VaultEngine
    participant PG as PostgreSQL 16 (FORCE RLS + Triggers)
    participant Ledger as MerkleVault / immudb

    Client->>API: POST /api/execute { query } + Bearer JWT
    API->>Engine: Derive user & role server-side
    Engine->>PG: Resolve active JIT grant in app_data.access_requests
    Engine->>Engine: SQLParser.analyze() + RBACManager.check_authorization()

    alt Multi-Statement / Policy Violation
        Engine->>Ledger: append_audit_log(status="DENIED", masked_query, hmac_sig)
        Engine->>PG: Mirror immutable DENIED entry to vault_audit.audit_logs
        Engine-->>Client: HTTP 403 AccessDeniedError + Ledger Tx Receipt
    else Authorized Execution
        Engine->>Engine: apply_row_level_security() for customer role
        Engine->>PG: BEGIN + set_config('app.current_user_email', 'app.current_user_role') + Execute SQL
        PG-->>Engine: Raw rows + columns (on_before_commit callback)
        Engine->>Engine: mask_tabular_results() + AnomalyDetector.evaluate()
        Engine->>Ledger: append_audit_log(status="SUCCESS", is_sensitive, anomalies)
        alt Ledger Commit Fails
            Engine->>PG: ROLLBACK transaction (Fail-Closed)
            Engine-->>Client: QueryExecutionError (Zero unlogged state)
        else Ledger Seal Succeeds
            Ledger-->>Engine: tx_id + Merkle Root Hash
            Engine->>PG: COMMIT business tx + Mirror audit record
            Engine-->>Client: HTTP 200 Masked Rows + Merkle Receipt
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
    Verify["GET /api/verify/{log_id}"] --> FetchLedger["Load Record + O(log N) Proof<br/>from MerkleVault / immudb"]
    Verify --> FetchPG["Load Relational Mirror Row<br/>from vault_audit.audit_logs"]
    FetchLedger --> MerkleCheck{"RFC 6962 Root &<br/>HMAC Signature Valid?"}
    FetchLedger --> FieldDiff["Compare 6 Canonical Fields:<br/>app_user, query_text, execution_status,<br/>user_role, target_table, action"]
    FetchPG --> FieldDiff
    MerkleCheck -->|No| FailLedger["TAMPERED: Ledger Integrity FAIL"]
    FieldDiff -->|Mismatch| FailMirror["TAMPERED: PostgreSQL Mirror Diff"]
    MerkleCheck -->|Yes| OK1["Ledger Proof PASS"]
    FieldDiff -->|Match| OK2["Mirror Match PASS"]
```

---

## 4. Cryptographic & Mathematical Foundations

### 4.1 RFC 6962 Section 2.1.1 Domain-Separated Merkle Tree ([`core/merkle.py`](src/vault_db/core/merkle.py))

Each audit entry payload is serialized as sorted canonical JSON (`json.dumps(payload, sort_keys=True)`) and hashed with leaf domain prefix `0x00`:

$$\text{LeafHash}(d) = \text{SHA-256}\bigl(\texttt{0x00} \parallel d\bigr)$$

Internal nodes concatenate child digests prefixed with `0x01` to eliminate second-preimage ambiguity between leaves and interior nodes:

$$\text{InternalHash}(L, R) = \text{SHA-256}\bigl(\texttt{0x01} \parallel L \parallel R\bigr)$$

Unlike naive odd-node duplication (where `[A, B, C]` and `[A, B, C, C]` produce colliding roots), `MerkleTree` implements **strict RFC 6962 Section 2.1.1 binary splitting** using the largest power of two $k < n$ ($k = 2^{\lfloor \log_2(n - 1) \rfloor}$):

$$\text{MTH}(D[0:n]) = \begin{cases} \text{SHA-256}(\texttt{0x00} \parallel D[0]) & n = 1 \\ \text{SHA-256}\bigl(\texttt{0x01} \parallel \text{MTH}(D[0:k]) \parallel \text{MTH}(D[k:n])\bigr) & n > 1 \end{cases}$$

Inclusion proofs via `MerkleTree.get_audit_path(index)` emit $O(\log N)$ sibling hashes with explicit `"left"` / `"right"` directions verified deterministically in `MerkleTree.verify_proof(leaf_hash, proof, root)`.

### 4.2 HMAC-SHA256 Entry & Checkpoint Sealing ([`storage/merkle_vault.py`](src/vault_db/storage/merkle_vault.py))

Every JSONL record in `data/merkle_vault/audit_ledger.jsonl` is authenticated with an HMAC-SHA256 signature keyed from `SECRET_KEY`, and checkpoints in `data/merkle_vault/ledger_state.json` are swapped atomically via temporary file + `os.replace` with a checkpoint MAC:

$$\sigma_{\text{entry}} = \text{HMAC-SHA256}\bigl(K,\ \text{CanonicalJSON}(\text{payload})\bigr), \qquad \sigma_{\text{state}} = \text{HMAC-SHA256}\bigl(K,\ \text{txId} \parallel \text{rootHash} \parallel \text{sigFrom}\bigr)$$

On startup and cross-process sync (`_load_ledger()` / `_sync_ledger()`), `MerkleVault` re-hashes disk payloads, validates entry HMACs, and cross-checks the recomputed root hash and leaf count against `ledger_state.json` to catch byte edits, truncated journals, or state rollbacks.

> **Trust Boundary Note:** Within the same OS host, if a root attacker compromises `SECRET_KEY` and rewrites both local files simultaneously, local-only verification cannot detect forgery. Production deployments should ship periodic root hashes to an external RFC 3161 TSA, S3 Object Lock, or HSM.

### 4.3 AES-256-GCM Envelope Encryption & Password Derivation ([`core/crypto.py`](src/vault_db/core/crypto.py), [`auth/security.py`](src/vault_db/auth/security.py))

* **Column Encryption at Rest:** `ColumnEncryption` derives $K = \text{SHA-256}(\text{SecretKey})$, generates a fresh 96-bit random nonce $r \leftarrow \{0,1\}^{96}$ (`os.urandom(12)`), and stores authenticated ciphertexts as `enc:gcm:<base64(nonce || ciphertext || tag)>`.
* **Password Hashing:** User passwords are salted with 16 random bytes and hashed using **PBKDF2-HMAC-SHA256** (`100,000` iterations) verified in constant time via `hmac.compare_digest`.

---

## 5. SQL Firewall, RBAC, RLS, Masking & Anomaly Engine

### 5.1 Pre-Execution SQL Firewall ([`core/parser.py`](src/vault_db/core/parser.py))

`SQLParser.analyze()` tokenizes incoming queries with state-machine comment and string-literal handling (`'...'`, `"..."`, and PostgreSQL dollar-quoting `$tag$...$tag$`) before any query reaches PostgreSQL:
* Extracts the SQL action verb (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `DDL:DROP`, `DDL:ALTER`, `DDL:CREATE`, `DDL:TRUNCATE`), target tables (including `JOIN` and comma-join `FROM a, b` lists), and sensitive column references (`ssn`, `password`, `api_key`, `secret`, `token`, `card`, `credit`, `pan`, `cvv`).
* Rejects **multi-statement stacked injections** (`SELECT 1; DROP TABLE ...`), **data-modifying CTEs** (`WITH x AS (DELETE FROM app_data.accounts RETURNING *) SELECT * FROM x;`), **`COPY TO/FROM PROGRAM`**, and unprivileged **`SET ROLE` / `ALTER ROLE`** statements—while allowing semicolons and keywords inside quoted SQL literals.

### 5.2 Enterprise Personas & Role-Based Access Control ([`core/rbac.py`](src/vault_db/core/rbac.py))

| Role | Seeded Workstation Identity | Default Password | Scope & Privileges |
| :--- | :--- | :--- | :--- |
| **`admin`** | `admin@bank.com` | `AdminPass123!` | Full `SELECT`/`INSERT`/`UPDATE`/`DELETE`/`DDL`, JIT approval governance, tamper demo, unmasked SSNs on `/api/execute` & Schema Explorer (credentials stripped). |
| **`auditor`** | `compliance.lead@bank.com` | `AuditorPass123!` | Read-only across `users`, `accounts`, `transactions`, `audit_logs`, Merkle proof verification, PDF compliance exports, masked PII, JIT elevation requests. |
| **`employee`** | `john@bank.com` | `EmployeePass123!` | `SELECT` on `accounts`; `SELECT`/`INSERT`/`UPDATE` on `transactions`; masked PII (`***-**-XXXX`); JIT elevation requests; denied `DELETE`, `DDL`, and `users`. |
| **`customer`** | `alice@bank.com` | `CustomerPass123!` | Self-service `SELECT` on `accounts`, `transactions`, and own `audit_logs` scoped by dual-layer RLS; masked PII; denied cross-tenant queries and writes. |

*Backwards-compatible `writer` and `reader` policy entries remain in [`DEFAULT_ROLE_PERMISSIONS`](src/vault_db/core/rbac.py) for API integration tests, and PostgreSQL triggers in [`db/schema.sql`](db/schema.sql) block `UPDATE`, `DELETE`, and `TRUNCATE` on `vault_audit.audit_logs` for all roles.*

### 5.3 Dual-Layer Tenant Isolation (Python RLS + PostgreSQL `FORCE RLS`)

1. **Python Query Rewriter ([`core/rls.py`](src/vault_db/core/rls.py)):** Pre-validates explicit account numbers (`ACC-...`) and `account_id` predicates, then parenthesizes existing conditions inside `WHERE (<existing>) AND (<tenant_scope>)` across every `UNION` branch so `OR 1=1` injections cannot bypass scoping.
2. **Database-Level `FORCE ROW LEVEL SECURITY` ([`db/schema.sql`](db/schema.sql), [`storage/postgres.py`](src/vault_db/storage/postgres.py)):** Application connections run as `vault_user` (`NOSUPERUSER NOBYPASSRLS`) with transaction-local `set_config('app.current_user_email', ...)` and `set_config('app.current_user_role', ...)` enforced natively by PostgreSQL row policies on `app_data.accounts`, `app_data.transactions`, and `vault_audit.audit_logs`.

### 5.4 Dynamic Data Masking & Behavioral Anomaly Engine

* **In-Flight PII Masking ([`core/masking.py`](src/vault_db/core/masking.py)):** Masks SSNs (`***-**-XXXX`) for non-admins, masks payment card numbers (`****-****-****-XXXX`), unconditionally strips `password_hash` and `api_key` from query results and Schema Explorer, and sanitizes sensitive literals inside persisted audit logs.
* **4 Behavioral Anomaly Rules ([`core/anomaly.py`](src/vault_db/core/anomaly.py)):**
  1. **Unusual Bulk Data Access:** Non-permanent-admin `SELECT` retrieving or requesting `LIMIT >= 1,000` rows (`BULK_ROW_THRESHOLD`).
  2. **Unusual After-Hours Access:** Internal staff or elevated users accessing sensitive tables outside `09:00 – 18:00 IST` (customers are exempt 24/7).
  3. **Repeated Unauthorized Access:** `>= 2` denied queries by the same caller inside a `300s` sliding window (`DENIAL_THRESHOLD`).
  4. **Unusual Bulk Modification:** Broad `UPDATE` / `DELETE` affecting `>= 10` rows (`BULK_MODIFICATION_THRESHOLD`).
  Triggered anomalies dispatch Slack Block Kit webhooks when `SLACK_WEBHOOK_URL` is configured ([`core/alerts.py`](src/vault_db/core/alerts.py)).

---

## 6. Reproducible Benchmarks & pgAudit Overhead Comparison

All 1,000-query mixed enterprise workloads (`scripts/benchmark_1000_queries.py`) execute authorized reads, transactional writes, customer RLS-scoped selects, RBAC policy denials, and PII-sensitive queries end-to-end against PostgreSQL 16. Both the **original submission baseline** and the **post-hardening rerun** are preserved separately in [`benchmarks/benchmark_results.json`](benchmarks/benchmark_results.json) and [`benchmarks/BENCHMARK_REPORT.md`](benchmarks/BENCHMARK_REPORT.md).

### 6.1 Original Submission Baseline vs. Post-Hardening Rerun

| Configuration | Workload | Total Time | Throughput | P50 Latency | P95 Latency | P99 Latency | Ledger Heights / Proof |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Raw PostgreSQL 16 (Initial Baseline)** | 500 mixed | `0.84 s` | `595.90 qps` | `0.64 ms` | `7.21 ms` | `8.03 ms` | Baseline (`0.00 ms` overhead) |
| **VaultDB `new` Initial (`2026-11-27`)** | 1,000 mixed | `45.43 s` | `22.01 qps` | `42.44 ms` | `73.62 ms` | `93.60 ms` | `#15326 -> #16326` (Valid) |
| **VaultDB `main` Run 1 (`immudb 1.5.0`)** | 1,000 mixed | `50.87 s` | `19.70 qps` | `49.70 ms` | `145.80 ms` | `159.67 ms` | `#72 -> #974` (Valid) |
| **VaultDB `main` Rerun (`immudb 1.9.5`)** | 1,000 mixed | `90.92 s` | `11.00 qps` | `83.28 ms` | `168.16 ms` | `187.52 ms` | `#49 -> #1049` (Valid) |
| **VaultDB `new` Post-Hardening (`2026-12-01`)** | 1,000 mixed | `20.50 s` | **`48.79 qps`** | **`10.87 ms`** | **`48.71 ms`** | `223.93 ms` | `#20270 -> #21270` (Valid) |
| **VaultDB `main` Post-Hardening (`2026-12-01`)** | 1,000 mixed | `141.78 s` | `7.10 qps` | `120.35 ms` | `234.13 ms` | `415.27 ms` | `#18154 -> #19154` (Valid) |

> **Why the post-hardening rerun differs:**
> * On **`new`**, warmed PostgreSQL connection pooling and fast in-process Python 3.12 execution improved median throughput (`22.01 → 48.79 QPS`; `+10.04 ms` P50 overhead over a `0.83 ms` raw PostgreSQL baseline), while P99 tail latency rose (`93.60 → 223.93 ms`) due to atomic `state_hmac` checkpoint writes (`ledger_state.json`) and `MerkleTree._rebuild()` intentionally recomputing $O(N)$ internal hashes across ~21,270 leaves.
> * On **`main`**, every query executes database-backed `role_permissions` lookups, transaction-local PostgreSQL `FORCE RLS` context (`set_config`), and synchronous pre-commit `immudb` gRPC dual-writes across 19,154+ records (`11.00 → 7.10 QPS`).

### 6.2 Security Capability Matrix: VaultDB vs. PostgreSQL `pgAudit`

| Security Capability / Metric | Raw PostgreSQL 16 | PostgreSQL + `pgAudit` | VaultDB (`immudb` on `main`) | VaultDB (`Native Merkle` on `new`) |
| :--- | :---: | :---: | :---: | :---: |
| **Median Latency Overhead (P50)** | Baseline (`0.64–0.83 ms`) | `~0.5 – 1.0 ms` (`ExecutorRun_hook`) | `49.70–120.35 ms` | `+41.80 ms` init / `+10.04 ms` rerun |
| **Cryptographic Merkle Proofs** | No | No | Yes (`immudb verifiedGet`) | Yes (RFC 6962 §2.1.1 + HMAC) |
| **Immutable Append-Only Ledger** | No (Mutable) | No (Plaintext syslog/CSV) | Yes (`immudb` + PG triggers) | Yes (Sealed JSONL + PG triggers) |
| **Pre-Execution Injection Firewall** | No | No (Logs after parse/exec) | Yes (Lexical + CTE + `COPY`) | Yes (Lexical + CTE + `COPY`) |
| **Server-Derived Identity (Anti-Spoof)** | No | No (Trusts pool session) | Yes (HS256 JWT / PBKDF2 / Key) | Yes (HS256 JWT / PBKDF2 / Key) |
| **Dynamic RLS & PII Masking** | Manual only | No | Yes (Python + `FORCE RLS` + GCM) | Yes (Python + `FORCE RLS` + GCM) |
| **4-Rule Anomaly Alerts & Compliance PDF** | No | No | Yes (Slack + ReportLab PDF) | Yes (Slack + ReportLab PDF) |

---

## 7. Security Workstation, API Reference & Python SDK

### 7.1 Dark-Mode Web Workstation (`http://localhost:8000`)

* **Top Telemetry Strip:** Live counts for Total Audited Queries, Policy Violations Blocked, Flagged Sensitive Queries, and Active Temporary Grants.
* **SQL Console:** 1-click persona switcher (`Admin`, `Auditor`, `Employee`, `Customer`), downward-anchored **Security Scenario** selector (`18` compliance & threat presets), SQL editor (`Ctrl+Enter` execution), IST-formatted results, and Merkle receipt footer.
* **Audit Ledger:** Single-row search & filter bar (free-text search, user filter, target table filter, status/PII sensitivity filter, and time window), sortable columns (`ID`, `Timestamp`, `User`), configurable pagination (`25`/`50`/`100`/`250`), and 1-click **Verify Proof** modal showing the RFC 6962 root, sealed JSON payload, and 6-column live mirror diff.
* **Schema Explorer:** Paginated inspection of business and audit tables (`accounts`, `transactions`, `users`, `access_requests`, `audit_logs`) with PII masking for non-admins and credential suppression (`password_hash`, `api_key` stripped; `role_permissions` hidden from Schema Explorer).
* **Security Center & Compliance Reports:** Self-service JIT access elevation submission (non-admin caller email enforced server-side), admin approve/reject/revoke controls, live behavioral alert feed linked by `#ID`, and ReportLab PDF generation (`24h`/`7d`/`30d`/all time, user, role, table, status).

### 7.2 Core REST API Endpoints (`/api`)

| Method & Endpoint | Auth / Role | Purpose |
| :--- | :--- | :--- |
| `POST /api/auth/login`, `POST /api/auth/demo-login/{persona}` | Public | Authenticate via email/password or switch workstation demo persona (`admin`, `auditor`, `employee`, `customer`). |
| `POST /api/execute` | Authenticated | Run SQL through SQLParser -> RBAC -> RLS -> PostgreSQL -> Masking -> Anomaly -> Dual Ledger. |
| `GET /api/logs`, `GET /api/stats` | Authenticated | Query filtered ledger history (`user`, `table`, `status`, `time_range`) and summary metrics. |
| `GET /api/verify/{log_id}` | Authenticated | Cross-verify Merkle inclusion proof + HMAC signature + 6-column PostgreSQL mirror match. |
| `POST /api/tamper-demo/simulate`, `POST /api/tamper-demo/restore/{log_id}` | `admin` only | Temporarily suspend mirror trigger to demonstrate tamper detection diff, then restore row from ledger truth. |
| `GET /api/tables`, `GET /api/tables/{table_name}` | `admin` / `auditor` / `employee` | Schema Explorer discovery and paginated row inspection (`role_permissions` excluded). |
| `GET /api/approvals`, `POST /api/approvals/request`, `POST /api/approvals/{id}/{action}` | Auth (`admin` to approve/revoke) | List, request, approve, reject, or revoke time-bounded JIT elevation grants. |
| `GET /api/alerts/recent`, `GET /api/report/pdf`, `GET /api/health` | Auth / Public health | Retrieve anomaly alerts, download ReportLab compliance PDF, check subsystem health. |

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

# Retrieve latest ledger entries and verify Merkle inclusion + mirror integrity
logs = client.get_audit_logs(limit=5)
proof = client.verify_proof(log_id=logs[0]["id"])
print("Verified:", proof["verified"], "| Root:", proof.get("state_root"))
```

---

## 8. Installation, Quickstart & Test Reproduction

> Detailed configuration notes also live in [`SETUP.md`](SETUP.md) and [`.env.example`](.env.example).

### Prerequisites
* **Python 3.10+** (tested on Python `3.12.10`)
* **PostgreSQL 14+** (PostgreSQL `16` recommended)
* *(Optional)* **immudb 1.5–1.9.5** only when setting `STORAGE_BACKEND=immudb`

### 1-Command Quickstart (Windows / macOS / Linux)
```powershell
# Windows:
.\run.bat

# macOS / Linux:
chmod +x run.sh && ./run.sh
```

### Manual Step-by-Step Setup & Verification
```powershell
# 1. Clone and enter repository
git clone https://github.com/Sejal-hani/Vault_DB.git
cd Vault_DB
git checkout new

# 2. Create virtual environment & install dependencies
python -m venv venv
.\venv\Scripts\Activate.ps1       # Linux/macOS: source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env
# Edit .env: set POSTGRES_HOST/PORT/DB/USER/PASSWORD, POSTGRES_ADMIN_*, and SECRET_KEY
# STORAGE_BACKEND=merkle is active by default (no immudb daemon required)

# 4. Initialize PostgreSQL schemas, RLS policies, triggers, and demo personas
python scripts/init_databases.py

# 5. Launch server at http://localhost:8000
python server.py --port 8000
```

### Verification, Benchmarks & Report Generation
```powershell
# Full automated test suite (186 tests covering API, RBAC, RLS, MerkleVault, 111+ SQL attacks)
.\venv\Scripts\python.exe -m pytest -q

# Verify cryptographic integrity of the latest audit entries from CLI
.\venv\Scripts\python.exe scripts/verify_integrity.py --limit 10

# Run 1,000-query empirical benchmark
.\venv\Scripts\python.exe scripts/benchmark_1000_queries.py

# Regenerate PDF and Word engineering reports in docs/
.\venv\Scripts\python.exe scripts/generate_pdf_report.py
.\venv\Scripts\python.exe scripts/generate_docx_report.py
```

---

## 9. Project Directory Structure

```text
Vault_DB/ (branch: new)
├── assets/
│   └── vaultdb_demo.gif                # Animated 7-stage workstation UI walkthrough GIF
├── benchmarks/
│   ├── BENCHMARK_REPORT.md             # Comparative latency, throughput, and pgAudit evaluation
│   └── benchmark_results.json          # Recorded baseline (2026-11-27) & post-hardening (2026-12-01) JSON metrics
├── config/
│   ├── __init__.py
│   └── settings.py                     # Pydantic configuration & .env validation
├── db/
│   └── schema.sql                      # Schemas (app_data, vault_audit), RLS policies & immutability triggers
├── scripts/
│   ├── benchmark_1000_queries.py       # High-volume 1,000-query benchmark runner
│   ├── generate_docx_report.py         # Word (.docx) technical report generator
│   ├── generate_pdf_report.py          # ReportLab PDF technical report generator
│   ├── init_databases.py               # Schema, RLS policy, trigger & persona initializer
│   ├── quickstart.py                   # Interactive cross-platform setup launcher
│   ├── start_services.py               # Service orchestrator
│   └── verify_integrity.py             # CLI ledger + mirror integrity auditor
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
│   │       ├── audit.py                # Logs, RFC 6962 verification, tamper simulation, PDF & Schema Explorer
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
│   │   ├── crypto.py                   # AES-256-GCM column encryption & HMAC-SHA256 payload signing
│   │   ├── engine.py                   # VaultEngine pre-commit fail-closed pipeline orchestrator
│   │   ├── masking.py                  # SSN, payment card, and secret column redaction
│   │   ├── merkle.py                   # Pure-Python RFC 6962 Section 2.1.1 binary Merkle tree
│   │   ├── parser.py                   # State-machine lexical SQL tokenizer & injection firewall
│   │   ├── rbac.py                     # DB-backed RBAC policy manager
│   │   └── rls.py                      # Parenthesized UNION-safe tenant RLS rewriter
│   ├── reports/
│   │   └── pdf_generator.py            # ReportLab compliance PDF exporter with Merkle root
│   └── storage/
│       ├── immudb_vault.py             # Hot-swappable immudb gRPC ledger adapter
│       ├── merkle_vault.py             # Default JSONL + HMAC-sealed checkpoint Merkle storage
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
│   ├── test_immudb.py                  # immudb verified operations tests
│   ├── test_merkle_vault.py            # RFC 6962 Merkle tree, HMAC tamper & checkpoint recovery tests
│   └── test_rbac.py                    # RBAC permission matrix & tokenizer tests
├── .env.example
├── docker-compose.yml
├── Dockerfile
├── pyproject.toml
├── requirements.txt
├── run.bat
├── run.sh
├── server.py
├── SETUP.md
└── README.md
```

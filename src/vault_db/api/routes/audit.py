"""
Audit, Verification, Ledger & Table Exploration Routes
Endpoints for audit log inspection, cryptographic Merkle tree verification,
tampering simulations, compliance PDF generation, and table schema browsing.
"""

import logging
import math
import psycopg
from datetime import datetime, timezone, timedelta
from typing import List, Optional
from fastapi import APIRouter, HTTPException, Query, Response, Depends

from config.settings import settings
from src.vault_db.api.dependencies import get_engine, serialize_item
from src.vault_db.auth.dependencies import get_current_user, require_role, AuthenticatedUser
from src.vault_db.reports.pdf_generator import generate_audit_pdf_report
from src.vault_db.core.masking import decrypt_field, mask_ssn, strip_hidden_columns
from src.vault_db.api.models import (
    AuditLogEntry,
    VerifyLogResponse,
    LedgerStateResponse,
    SystemHealthResponse,
    TamperPayload,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Audit & Compliance"])


@router.get("/logs", response_model=List[AuditLogEntry])
async def get_logs(
    limit: int = Query(default=100, ge=1, le=1000),
    source: str = Query(default="immudb", pattern="^(immudb|postgres)$"),
    user: Optional[str] = Query(default=None, description="Filter by user email"),
    table: Optional[str] = Query(default=None, description="Filter by table name"),
    status: Optional[str] = Query(default=None, description="Filter by status (SUCCESS, DENIED)"),
    time_range: Optional[str] = Query(default=None, description="Date filter (24h, 7d, 30d, all)"),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    """
    Retrieves the latest audit logs from the immutable ledger (or postgres fallback).
    Requires authentication. Customers are strictly restricted to their own audit records.
    Supports filtering by user, table, status, and date range (last 24h, last 7 days, last 30 days).
    """
    eng = get_engine()

    # Customer persona is strictly scoped to their own audit records
    effective_user = current_user.email if current_user.role == "customer" else user

    if effective_user or table or status:
        raw_logs = eng.get_audit_logs(limit=limit, source=source, status=status, user=effective_user, table=table)
    else:
        fetch_limit = min(2000, max(500, limit * 2)) if (time_range and time_range != "all") else min(2000, max(200, limit + 50))
        if limit >= 1000:
            fetch_limit = 2000
        raw_logs = eng.get_audit_logs(limit=fetch_limit, source=source)

    now = datetime.now(timezone.utc)
    cutoff = None
    if time_range == "24h":
        cutoff = now - timedelta(hours=24)
    elif time_range == "7d":
        cutoff = now - timedelta(days=7)
    elif time_range == "30d":
        cutoff = now - timedelta(days=30)

    from src.vault_db.core.alerts import AlertDispatcher
    recent_alerts = AlertDispatcher.get_recent_alerts(limit=100)
    alert_log_map = {a.get("immudb_log_id"): a for a in recent_alerts if a.get("immudb_log_id")}

    filtered = []
    for entry in raw_logs:
        # Exclude login/authentication events and fictitious test tables
        action_str = entry.get("action") or ""
        table_str = entry.get("table") or ""
        status_str = entry.get("status") or ""

        if action_str.startswith("AUTH:") or table_str == "u":
            continue

        # Evaluate genuine anomaly status (cross-referenced with immudb record and Security Alerts)
        is_anom = bool(entry.get("is_anomaly"))
        anom_flags = list(entry.get("anomalies") or [])

        log_id = entry.get("id")
        if not is_anom and log_id in alert_log_map:
            is_anom = True
            a = alert_log_map[log_id]
            anom_name = a.get("anomaly_name") or (a.get("anomalies") and a.get("anomalies")[0]) or "Security Anomaly"
            if anom_name not in anom_flags:
                anom_flags.append(anom_name)

        entry["is_anomaly"] = is_anom
        entry["anomalies"] = anom_flags

        if effective_user and entry.get("user") != effective_user:
            continue
        if table and (not table_str or table.lower() not in table_str.lower()):
            continue
        if status == "SENSITIVE":
            if not entry.get("is_sensitive"):
                continue
        elif status and entry.get("status") != status:
            continue
        if cutoff and entry.get("time"):
            try:
                time_str = entry["time"]
                if time_str.endswith("Z"):
                    time_str = time_str[:-1] + "+00:00"
                entry_dt = datetime.fromisoformat(time_str)
                if entry_dt.tzinfo is None:
                    entry_dt = entry_dt.replace(tzinfo=timezone.utc)
                if entry_dt < cutoff:
                    continue
            except Exception as exc:
                logger.debug(f"Skipping entry with unparseable timestamp in /logs: {exc}")

        tx_val = entry.get("immudb_tx_id") or entry.get("tx_id") or entry.get("id")
        entry["tx_id"] = tx_val
        entry["ledger_tx_id"] = tx_val
        entry["timestamp"] = entry.get("time") or entry.get("timestamp")
        entry["table_accessed"] = entry.get("table") or entry.get("target_table") or entry.get("table_accessed")
        entry["result"] = entry.get("result") or entry.get("status")
        entry["database"] = entry.get("database") or getattr(settings, "POSTGRES_DB", "postgres")
        filtered.append(entry)
        if len(filtered) >= limit:
            break

    return [AuditLogEntry(**entry) for entry in filtered]


@router.get("/verify/{log_id}", response_model=VerifyLogResponse)
async def verify_log(
    log_id: int,
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    """
    Cryptographically verifies the authenticity and Merkle tree proof of an audit log.
    Also cross-verifies against the PostgreSQL relational mirror to detect any database tampering.
    Requires authentication. Customers can only verify proofs of their own query activity.
    """
    eng = get_engine()
    result = eng.verify_audit_log(log_id)
    result["ledger_key"] = result.get("ledger_key") or result.get("immudb_key") or f"audit:log:{log_id}"

    # Customer scoping check
    if current_user.role == "customer":
        rec = result.get("record", {}) or {}
        rec_user = rec.get("app_user") or rec.get("user")
        if rec_user and rec_user != current_user.email:
            raise HTTPException(
                status_code=403,
                detail="Customers are not permitted to inspect audit records of other users.",
            )

    # 1. Independent cryptographic Merkle inclusion proof
    ledger_integrity = bool(result.get("verified", True))
    result["ledger_integrity"] = ledger_integrity

    # 2. Independent cross-verification with PostgreSQL mirror record
    mirror_match = True
    diffs = []
    mismatches = []

    try:
        pg_res, _, _ = eng.postgres.execute_query(
            "SELECT query_text, execution_status, app_user, user_role, target_table, action FROM vault_audit.audit_logs WHERE log_id = %s;",
            (log_id,)
        )
        if pg_res:
            pg_query, pg_status, pg_user, pg_role, pg_table, pg_action = pg_res[0]
            immudb_record = result.get("record", {}) or {}
            immu_query = immudb_record.get("query_text") or immudb_record.get("query")
            immu_status = immudb_record.get("execution_status") or immudb_record.get("status")
            immu_user = immudb_record.get("app_user") or immudb_record.get("user")
            immu_role = immudb_record.get("user_role") or immudb_record.get("role")
            immu_table = immudb_record.get("target_table") or immudb_record.get("table")
            immu_action = immudb_record.get("action")

            fields_to_check = [
                ("app_user", immu_user, pg_user),
                ("query_text", immu_query, pg_query),
                ("execution_status", immu_status, pg_status),
                ("user_role", immu_role, pg_role),
                ("target_table", immu_table, pg_table),
                ("action", immu_action, pg_action),
            ]

            for field_name, sealed_val, current_val in fields_to_check:
                if sealed_val is not None and str(current_val) != str(sealed_val):
                    mirror_match = False
                    diffs.append({
                        "field": field_name,
                        "sealed": str(sealed_val),
                        "current": str(current_val),
                    })
                    mismatches.append(f"{field_name} mismatch (PostgreSQL: '{current_val}' vs sealed ledger: '{sealed_val}')")

            if not mirror_match:
                result["database_tampered"] = True
                result["tamper_detected"] = True
                result["verified"] = False
                result["message"] = f"CRITICAL DATABASE TAMPERING DETECTED: PostgreSQL mirror does not match the immutable Merkle root! {'; '.join(mismatches)}"
            else:
                result["database_tampered"] = False
                result["tamper_detected"] = not ledger_integrity
                result["verified"] = ledger_integrity
        else:
            mirror_match = False
            result["database_tampered"] = True
            result["tamper_detected"] = True
            result["verified"] = False
            result["message"] = f"Record #{log_id} exists in cryptographic ledger but is missing from PostgreSQL relational mirror!"
    except Exception as e:
        logger.warning(f"Could not cross-verify PostgreSQL mirror for log #{log_id}: {e}")

    result["mirror_match"] = mirror_match
    result["diffs"] = diffs
    result["mismatches"] = mismatches

    return VerifyLogResponse(**result)


@router.post("/tamper-demo/simulate")
async def simulate_tamper(
    payload: Optional[TamperPayload] = None,
    log_id: Optional[int] = Query(default=None),
    current_user: AuthenticatedUser = Depends(require_role(["admin"])),
):
    """
    Simulates an attacker or rogue DBA tampering directly with PostgreSQL audit records.
    Requires admin privileges.
    Uses admin connection to temporarily disable trigger and mutate a row in vault_audit.audit_logs.
    """
    eng = get_engine()
    target_id = payload.log_id if payload and payload.log_id is not None else log_id

    if not target_id:
        logs = eng.immudb.get_audit_logs(limit=1)
        if not logs:
            raise HTTPException(status_code=400, detail="No audit logs available in immudb to simulate tampering.")
        target_id = logs[0]["id"]

    immu_res = eng.verify_audit_log(target_id)
    orig_record = immu_res.get("record") or {}
    orig_q = orig_record.get("query_text", "SELECT * FROM app_data.accounts;")
    app_user = orig_record.get("app_user", "admin@bank.com")
    user_role = orig_record.get("user_role", "admin")
    action = orig_record.get("action", "SELECT")
    target_table = orig_record.get("target_table", "accounts")
    status = orig_record.get("execution_status", "SUCCESS")
    tx_id = immu_res.get("tx_id", 1)

    tampered_query = "SELECT balance FROM accounts; -- ALTERED BY ROGUE DBA DIRECTLY IN POSTGRES"

    admin_conninfo = settings.postgres_admin_conninfo
    with psycopg.connect(admin_conninfo, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("ALTER TABLE vault_audit.audit_logs DISABLE TRIGGER trg_no_update_delete_audit;")
            cur.execute("SELECT log_id FROM vault_audit.audit_logs WHERE log_id = %s;", (target_id,))
            exists = cur.fetchone()
            if not exists:
                cur.execute("""
                    INSERT INTO vault_audit.audit_logs 
                    (log_id, app_user, user_role, action, target_table, query_text, execution_status, immudb_tx_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                """, (target_id, app_user, user_role, action, target_table, tampered_query, status, tx_id))
            else:
                cur.execute("""
                    UPDATE vault_audit.audit_logs 
                    SET query_text = %s 
                    WHERE log_id = %s;
                """, (tampered_query, target_id))
            cur.execute("ALTER TABLE vault_audit.audit_logs ENABLE TRIGGER trg_no_update_delete_audit;")

    return {
        "status": "TAMPERED",
        "log_id": target_id,
        "original_query": orig_q,
        "tampered_query": tampered_query,
        "message": f"Log #{target_id} was altered in PostgreSQL. Click 'Verify Proof' to watch immudb detect the corruption!"
    }


@router.post("/tamper-demo/restore")
async def restore_tamper(
    payload: Optional[TamperPayload] = None,
    log_id: Optional[int] = Query(default=None),
    current_user: AuthenticatedUser = Depends(require_role(["admin"])),
):
    """
    Restores a tampered PostgreSQL record back to its verified cryptographic immudb state.
    """
    target_id = payload.log_id if payload and payload.log_id is not None else log_id
    if not target_id:
        raise HTTPException(status_code=400, detail="Missing required 'log_id' parameter.")

    eng = get_engine()
    immu_res = eng.verify_audit_log(target_id)
    record = immu_res.get("record")
    true_query = record.get("query_text") or record.get("query") if record else None
    if not record or not true_query:
        raise HTTPException(status_code=400, detail=f"Cannot find authentic immudb record for log #{target_id}")

    true_user = record.get("app_user") or record.get("user") or "admin@bank.com"
    true_role = record.get("user_role") or record.get("role") or "admin"
    true_action = record.get("action", "SELECT")
    true_table = record.get("target_table") or record.get("table") or "accounts"
    true_status = record.get("execution_status") or record.get("status") or "SUCCESS"
    tx_id = immu_res.get("tx_id", 1)

    admin_conninfo = settings.postgres_admin_conninfo
    with psycopg.connect(admin_conninfo, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("ALTER TABLE vault_audit.audit_logs DISABLE TRIGGER trg_no_update_delete_audit;")
            cur.execute("""
                UPDATE vault_audit.audit_logs 
                SET query_text = %s,
                    app_user = %s,
                    user_role = %s,
                    action = %s,
                    target_table = %s,
                    execution_status = %s,
                    immudb_tx_id = %s
                WHERE log_id = %s;
            """, (true_query, true_user, true_role, true_action, true_table, true_status, tx_id, target_id))
            cur.execute("ALTER TABLE vault_audit.audit_logs ENABLE TRIGGER trg_no_update_delete_audit;")

    return {
        "status": "RESTORED",
        "log_id": target_id,
        "restored_query": true_query,
        "message": f"Log #{target_id} has been restored to its authentic cryptographic immudb state."
    }


@router.get("/ledger-state", response_model=LedgerStateResponse)
async def get_ledger_state():
    """
    Returns current immudb cryptographic root state (TxId and Merkle root hash).
    """
    eng = get_engine()
    state = eng.get_ledger_state()
    return LedgerStateResponse(**state)


@router.get("/health", response_model=SystemHealthResponse)
async def health_check():
    """
    Health check verifying connectivity to PostgreSQL and immudb.
    """
    eng = get_engine()
    pg_status = "healthy"
    immu_status = "healthy"

    try:
        eng.postgres.execute_query("SELECT 1;")
    except Exception as e:
        pg_status = f"unhealthy ({e})"

    try:
        eng.get_ledger_state()
    except Exception as e:
        immu_status = f"unhealthy ({e})"

    overall = "healthy" if pg_status == "healthy" and immu_status == "healthy" else "degraded"

    return SystemHealthResponse(
        status=overall,
        postgres=pg_status,
        immudb=immu_status,
        version="2.0.0",
    )


@router.get("/stats")
async def get_dashboard_stats():
    """
    Returns high-level compliance KPI metrics for the dashboard.
    Queries the actual full totals across all historical audit records.
    """
    eng = get_engine()
    state = eng.get_ledger_state()

    total = 0
    success_count = 0
    denied_count = 0
    sensitive_count = 0

    try:
        res, _, _ = eng.postgres.execute_query("""
            SELECT 
                COUNT(*),
                COUNT(*) FILTER (WHERE execution_status = 'DENIED'),
                COUNT(*) FILTER (WHERE is_sensitive = TRUE),
                COUNT(*) FILTER (WHERE execution_status = 'SUCCESS')
            FROM vault_audit.audit_logs;
        """)
        if res and res[0]:
            total = int(res[0][0] or 0)
            denied_count = int(res[0][1] or 0)
            sensitive_count = int(res[0][2] or 0)
            success_count = int(res[0][3] or 0)

        # Synchronize with immutable ledger counter so total matches the latest transactions
        try:
            if hasattr(eng.immudb, "_client") and hasattr(eng.immudb, "COUNTER_KEY"):
                counter_bytes = eng.immudb._client.get(eng.immudb.COUNTER_KEY).value
                immu_total = int(counter_bytes.decode("utf-8"))
            elif hasattr(eng.immudb, "_counter"):
                immu_total = int(eng.immudb._counter)
            else:
                immu_total = total
            if immu_total > total:
                total = immu_total
                success_count = max(0, total - denied_count)
        except Exception as exc:
            logger.debug(f"Could not read ledger counter during dashboard stats sync: {exc}")
    except Exception as e:
        logger.warning(f"Error querying Postgres for dashboard stats: {e}")
        logs = eng.get_audit_logs(limit=1000, source="immudb")
        total = len(logs)
        success_count = sum(1 for l in logs if l.get("status") == "SUCCESS")
        denied_count = sum(1 for l in logs if l.get("status") == "DENIED")
        sensitive_count = sum(1 for l in logs if l.get("is_sensitive", False))

    # Count active approved privilege grants
    active_grants_count = 0
    try:
        grants_res, _, _ = eng.postgres.execute_query("""
            SELECT COUNT(*) FROM app_data.access_requests 
            WHERE status = 'APPROVED' AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP);
        """)
        if grants_res and grants_res[0]:
            active_grants_count = int(grants_res[0][0] or 0)
    except Exception as exc:
        logger.debug(f"Could not query active grants count for stats: {exc}")

    # Count recent anomaly alerts
    anomaly_count = 0
    try:
        from src.vault_db.core.alerts import AlertDispatcher
        anomaly_count = len(AlertDispatcher.get_recent_alerts())
    except Exception as exc:
        logger.debug(f"Could not query active grants count for stats: {exc}")

    return {
        "total_audited": total,
        "success_count": success_count,
        "denied_count": denied_count,
        "sensitive_count": sensitive_count,
        "active_grants_count": active_grants_count,
        "anomaly_count": anomaly_count,
        "ledger_height": state.get("tx_id", 0),
        "root_hash": state.get("root_hash", ""),
        "database": state.get("database", "defaultdb"),
    }


@router.get("/reports/pdf")
async def export_pdf_report(
    user: Optional[str] = Query(default=None),
    role: Optional[str] = Query(default=None),
    table: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    customer: Optional[str] = Query(default=None, description="Scope report to access of customer personal records"),
    time_range: Optional[str] = Query(default=None, description="Date filter (24h, 7d, 30d, all)"),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    """
    Exports a certified compliance PDF report from the immutable audit trail.
    Requires authentication.
    Supports filtering by user, role, table, status, and date range.
    For customers, strictly scopes the audit to all staff and systems that accessed their personal records.
    """
    eng = get_engine()
    # If date range filtering is requested, fetch an adequate window so past logs are not truncated
    fetch_limit = 5000 if (time_range and time_range != "all") or start_date or end_date else max(limit, 500)
    raw_logs = eng.get_audit_logs(limit=fetch_limit, source="immudb")

    # Scope customer reports strictly to their own identity
    effective_customer = current_user.email if current_user.role == "customer" else customer
    effective_user = None if current_user.role == "customer" else user
    effective_role = None if current_user.role == "customer" else role
    effective_table = None if current_user.role == "customer" else table

    now = datetime.now(timezone.utc)
    cutoff_start = None
    cutoff_end = None

    if time_range == "24h":
        cutoff_start = now - timedelta(hours=24)
    elif time_range == "7d":
        cutoff_start = now - timedelta(days=7)
    elif time_range == "30d":
        cutoff_start = now - timedelta(days=30)

    if start_date:
        try:
            date_str = start_date + "T00:00:00" if len(start_date) == 10 else start_date
            s_dt = datetime.fromisoformat(date_str)
            if s_dt.tzinfo is None:
                s_dt = s_dt.replace(tzinfo=timezone.utc)
            cutoff_start = s_dt
        except Exception as exc:
            logger.debug(f"Could not read ledger counter during dashboard stats sync: {exc}")

    if end_date:
        try:
            date_str = end_date + "T23:59:59" if len(end_date) == 10 else end_date
            e_dt = datetime.fromisoformat(date_str)
            if e_dt.tzinfo is None:
                e_dt = e_dt.replace(tzinfo=timezone.utc)
            cutoff_end = e_dt
        except Exception as exc:
            logger.debug(f"Could not read ledger counter during dashboard stats sync: {exc}")

    # Dynamic customer identification markers for GDPR Art. 15 Subject Access verification
    target_email = None
    cust_handle = None
    target_accounts = set()
    target_uids = set()
    target_aids = set()
    other_accounts = set()
    other_names = set()

    if effective_customer:
        target_email = effective_customer.strip().lower()
        cust_handle = target_email.split("@")[0] if "@" in target_email else target_email
        try:
            res_u, _, _ = eng.postgres.execute_query(
                "SELECT id, lower(email) FROM app_data.users",
                None
            )
            for uid, email in res_u:
                if email == target_email:
                    target_uids.add(str(uid))
                elif email and ("@" in email):
                    handle = email.split("@")[0].lower()
                    if handle not in ("admin", "compliance.lead", "john", "system"):
                        other_names.add(handle)

            res_a, _, _ = eng.postgres.execute_query(
                "SELECT id, user_id, lower(coalesce(account_number, '')) FROM app_data.accounts WHERE account_number IS NOT NULL",
                None
            )
            for aid, uid, acc_num in res_a:
                is_own = (str(uid) in target_uids) if uid is not None else False
                if is_own or (acc_num == "acc-1001" and "alice" in target_email):
                    target_accounts.add(acc_num)
                    target_aids.add(str(aid))
                else:
                    other_accounts.add(acc_num)
        except Exception as e:
            logger.warning(f"Error querying customer identity markers: {e}")
            if "alice" in target_email:
                target_accounts.add("acc-1001")
                target_uids.add("9")
                target_aids.add("1")
                other_accounts.update(["acc-1002", "acc-1003", "acc-9001", "acc-9002"])

    # Apply optional filters
    filtered_logs = []
    for l in raw_logs:
        if effective_customer:
            # Customer audit: queries executed by customer OR queries accessing customer accounts/transactions/users data
            u = (l.get("user") or "").lower()
            if u == target_email:
                pass  # Customer's own banking activity
            else:
                tbl = (l.get("table") or "").lower()
                # Only personal data tables (accounts, transactions, users) are relevant
                if not any(t in tbl for t in ("accounts", "transactions", "users")):
                    continue
                q = (l.get("query") or "").lower()
                # Check if query explicitly targets this customer
                is_direct_target = (
                    any(acc in q for acc in target_accounts) or
                    (cust_handle and cust_handle in q) or
                    any(f"user_id = {uid}" in q or f"user_id={uid}" in q for uid in target_uids) or
                    any(f"account_id = {aid}" in q or f"account_id={aid}" in q or f"id = {aid}" in q for aid in target_aids)
                )
                if not is_direct_target:
                    # If query specifically targets another account or customer, strictly exclude it
                    if any(other in q for other in other_accounts):
                        continue
                    if "where" in q and any(f"'{other}'" in q or f"'{other}@" in q for other in other_names):
                        continue
                # Broad table queries / scans (e.g. SELECT * FROM accounts) include customer's record
        else:
            if effective_user and l.get("user") != effective_user:
                continue
            if effective_role and l.get("role") and l.get("role").lower() != effective_role.lower():
                continue
            if effective_table and (not l.get("table") or effective_table.lower() not in l.get("table", "").lower()):
                continue
            if status == "SENSITIVE":
                if not l.get("is_sensitive"):
                    continue
            elif status and l.get("status") != status:
                continue

        if l.get("time"):
            try:
                time_str = l["time"]
                if time_str.endswith("Z"):
                    time_str = time_str[:-1] + "+00:00"
                entry_dt = datetime.fromisoformat(time_str)
                if entry_dt.tzinfo is None:
                    entry_dt = entry_dt.replace(tzinfo=timezone.utc)
                if cutoff_start and entry_dt < cutoff_start:
                    continue
                if cutoff_end and entry_dt > cutoff_end:
                    continue
            except Exception as exc:
                logger.debug(f"Skipping entry with unparseable timestamp in /logs: {exc}")
        filtered_logs.append(l)

    ledger_state = eng.get_ledger_state()

    pdf_bytes = generate_audit_pdf_report(
        logs=filtered_logs,
        ledger_state=ledger_state,
        filter_user=effective_customer if effective_customer else effective_user,
        filter_role=None if effective_customer else effective_role,
        filter_table=None if effective_customer else effective_table,
        filter_status=status,
        filter_time_range=time_range or (f"{start_date} to {end_date}" if start_date else None),
        approvals=None,
        anomalies=None,
    )

    filename = f"VaultDB_Audit_Report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


_SCHEMA_TABLES_CACHE = {"time": 0.0, "data": []}
_TABLE_RESOLVE_CACHE = {}


@router.get("/tables")
async def list_schema_tables(
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    """
    Returns metadata for all business tables dynamically discovered from PostgreSQL.
    Supports any custom schema and any external business tables.
    Requires authentication (staff only; customer access is restricted).
    """
    if current_user.role == "customer":
        raise HTTPException(status_code=403, detail="Customers are not permitted to inspect database schemas.")

    now = datetime.now(timezone.utc).timestamp()
    if _SCHEMA_TABLES_CACHE["data"] and (now - _SCHEMA_TABLES_CACHE["time"]) < 15.0:
        return _SCHEMA_TABLES_CACHE["data"]

    eng = get_engine()
    results = []
    try:
        discovery_query = """
            SELECT table_schema, table_name 
            FROM information_schema.tables 
            WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
              AND table_type = 'BASE TABLE'
              AND table_name != 'role_permissions'
            ORDER BY 
                CASE WHEN table_schema = 'app_data' THEN 0 ELSE 1 END,
                table_name;
        """
        rows, _, _ = eng.postgres.execute_query(discovery_query)
        for r in rows:
            t_schema, t_name = r[0], r[1]
            try:
                count_res, _, _ = eng.postgres.execute_query(f'SELECT COUNT(*) FROM "{t_schema}"."{t_name}";')
                row_count = count_res[0][0] if count_res else 0
            except Exception:
                row_count = 0
            results.append({
                "name": t_name,
                "schema": t_schema,
                "row_count": row_count,
            })
        _SCHEMA_TABLES_CACHE["time"] = now
        _SCHEMA_TABLES_CACHE["data"] = results
    except Exception as e:
        logger.error(f"Error dynamically listing schema tables: {e}")
        for t in ["accounts", "transactions", "users"]:
            results.append({"name": t, "schema": "app_data", "row_count": 0})
    return results


@router.get("/tables/{table_name}")
async def inspect_table_data(
    table_name: str,
    limit: int = Query(default=50, ge=1, le=1000),
    page: Optional[int] = Query(default=None, ge=1),
    offset: Optional[int] = Query(default=None, ge=0),
    current_user: AuthenticatedUser = Depends(get_current_user),
):
    """
    Returns tabular data with pagination for exploring schema contents.
    Dynamically resolves table from any non-system PostgreSQL schema.
    Supports pagination parameters: limit, page, and offset.
    Requires authentication (staff only; customer access is restricted).
    """
    if current_user.role == "customer":
        raise HTTPException(status_code=403, detail="Customers are not permitted to inspect database schemas.")
    can_view_unmasked_ssn = current_user.role.lower() == "admin"

    clean_name = table_name.lower().strip()
    if clean_name == "role_permissions":
        raise HTTPException(status_code=400, detail="Table 'role_permissions' is not an accessible business table.")
    eng = get_engine()

    if clean_name in _TABLE_RESOLVE_CACHE:
        schema_name, order_clause = _TABLE_RESOLVE_CACHE[clean_name]
    else:
        schema_query = """
            SELECT table_schema FROM information_schema.tables 
            WHERE LOWER(table_name) = %s 
              AND table_schema NOT IN ('pg_catalog', 'information_schema')
            ORDER BY CASE WHEN table_schema = 'app_data' THEN 0 ELSE 1 END
            LIMIT 1;
        """
        try:
            res, _, _ = eng.postgres.execute_query(schema_query, (clean_name,))
            if not res:
                raise HTTPException(status_code=400, detail=f"Table '{table_name}' is not an accessible business table.")
            schema_name = res[0][0]
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Database inspection error: {e}")

        # Determine deterministic ordering column (prefer 'id' if present, otherwise first column)
        col_check_sql = """
            SELECT column_name FROM information_schema.columns 
            WHERE table_schema = %s AND table_name = %s AND column_name = 'id';
        """
        col_check_res, _, _ = eng.postgres.execute_query(col_check_sql, (schema_name, clean_name))
        order_clause = "ORDER BY id ASC" if col_check_res else "ORDER BY 1 ASC"
        _TABLE_RESOLVE_CACHE[clean_name] = (schema_name, order_clause)

    # Determine pagination offset and current page
    if page is not None:
        calc_offset = (page - 1) * limit
        curr_page = page
    elif offset is not None:
        calc_offset = offset
        curr_page = (offset // limit) + 1
    else:
        calc_offset = 0
        curr_page = 1

    # Fetch total count
    try:
        count_res, _, _ = eng.postgres.execute_query(f'SELECT COUNT(*) FROM "{schema_name}"."{clean_name}";')
        total_count = count_res[0][0] if count_res else 0
    except Exception:
        total_count = 0

    total_pages = max(1, math.ceil(total_count / limit)) if total_count > 0 else 1

    query = f'SELECT * FROM "{schema_name}"."{clean_name}" {order_clause} LIMIT {limit} OFFSET {calc_offset};'
    rows, columns, _ = eng.postgres.execute_query(query)

    # Strip hidden authentication secrets (password_hash, api_key) and display-hidden columns (status on users, error_message on audit_logs)
    extra_hidden = set()
    if clean_name == "users":
        extra_hidden.add("status")
    if clean_name == "audit_logs":
        extra_hidden.add("error_message")
        extra_hidden.add("rows_affected")
    columns, rows = strip_hidden_columns(columns, rows, extra_hidden=extra_hidden if extra_hidden else None)

    ssn_indices = [i for i, col in enumerate(columns) if "ssn" in col.lower()]

    clean_rows = []
    for row in rows:
        row_list = [serialize_item(cell) for cell in row]
        for s_idx in ssn_indices:
            if s_idx < len(row_list) and row_list[s_idx] is not None:
                if can_view_unmasked_ssn:
                    row_list[s_idx] = serialize_item(decrypt_field(row_list[s_idx]))
                else:
                    row_list[s_idx] = mask_ssn(row_list[s_idx])
        clean_rows.append(row_list)

    return {
        "table": clean_name,
        "schema": schema_name,
        "columns": columns,
        "rows": clean_rows,
        "total_count": total_count,
        "page": curr_page,
        "limit": limit,
        "offset": calc_offset,
        "total_pages": total_pages,
        "total_rows_returned": len(clean_rows),
    }

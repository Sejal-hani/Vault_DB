"""
VaultEngine - Core Middleware Orchestrator
Intercepts SQL operations, verifies RBAC permissions, routes business queries to PostgreSQL,
and cryptographically records all audit trails into immudb or native Merkle tree ledger.
"""

import re
import time
import logging
from typing import Any, Dict, List, Optional, Tuple

from src.vault_db.core.rbac import RBACManager, AccessDeniedError, QueryExecutionError
from src.vault_db.core.parser import SQLParser, QueryAnalysis
from src.vault_db.storage.postgres import PostgresStorage
from src.vault_db.storage.immudb_vault import ImmudbVault
from src.vault_db.storage.merkle_vault import MerkleVault
from config.settings import settings
from src.vault_db.core.masking import mask_tabular_results, mask_query_text
from src.vault_db.core.rls import apply_row_level_security
from src.vault_db.core.anomaly import AnomalyDetector
from src.vault_db.core.alerts import AlertDispatcher
from src.vault_db.core.approval import ApprovalManager

logger = logging.getLogger(__name__)


class VaultEngine:
    """
    Main VaultDB middleware engine.
    Orchestrates authentication context, RBAC validation, query execution,
    and cryptographic immutable audit logging to immudb.
    """

    @staticmethod
    def _create_immutable_vault() -> Any:
        """
        Creates the immutable ledger instance.
        Defaults strictly to the Native Pure-Python Merkle Tree Ledger.
        Only uses immudb if explicitly requested via STORAGE_BACKEND=immudb.
        """
        backend = getattr(settings, "STORAGE_BACKEND", "merkle").lower()
        if backend == "immudb":
            try:
                logger.info("STORAGE_BACKEND=immudb configured. Initializing immudb Enterprise Adapter.")
                vault = ImmudbVault()
                vault._ensure_connected()
                return vault
            except Exception as e:
                logger.warning(
                    f"External immudb daemon unavailable ({e}). "
                    f"Falling back to Native Cryptographic Merkle Tree Ledger."
                )
                return MerkleVault()

        # Default: Always Native Pure-Python Merkle Ledger
        logger.info("Using Native Cryptographic Merkle Tree Ledger (Default).")
        return MerkleVault()

    def __init__(
        self,
        postgres_storage: Optional[PostgresStorage] = None,
        immudb_vault: Optional[Any] = None,
        rbac_manager: Optional[RBACManager] = None,
        approval_manager: Optional[ApprovalManager] = None,
    ):
        self.postgres = postgres_storage or PostgresStorage()
        self.ledger = immudb_vault if immudb_vault is not None else self._create_immutable_vault()
        self.immudb = self.ledger
        self.rbac = rbac_manager or RBACManager(storage=self.postgres)
        self.approvals = approval_manager or ApprovalManager(self.postgres, self.ledger)

    def get_user_role(self, app_user: str) -> str:
        """Resolves user role, checking time-bounded approved elevations (24h) first."""
        elevated = self.approvals.check_active_elevation(app_user)
        if elevated:
            return elevated
        return self.postgres.get_user_role(app_user)

    def _record_audit_event(
        self,
        app_user: str,
        user_role: str,
        action: str,
        target_table: str,
        query_text: str,
        execution_status: str,
        elapsed_ms: float,
        is_sensitive: bool,
        sensitive_fields: List[str],
        client_ip: str,
        raw_query: str = "",
        rows_affected: int = 0,
        base_role: Optional[str] = None,
        is_elevated: bool = False,
        evaluate_anomalies: bool = True,
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """
        Shared helper that evaluates security anomalies, commits the record to the
        cryptographic immutable ledger, mirrors it to PostgreSQL vault_audit.audit_logs,
        and dispatches anomaly alerts. Eliminates duplicated logging code paths.
        """
        anomalies: List[Dict[str, Any]] = []
        if evaluate_anomalies:
            anomalies = AnomalyDetector.evaluate(
                query=raw_query or query_text,
                rows_affected=rows_affected,
                execution_status=execution_status,
                user_role=user_role,
                app_user=app_user,
                action=action,
                target_table=target_table,
                is_sensitive=is_sensitive,
                base_role=base_role,
                is_elevated=is_elevated,
            )

        ledger_record = self.immudb.append_audit_log(
            app_user=app_user,
            user_role=user_role,
            action=action,
            target_table=target_table,
            query_text=query_text,
            execution_status=execution_status,
            execution_time_ms=round(elapsed_ms, 2),
            is_sensitive=is_sensitive,
            sensitive_fields=sensitive_fields,
            client_ip=client_ip,
            is_anomaly=bool(anomalies),
            anomalies=[a["name"] for a in anomalies],
            rows_affected=rows_affected,
        )

        try:
            self.postgres.write_audit_log(
                app_user=app_user,
                user_role=user_role,
                action=action,
                target_table=target_table,
                query_text=query_text,
                execution_status=execution_status,
                immudb_log_id=ledger_record.get("id"),
                immudb_tx_id=ledger_record.get("immudb_tx_id"),
                immudb_tx_hash=ledger_record.get("immudb_tx_hash"),
                is_sensitive=is_sensitive,
                rows_affected=rows_affected,
            )
        except Exception as pe_err:
            logger.warning(f"Could not write redundant {execution_status} log to PostgreSQL: {pe_err}")

        if anomalies:
            try:
                AlertDispatcher.dispatch_anomaly_alert(
                    app_user=app_user,
                    user_role=user_role,
                    anomalies=anomalies,
                    query=query_text,
                    rows_affected=rows_affected,
                    execution_status=execution_status,
                    client_ip=client_ip,
                    immudb_log_id=ledger_record.get("id"),
                    target_table=target_table,
                )
            except Exception as alert_err:
                logger.warning(f"Failed dispatching anomaly alert for {app_user}: {alert_err}")

        return ledger_record, anomalies

    def execute(
        self,
        query: str,
        params: Optional[Tuple[Any, ...]] = None,
        app_user: str = "alice@bank.com",
        client_ip: str = "127.0.0.1",
    ) -> Dict[str, Any]:
        """
        Intercepts and processes a SQL query through compliance middleware:
        1. Analyzes SQL tokens for actions, tables, and sensitive attributes.
        2. Resolves human application identity & role.
        3. Enforces RBAC permissions and tenant boundaries.
        4. Executes authorized query on PostgreSQL with DB-level RLS session context,
           committing PostgreSQL only after the immutable audit ledger seal succeeds.
        """
        start_time = time.perf_counter()

        # Resolve human identity & role
        try:
            base_role = self.postgres.get_user_role(app_user)
            elevated = self.approvals.check_active_elevation(app_user)
            user_role = elevated if elevated else base_role
            is_elevated = bool(elevated)
        except Exception as role_err:
            logger.warning(f"Role resolution failed for '{app_user}', failing closed: {role_err}")
            base_role = "unknown"
            user_role = "unknown"
            is_elevated = False

        # Analyze SQL query safely
        try:
            analysis = SQLParser.analyze(query)
            target_str = ", ".join(analysis.tables) if analysis.tables else "unknown"
        except Exception as parse_err:
            logger.warning(f"SQL parser fallback triggered: {parse_err}")
            analysis = QueryAnalysis(raw_query=query, action="UNKNOWN")
            target_str = "unknown"

        # Sanitize query string for immutable logging (V2: Mask in logs AND in results)
        logged_query = mask_query_text(query)

        # 1. Multi-statement / stacked SQL injection check (prohibited for all personas)
        if analysis.action == "MULTI_STATEMENT":
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            immudb_record, _ = self._record_audit_event(
                app_user=app_user,
                user_role=user_role,
                action="MULTI_STATEMENT",
                target_table=target_str,
                query_text=logged_query,
                execution_status="DENIED",
                elapsed_ms=elapsed_ms,
                is_sensitive=analysis.is_sensitive,
                sensitive_fields=analysis.sensitive_fields_found,
                client_ip=client_ip,
                raw_query=query,
                rows_affected=0,
                base_role=base_role,
                is_elevated=is_elevated,
            )
            raise AccessDeniedError(
                "Access Denied: Multi-statement execution / stacked SQL injection is prohibited by security policy.",
                immudb_record=immudb_record,
            )

        # 2. RBAC Policy Enforcement on existing real database tables
        existing_relations = self.postgres.get_existing_relations()
        real_tables = [t for t in analysis.tables if t.lower() in existing_relations]

        # Only evaluate table-level RBAC if the query targets real database tables.
        # Non-existent table typos fall through to PostgreSQL for a genuine relation error.
        if real_tables or not analysis.tables:
            self.rbac.refresh_permissions()
            is_allowed, denial_reason = self.rbac.check_authorization(
                role=user_role,
                action=analysis.action,
                tables=real_tables,
            )

            if not is_allowed:
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                immudb_record, _ = self._record_audit_event(
                    app_user=app_user,
                    user_role=user_role,
                    action=analysis.action,
                    target_table=target_str,
                    query_text=logged_query,
                    execution_status="DENIED",
                    elapsed_ms=elapsed_ms,
                    is_sensitive=analysis.is_sensitive,
                    sensitive_fields=analysis.sensitive_fields_found,
                    client_ip=client_ip,
                    raw_query=query,
                    rows_affected=0,
                    base_role=base_role,
                    is_elevated=is_elevated,
                )
                raise AccessDeniedError(f"Access Denied: {denial_reason}", immudb_record=immudb_record)

        # 2.5. Customer Tenant Isolation Enforcement
        if user_role.lower() == "customer":
            clean_email = app_user.strip().lower()
            acc_matches = re.findall(r"\bACC-\d+\b", query, re.IGNORECASE)
            id_matches = re.findall(r"\baccount_id\s*=\s*(\d+)", query, re.IGNORECASE)
            if acc_matches or id_matches:
                try:
                    user_accs = self.postgres.execute_query(
                        "SELECT account_number, id FROM app_data.accounts WHERE user_id = (SELECT id FROM app_data.users WHERE email = %s);",
                        (clean_email,),
                    )[0]
                except Exception as acc_err:
                    logger.warning(f"Customer tenant account lookup failed for '{clean_email}': {acc_err}")
                    user_accs = []
                own_acc_nums = {str(r[0]).upper() for r in user_accs if r[0]}
                own_acc_ids = {str(r[1]) for r in user_accs if r[1] is not None}

                violating_acc = next((a_m.upper() for a_m in acc_matches if a_m.upper() not in own_acc_nums), None)
                violating_id = None if violating_acc else next((i_m for i_m in id_matches if i_m not in own_acc_ids), None)

                if violating_acc or violating_id:
                    detail = f"account '{violating_acc}'" if violating_acc else f"account #{violating_id}"
                    denial_reason = (
                        f"Cross-tenant isolation violation: Customer '{clean_email}' is not permitted "
                        f"to query {detail} belonging to another client."
                    )
                    elapsed_ms = (time.perf_counter() - start_time) * 1000
                    tenant_target = ",".join(analysis.tables) if analysis.tables else "accounts"
                    immudb_record, _ = self._record_audit_event(
                        app_user=app_user,
                        user_role=user_role,
                        action=analysis.action,
                        target_table=tenant_target,
                        query_text=logged_query,
                        execution_status="DENIED",
                        elapsed_ms=elapsed_ms,
                        is_sensitive=analysis.is_sensitive,
                        sensitive_fields=analysis.sensitive_fields_found,
                        client_ip=client_ip,
                        raw_query=query,
                        rows_affected=0,
                        base_role=base_role,
                        is_elevated=is_elevated,
                    )
                    raise AccessDeniedError(f"Access Denied: {denial_reason}", immudb_record=immudb_record)

        # Disallow non-admin personas from directly querying internal credential secrets
        if user_role.lower() != "admin":
            for secret in ("api_key", "password_hash"):
                if re.search(rf"\b{secret}\b", query, re.IGNORECASE):
                    denial_reason = f"Direct selection of internal credential secret '{secret}' is prohibited."
                    elapsed_ms = (time.perf_counter() - start_time) * 1000
                    immudb_record, _ = self._record_audit_event(
                        app_user=app_user,
                        user_role=user_role,
                        action=analysis.action,
                        target_table=target_str,
                        query_text=logged_query,
                        execution_status="DENIED",
                        elapsed_ms=elapsed_ms,
                        is_sensitive=True,
                        sensitive_fields=[secret],
                        client_ip=client_ip,
                        raw_query=query,
                        rows_affected=0,
                        evaluate_anomalies=False,
                    )
                    raise AccessDeniedError(f"Access Denied: {denial_reason}", immudb_record=immudb_record)

        # 3. Row-Level Security (RLS) Enforcement
        exec_query, is_scoped = apply_row_level_security(query, user_role, app_user)

        # 4. Atomic Execution + Pre-Commit Audit Logging on PostgreSQL
        is_writer = (user_role.lower() in ("admin", "employee", "writer"))
        read_only = not is_writer

        # Container populated inside pre-commit audit callback before PostgreSQL commits
        commit_state: Dict[str, Any] = {}

        def _pre_commit_audit(res_rows: List[Any], cols: List[str], aff: int) -> None:
            commit_state["elapsed_ms"] = (time.perf_counter() - start_time) * 1000
            masked_rows, is_m, masked_c = mask_tabular_results(cols, res_rows, user_role)
            sens_cols = [c for c in cols if any(s in c.lower() for s in ("ssn", "password", "secret", "api_key", "token", "card", "credit", "pan", "cvv"))]
            is_sens_eff = bool(analysis.is_sensitive or is_m or masked_c or sens_cols)
            sens_fields_eff = sorted(list(set(analysis.sensitive_fields_found + masked_c + sens_cols)))

            anom_list = AnomalyDetector.evaluate(
                query=query,
                rows_affected=aff,
                execution_status="SUCCESS",
                user_role=user_role,
                app_user=app_user,
                action=analysis.action,
                target_table=target_str,
                is_sensitive=is_sens_eff,
                base_role=base_role,
                is_elevated=is_elevated,
            )

            # Fail closed: if immutable ledger commit fails, raising here aborts & rolls back PostgreSQL!
            rec = self.immudb.append_audit_log(
                app_user=app_user,
                user_role=user_role,
                action=analysis.action,
                target_table=target_str,
                query_text=logged_query,
                execution_status="SUCCESS",
                execution_time_ms=round(commit_state["elapsed_ms"], 2),
                is_sensitive=is_sens_eff,
                sensitive_fields=sens_fields_eff,
                client_ip=client_ip,
                is_anomaly=bool(anom_list),
                anomalies=[a["name"] for a in anom_list],
                rows_affected=aff,
            )
            commit_state["masked_results"] = masked_rows
            commit_state["is_masked"] = is_m
            commit_state["masked_cols"] = masked_c
            commit_state["is_sensitive_effective"] = is_sens_eff
            commit_state["sensitive_fields_effective"] = sens_fields_eff
            commit_state["anomalies"] = anom_list
            commit_state["immudb_record"] = rec

        audit_commit_failed = False
        try:
            if hasattr(self.postgres, "execute_query_transactional"):
                def _guarded_hook(res_rows: List[Any], cols: List[str], aff: int) -> None:
                    nonlocal audit_commit_failed
                    try:
                        _pre_commit_audit(res_rows, cols, aff)
                    except Exception:
                        audit_commit_failed = True
                        raise

                results, columns, rows_affected = self.postgres.execute_query_transactional(
                    exec_query,
                    params,
                    read_only=read_only,
                    user_email=app_user,
                    user_role=user_role,
                    on_before_commit=_guarded_hook,
                )
            else:
                results, columns, rows_affected = self.postgres.execute_query(exec_query, params, read_only=read_only)
                _pre_commit_audit(results, columns, rows_affected)
        except Exception as e:
            if audit_commit_failed:
                raise QueryExecutionError(f"Audit logging failure (database transaction rolled back): {e}") from e

            elapsed_ms = (time.perf_counter() - start_time) * 1000
            error_rec: Dict[str, Any] = {}
            try:
                error_rec, _ = self._record_audit_event(
                    app_user=app_user,
                    user_role=user_role,
                    action=analysis.action,
                    target_table=target_str,
                    query_text=logged_query,
                    execution_status="ERROR",
                    elapsed_ms=elapsed_ms,
                    is_sensitive=analysis.is_sensitive,
                    sensitive_fields=analysis.sensitive_fields_found,
                    client_ip=client_ip,
                    rows_affected=0,
                    evaluate_anomalies=False,
                )
            except Exception as audit_err:
                logger.warning(f"Failed auditing ERROR event: {audit_err}")
            raise QueryExecutionError(str(e), immudb_record=error_rec) from e

        elapsed_ms = commit_state["elapsed_ms"]
        masked_results = commit_state["masked_results"]
        is_masked = commit_state["is_masked"]
        masked_cols = commit_state["masked_cols"]
        is_sensitive_effective = commit_state["is_sensitive_effective"]
        sensitive_fields_effective = commit_state["sensitive_fields_effective"]
        anomalies = commit_state["anomalies"]
        immudb_record = commit_state["immudb_record"]

        if anomalies:
            try:
                AlertDispatcher.dispatch_anomaly_alert(
                    app_user=app_user,
                    user_role=user_role,
                    anomalies=anomalies,
                    query=logged_query,
                    rows_affected=rows_affected,
                    execution_status="SUCCESS",
                    client_ip=client_ip,
                    immudb_log_id=immudb_record.get("id"),
                    target_table=target_str,
                )
            except Exception as alert_err:
                logger.warning(f"Failed dispatching anomaly alert for {app_user}: {alert_err}")

        # Redundant copy in PostgreSQL relational mirror
        try:
            self.postgres.write_audit_log(
                app_user=app_user,
                user_role=user_role,
                action=analysis.action,
                target_table=target_str,
                query_text=logged_query,
                execution_status="SUCCESS",
                immudb_log_id=immudb_record.get("id"),
                immudb_tx_id=immudb_record.get("immudb_tx_id"),
                immudb_tx_hash=immudb_record.get("immudb_tx_hash"),
                is_sensitive=is_sensitive_effective,
                rows_affected=rows_affected,
            )
        except Exception as pe_err:
            logger.warning(f"Could not write redundant success log to PostgreSQL: {pe_err}")

        return {
            "status": "SUCCESS",
            "results": masked_results,
            "columns": columns,
            "rows_affected": rows_affected,
            "execution_time_ms": round(elapsed_ms, 2),
            "is_sensitive": is_sensitive_effective,
            "sensitive_fields": sensitive_fields_effective,
            "is_masked": is_masked,
            "masked_fields": masked_cols,
            "is_scoped": is_scoped,
            "anomalies": anomalies,
            "log_id": immudb_record.get("id"),
            "tx_id": immudb_record.get("tx_id") or immudb_record.get("immudb_tx_id"),
            "ledger_tx_id": immudb_record.get("ledger_tx_id") or immudb_record.get("immudb_tx_id"),
            "ledger_verified": immudb_record.get("ledger_verified") or immudb_record.get("immudb_verified"),
            "ledger_tx_hash": immudb_record.get("ledger_tx_hash") or immudb_record.get("immudb_tx_hash"),
            "immudb_log_id": immudb_record.get("id"),
            "immudb_tx_id": immudb_record.get("immudb_tx_id"),
            "immudb_verified": immudb_record.get("immudb_verified"),
            "immudb_tx_hash": immudb_record.get("immudb_tx_hash"),
        }

    def get_audit_logs(
        self,
        limit: int = 20,
        source: str = "ledger",
        status: Optional[str] = None,
        user: Optional[str] = None,
        table: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Fetches audit logs.
        When filtering by status, user, or table, uses PostgreSQL's indexed relational store
        to guarantee instant (<50ms) lookups across all historical records.
        Defaults to cryptographic ledger for tamper-proof records, with PostgreSQL as fallback.
        """
        if status or user or table or source == "postgres":
            return self.postgres.get_audit_logs(limit=limit, status=status, user=user, table=table)
        if source in ("ledger", "immudb", "merkle"):
            logs = self.ledger.get_audit_logs(limit=limit)
            if logs:
                return logs
        return self.postgres.get_audit_logs(limit=limit, status=status, user=user, table=table)

    def verify_audit_log(self, log_id: int) -> Dict[str, Any]:
        """Validates cryptographic Merkle tree consistency proof from ledger."""
        return self.ledger.verify_audit_log(log_id)

    def get_ledger_state(self) -> Dict[str, Any]:
        """Fetches latest cryptographic Merkle root state."""
        return self.ledger.get_ledger_state()

    def close(self):
        """Releases all database connection pools and client sessions."""
        self.postgres.close()
        self.ledger.close()

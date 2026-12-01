"""
VaultDB Native Cryptographic Merkle Ledger Storage Adapter
Provides an append-only transaction ledger on local disk with continuous Merkle tree seals.

Acts as a drop-in replacement for ImmudbVault, executing natively in pure Python
without requiring external Go binaries or Docker daemons.
"""

import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.vault_db.core.merkle import MerkleTree

logger = logging.getLogger(__name__)

__all__ = ["MerkleVault", "MerkleTree"]


class MerkleVault:
    """
    Append-only disk ledger adapter secured by continuous Merkle tree seals.
    Guarantees immutable audit logging, inclusion proof generation, and tamper detection.
    """

    KEY_PREFIX: str = "audit:log:"
    COUNTER_KEY: str = "vaultdb:audit:counter"

    def __init__(self, data_dir: Optional[str] = None) -> None:
        """
        Initializes the native ledger directory and reconstructs the Merkle tree from disk.

        Args:
            data_dir: Path to directory where ledger records and state are stored.
                      Defaults to 'data/merkle_vault'.
        """
        self._is_default_dir: bool = data_dir is None
        self.base_dir = Path(data_dir or "data/merkle_vault")
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.ledger_file = self.base_dir / "audit_ledger.jsonl"
        self.state_file = self.base_dir / "ledger_state.json"

        self._lock = threading.Lock()
        self._tree = MerkleTree()
        self._counter: int = 0
        self._last_entry_id: int = 0
        self._file_offset: int = 0
        self._tamper_detected: bool = False
        self._journal_tamper_detected: bool = False
        self._truncation_detected: bool = False
        self._tampered_entries: List[int] = []
        self._require_signatures_from_id: int = 1
        self._load_ledger()

    def _ensure_connected(self) -> None:
        """Interface compatibility method for duck typing with ImmudbVault."""
        pass

    @staticmethod
    def _state_signature_payload(tx_id: int, root_hash: str, req_sig_from: int) -> bytes:
        """Canonical byte string signed by ledger_state.json HMAC."""
        return f"{tx_id}:{root_hash}:{req_sig_from}".encode("utf-8")

    def _validate_disk_entry(self, entry: Dict[str, Any], default_id: int) -> str:
        """
        Validates a JSONL disk entry's payload hash and HMAC signature,
        recording any detected tampering and returning the canonical leaf hash.
        """
        from src.vault_db.core.crypto import verify_signature

        entry_id = entry.get("id", default_id)
        payload = entry.get("payload")
        if payload:
            payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
            computed_hash = MerkleTree.hash_leaf(payload_bytes)
            stored_hash = entry.get("leaf_hash")
            if stored_hash and computed_hash != stored_hash:
                logger.error(
                    f"CRITICAL: Integrity failure at log #{entry_id}: "
                    f"stored={stored_hash}, computed={computed_hash}"
                )
                self._tamper_detected = True
                self._journal_tamper_detected = True
                self._tampered_entries.append(entry_id)

            stored_sig = entry.get("signature")
            if stored_sig:
                if not verify_signature(payload_bytes, stored_sig):
                    logger.error(f"CRITICAL: Invalid HMAC signature at log #{entry_id}!")
                    self._tamper_detected = True
                    self._journal_tamper_detected = True
                    self._tampered_entries.append(entry_id)
            elif isinstance(entry_id, int) and entry_id >= self._require_signatures_from_id:
                logger.error(f"CRITICAL: Missing required HMAC signature at log #{entry_id}!")
                self._tamper_detected = True
                self._journal_tamper_detected = True
                self._tampered_entries.append(entry_id)

            return computed_hash

        if entry.get("leaf_hash"):
            return entry["leaf_hash"]

        payload_copy = {k: v for k, v in entry.items() if k not in ("leaf_hash", "root_hash", "tx_id", "signature")}
        payload_bytes = json.dumps(payload_copy, sort_keys=True).encode("utf-8")
        return MerkleTree.hash_leaf(payload_bytes)

    def _verify_checkpoint_file(self, expected_count: int, current_root: str) -> bool:
        """Verifies persisted ledger_state.json against truncation, root divergence, and HMAC forgery."""
        if not self.state_file.exists():
            ok = expected_count == 0
            if not ok:
                self._tamper_detected = True
            return ok

        from src.vault_db.core.crypto import verify_signature

        try:
            with open(self.state_file, "r", encoding="utf-8") as sf:
                saved_state = json.load(sf)
        except Exception as e:
            logger.error(f"CRITICAL: Could not parse persisted checkpoint state: {e}")
            self._tamper_detected = True
            return False

        saved_tx = saved_state.get("tx_id", 0)
        saved_root = saved_state.get("root_hash")
        req_sig_from = saved_state.get("require_signatures_from_id", self._require_signatures_from_id)
        saved_hmac = saved_state.get("state_hmac")

        if saved_hmac:
            sig_payload = self._state_signature_payload(saved_tx, str(saved_root or ""), req_sig_from)
            if not verify_signature(sig_payload, saved_hmac):
                logger.error("CRITICAL: Checkpoint ledger_state.json HMAC signature verification failed!")
                self._tamper_detected = True
                return False
        elif expected_count > 0 and req_sig_from <= 1:
            logger.error("CRITICAL: Missing state_hmac on signed-era ledger_state.json!")
            self._tamper_detected = True
            return False

        # Re-sync before flagging truncation in case another process committed concurrently
        actual_count = self._last_entry_id if self._last_entry_id > 0 else expected_count
        if actual_count < saved_tx and self.ledger_file.exists():
            try:
                if self.ledger_file.stat().st_size > self._file_offset:
                    self._sync_ledger()
                    actual_count = self._last_entry_id if self._last_entry_id > 0 else self._counter
                    current_root = self._tree.get_root()
            except Exception as sync_err:
                logger.warning(f"Retry sync inside checkpoint verification failed: {sync_err}")

        if actual_count < saved_tx:
            logger.error(
                f"CRITICAL: Ledger journal truncation detected! "
                f"Persisted checkpoint expected at least {saved_tx} records, but only {actual_count} found on disk."
            )
            self._truncation_detected = True
            self._tamper_detected = True
            return False

        if actual_count == saved_tx and saved_root and current_root != saved_root:
            logger.error(
                f"CRITICAL: Ledger state root divergence detected! "
                f"Recomputed root: {current_root}, Checkpoint root: {saved_root}"
            )
            self._tamper_detected = True
            return False

        self._truncation_detected = False
        self._tamper_detected = self._journal_tamper_detected or bool(self._tampered_entries)
        return True

    def _sync_ledger(self) -> None:
        """
        Incrementally reads any complete new ledger entries appended by other processes or instances.
        Uses byte-exact binary offsets and stops before incomplete trailing lines.
        """
        if not self.ledger_file.exists():
            return

        try:
            current_size = self.ledger_file.stat().st_size
            if current_size < self._file_offset:
                self._load_ledger()
                return

            if current_size > self._file_offset:
                with open(self.ledger_file, "rb") as f:
                    f.seek(self._file_offset)
                    for raw_line in f:
                        if not raw_line.endswith(b"\n"):
                            # Another process has not finished writing the newline; wait for next sync
                            break
                        self._file_offset = f.tell()
                        line = raw_line.decode("utf-8", errors="replace").strip()
                        if not line:
                            continue
                        try:
                            entry = json.loads(line)
                            default_id = (self._last_entry_id or self._counter) + 1
                            leaf_hash = self._validate_disk_entry(entry, default_id)
                            self._tree.append_leaf(leaf_hash)
                            entry_id = entry.get("id", default_id)
                            if isinstance(entry_id, int):
                                self._last_entry_id = max(self._last_entry_id, entry_id)
                                self._counter = max(self._counter, entry_id)
                        except Exception as parse_err:
                            logger.warning(f"Skipping malformed synced ledger line: {parse_err}")
                            self._journal_tamper_detected = True
                            self._tamper_detected = True
                            continue
        except Exception as e:
            logger.warning(f"Error syncing ledger from disk: {e}")

    def _load_ledger(self) -> None:
        """
        Reads existing transaction records from append-only storage and
        reconstructs the Merkle tree state root in memory.
        Enforces strict payload re-hashing, HMAC verification, and signed checkpoint validation.
        """
        self._tamper_detected = False
        self._journal_tamper_detected = False
        self._truncation_detected = False
        self._tampered_entries = []
        self._last_entry_id = 0

        if self.state_file.exists():
            try:
                saved = json.loads(self.state_file.read_text(encoding="utf-8"))
                self._require_signatures_from_id = int(saved.get("require_signatures_from_id", 1))
            except Exception as exc:
                logger.warning(f"Could not read require_signatures_from_id from checkpoint: {exc}")
                self._require_signatures_from_id = 1
        else:
            self._require_signatures_from_id = 1

        leaf_hashes: List[str] = []
        count: int = 0
        last_entry_id: int = 0

        if self.ledger_file.exists():
            with open(self.ledger_file, "rb") as f:
                for raw_line in f:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        leaf_hash = self._validate_disk_entry(entry, count + 1)
                        leaf_hashes.append(leaf_hash)
                        entry_id = entry.get("id", count + 1)
                        if isinstance(entry_id, int):
                            last_entry_id = max(last_entry_id, entry_id)
                            count = max(count, entry_id)
                    except Exception as e:
                        logger.warning(f"Skipping malformed ledger line: {e}")
                        self._journal_tamper_detected = True
                        self._tamper_detected = True
                        continue
                self._file_offset = f.tell()
        else:
            self._file_offset = 0

        self._tree = MerkleTree(leaf_hashes)
        self._last_entry_id = last_entry_id

        # In production ledger, align append counter above existing PostgreSQL log_ids to prevent PK collision
        if self._is_default_dir:
            try:
                from src.vault_db.storage.postgres import PostgresStorage
                pg = PostgresStorage()
                if pg._pool:
                    pg_res, _, _ = pg.execute_query("SELECT MAX(log_id) FROM vault_audit.audit_logs;")
                    if pg_res and pg_res[0] and pg_res[0][0]:
                        count = max(count, int(pg_res[0][0]))
            except Exception as pg_err:
                logger.debug(f"PostgreSQL log_id alignment skipped during MerkleVault load: {pg_err}")

        self._counter = count
        self._verify_checkpoint_file(self._last_entry_id, self._tree.get_root())

        logger.info(
            f"MerkleVault active: {self._counter} records loaded. "
            f"Current Root: {self._tree.get_root()[:16]}... "
            f"(Tamper Detected: {self._tamper_detected}, Truncation: {self._truncation_detected})"
        )

    def _persist_state(self) -> None:
        """Atomically writes current ledger state metadata and HMAC seal to disk."""
        from src.vault_db.core.crypto import sign_payload

        checkpoint_tx = self._last_entry_id if self._last_entry_id > 0 else self._counter
        root = self._tree.get_root()
        sig_payload = self._state_signature_payload(checkpoint_tx, root, self._require_signatures_from_id)
        state_data = {
            "tx_id": checkpoint_tx,
            "root_hash": root,
            "require_signatures_from_id": self._require_signatures_from_id,
            "state_hmac": sign_payload(sig_payload),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "database": "native_merkle_ledger",
        }
        tmp_path = self.state_file.with_name(f".ledger_state.{os.getpid()}.{threading.get_ident()}.tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(state_data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self.state_file)

    def append_audit_log(
        self,
        app_user: str,
        user_role: str,
        action: str,
        target_table: str,
        query_text: str,
        execution_status: str,
        execution_time_ms: float = 0.0,
        is_sensitive: bool = False,
        sensitive_fields: Optional[List[str]] = None,
        client_ip: str = "127.0.0.1",
        is_anomaly: bool = False,
        anomalies: Optional[List[str]] = None,
        rows_affected: int = 0,
        **kwargs,
    ) -> Dict[str, Any]:
        """
        Cryptographically commits an audit log entry to the append-only ledger.
        Computes SHA-256 leaf digest, adds to Merkle tree, and persists to disk.

        Returns:
            Dictionary with audit metadata and cryptographic proof hashes.
        """
        with self._lock:
            self._sync_ledger()
            self._counter += 1
            log_id = self._counter
            iso_timestamp = datetime.now(timezone.utc).isoformat()

            from config.settings import settings
            from src.vault_db.core.crypto import sign_payload, verify_signature

            res_desc = f"{rows_affected} row(s) returned" if execution_status == "SUCCESS" else execution_status

            audit_payload = {
                "id": log_id,
                "timestamp": iso_timestamp,
                "app_user": app_user,
                "user": app_user,
                "user_role": user_role,
                "role": user_role,
                "action": action,
                "target_table": target_table,
                "table_accessed": target_table,
                "table": target_table,
                "query_text": query_text,
                "query": query_text,
                "execution_status": execution_status,
                "status": execution_status,
                "result": res_desc,
                "database": getattr(settings, "POSTGRES_DB", "postgres"),
                "rows_affected": rows_affected,
                "execution_time_ms": round(execution_time_ms, 3),
                "is_sensitive": is_sensitive,
                "sensitive_fields": sensitive_fields or [],
                "client_ip": client_ip,
                "is_anomaly": is_anomaly,
                "anomalies": anomalies or [],
            }

            # Serialize deterministically and compute RFC 6962 leaf hash + HMAC signature
            payload_bytes = json.dumps(audit_payload, sort_keys=True).encode("utf-8")
            leaf_hash = MerkleTree.hash_leaf(payload_bytes)
            signature = sign_payload(payload_bytes)
            master_root = self._tree.append_leaf(leaf_hash)

            disk_record = {
                "id": log_id,
                "tx_id": log_id,
                "leaf_hash": leaf_hash,
                "root_hash": master_root,
                "signature": signature,
                "payload": audit_payload,
            }

            # Append atomically as UTF-8 LF bytes so byte offsets match stat().st_size across processes
            record_bytes = (json.dumps(disk_record) + "\n").encode("utf-8")
            with open(self.ledger_file, "ab") as f:
                f.write(record_bytes)
                f.flush()
                self._file_offset = f.tell()

            self._last_entry_id = log_id
            self._persist_state()

            return {
                "id": log_id,
                "time": iso_timestamp,
                "timestamp": iso_timestamp,
                "user": app_user,
                "role": user_role,
                "action": action,
                "table": target_table,
                "table_accessed": target_table,
                "status": execution_status,
                "result": res_desc,
                "database": getattr(settings, "POSTGRES_DB", "postgres"),
                "query": query_text,
                "is_sensitive": is_sensitive,
                "tx_id": log_id,
                "ledger_tx_id": log_id,
                "ledger_verified": True,
                "ledger_tx_hash": master_root,
                "signature": signature,
                "immudb_tx_id": log_id,
                "immudb_verified": True,
                "immudb_tx_hash": master_root,
            }

    def verify_audit_log(self, log_id: int) -> Dict[str, Any]:
        """
        Performs mathematical Merkle inclusion proof verification on an individual log entry.
        Detects any byte modification, unauthorized deletion, or out-of-band tampering.

        Args:
            log_id: Transaction ID of the log record to verify.

        Returns:
            Dictionary detailing verification status, proof path length, and tamper diagnosis.
        """
        with self._lock:
            self._sync_ledger()
            target_entry: Optional[Dict[str, Any]] = None
            target_index: int = -1

            if self.ledger_file.exists():
                valid_idx = 0
                with open(self.ledger_file, "r", encoding="utf-8") as f:
                    for line in f:
                        if not line.strip():
                            continue
                        try:
                            entry = json.loads(line)
                            if entry.get("id") == log_id:
                                target_entry = entry
                                target_index = valid_idx
                                break
                            valid_idx += 1
                        except Exception:
                            valid_idx += 1
                            continue

            if not target_entry:
                return {
                    "log_id": log_id,
                    "verified": False,
                    "tamper_detected": True,
                    "error": f"Log #{log_id} not found in native ledger.",
                    "message": "Cryptographic verification failed: Record does not exist.",
                }

            # Recompute leaf hash from actual stored payload data
            payload = target_entry.get("payload") or {k: v for k, v in target_entry.items() if k not in ("leaf_hash", "root_hash", "tx_id", "signature")}
            payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
            actual_leaf_hash = MerkleTree.hash_leaf(payload_bytes)

            stored_leaf_hash = target_entry.get("leaf_hash")
            stored_signature = target_entry.get("signature")

            from src.vault_db.core.crypto import verify_signature
            if stored_signature:
                signature_valid = verify_signature(payload_bytes, stored_signature)
            elif log_id >= self._require_signatures_from_id:
                signature_valid = False
            else:
                signature_valid = True

            index = target_index if target_index >= 0 else (log_id - 1)
            proof = self._tree.get_audit_path(index)
            current_root = self._tree.get_root()

            # Mathematically verify inclusion against the current Merkle root AND signed checkpoint
            proof_valid = MerkleTree.verify_proof(actual_leaf_hash, proof, current_root)
            checkpoint_valid = self._verify_checkpoint_file(self._last_entry_id or self._counter, current_root)
            is_tampered = (
                (actual_leaf_hash != stored_leaf_hash)
                or not proof_valid
                or not signature_valid
                or not checkpoint_valid
                or self._tamper_detected
                or self._truncation_detected
                or (log_id in self._tampered_entries)
            )

            if not is_tampered:
                msg = "Cryptographic Merkle proof, HMAC signature, and signed checkpoint match server state. Record is authentic and untampered."
            elif not signature_valid:
                msg = "TAMPER DETECTED: Record HMAC-SHA256 signature is missing or invalid!"
            elif not checkpoint_valid or self._truncation_detected:
                msg = "TAMPER DETECTED: Ledger checkpoint state HMAC mismatch or truncation detected!"
            else:
                msg = "TAMPER DETECTED: Payload hash or Merkle root does not match ledger!"

            return {
                "log_id": log_id,
                "ledger_key": f"audit:log:{log_id}",
                "immudb_key": f"audit:log:{log_id}",
                "tx_id": log_id,
                "ledger_tx_id": log_id,
                "verified": not is_tampered,
                "tamper_detected": is_tampered,
                "signature_valid": signature_valid,
                "signature": stored_signature,
                "current_root_hash": current_root,
                "leaf_hash": actual_leaf_hash,
                "record": payload,
                "proof_path_length": len(proof),
                "message": msg,
            }

    def get_audit_logs(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """
        Retrieves historical audit entries in reverse-chronological order (newest first).

        Args:
            limit: Maximum records to return.
            offset: Number of latest records to skip.

        Returns:
            List of standardized audit log dictionaries.
        """
        with self._lock:
            self._sync_ledger()
            if not self.ledger_file.exists():
                return []

            from collections import deque
            needed = limit + offset
            tail_lines = deque(maxlen=needed)
            with open(self.ledger_file, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        tail_lines.append(line)

            all_entries: List[Dict[str, Any]] = []
            for line in reversed(tail_lines):
                try:
                    all_entries.append(json.loads(line))
                except Exception:
                    continue

            sliced = all_entries[offset : offset + limit]

            logs: List[Dict[str, Any]] = []
            for item in sliced:
                p = item.get("payload") or item
                logs.append({
                    "id": p.get("id", item.get("id")),
                    "time": p.get("timestamp"),
                    "timestamp": p.get("timestamp"),
                    "user": p.get("app_user") or p.get("user"),
                    "role": p.get("user_role") or p.get("role"),
                    "action": p.get("action"),
                    "table": p.get("target_table") or p.get("table"),
                    "table_accessed": p.get("target_table") or p.get("table") or p.get("table_accessed"),
                    "status": p.get("execution_status") or p.get("status"),
                    "result": p.get("result") or p.get("execution_status") or p.get("status"),
                    "database": p.get("database", "postgres"),
                    "query": p.get("query_text") or p.get("query"),
                    "is_sensitive": p.get("is_sensitive", False),
                    "tx_id": item.get("tx_id", item.get("id")),
                    "ledger_tx_id": item.get("tx_id", item.get("id")),
                    "immudb_tx_id": item.get("tx_id", item.get("id")),
                    "signature": item.get("signature"),
                    "is_anomaly": p.get("is_anomaly", False),
                    "anomalies": p.get("anomalies") or [],
                })
            return logs

    def get_ledger_state(self) -> Dict[str, Any]:
        """
        Returns the current cryptographic state of the Merkle ledger.

        Returns:
            Dictionary with database name, transaction counter, root hash, and verified status.
        """
        with self._lock:
            self._sync_ledger()
            root = self._tree.get_root()
            checkpoint_ok = self._verify_checkpoint_file(self._last_entry_id or self._counter, root)
            is_verified = (not self._tamper_detected) and (not self._truncation_detected) and checkpoint_ok
            return {
                "database": "native_merkle_ledger",
                "tx_id": self._counter,
                "root_hash": root,
                "verified": is_verified,
            }

    def close(self) -> None:
        """Persists final ledger state and releases locks."""
        self._persist_state()
        logger.info("MerkleVault closed successfully.")

"""
VaultDB Dynamic Data Masking Module
Redacts sensitive customer PII attributes (SSN) for non-admin roles and strips
credential secrets (password_hash, api_key) from all query results.
"""

import re
from typing import Any, List, Optional, Set, Tuple
from src.vault_db.core.crypto import decrypt_field

# Columns containing credentials or tokens that must NEVER be exposed to any user (even admin)
HIDDEN_COLUMNS: Set[str] = {"password_hash", "api_key"}


def strip_hidden_columns(
    columns: List[str],
    rows: List[List[Any]],
    extra_hidden: Optional[Set[str]] = None,
) -> Tuple[List[str], List[List[Any]]]:
    """
    Unconditionally strips security-sensitive credential columns (password_hash, api_key)
    and optional display-hidden columns from both column headers and row values.
    """
    deny_set = HIDDEN_COLUMNS | {s.lower() for s in (extra_hidden or set())}
    keep_indices = [i for i, col in enumerate(columns) if col.lower() not in deny_set]
    if len(keep_indices) == len(columns):
        return columns, rows

    new_columns = [columns[i] for i in keep_indices]
    new_rows = [[row[i] for i in keep_indices if i < len(row)] for row in rows]

    if isinstance(columns, list):
        columns[:] = new_columns

    return new_columns, new_rows


def mask_ssn(val: Any) -> str:
    """
    Decrypts AES-256-GCM ciphertext if encrypted at rest, then dynamically masks
    the Social Security Number to the standard '***-**-1234' redacted format.
    Guarantees raw ciphertexts (enc:gcm:...) are never leaked to non-admin roles.
    """
    if val is None:
        return None
    plain = decrypt_field(val)
    s = str(plain).strip()
    if s.startswith("enc:gcm:") or not s:
        return "***-**-****"
    # Extract trailing digits if present
    digits = re.sub(r'\D', '', s)
    if len(digits) >= 4:
        return f"***-**-{digits[-4:]}"
    elif len(s) >= 4:
        return f"***-**-{s[-4:]}"
    return "***-**-****"


def mask_query_text(query: str) -> str:
    """
    Sanitizes SQL query text by redacting embedded sensitive constants
    (SSNs, passwords, credentials) before committing entries into the audit log.
    Ensures raw sensitive parameters are never leaked in immutable audit ledgers.
    """
    if not query:
        return query
    q = query
    # Redact SSNs (e.g., 123-45-6789 -> ***-**-6789)
    q = re.sub(r'\b\d{3}-\d{2}-(\d{4})\b', r'***-**-\1', q)
    # Redact Passwords / Secrets / Tokens in WHERE clauses
    q = re.sub(r'\b(password|pwd|secret|api_key|token)\s*=\s*[\'"][^\'"]+[\'"]', r"\1='[REDACTED]'", q, flags=re.IGNORECASE)
    return q


def mask_tabular_results(
    columns: List[str],
    rows: List[List[Any]],
    user_role: str,
    allow_unmasked_ssn: Optional[bool] = None,
) -> Tuple[List[List[Any]], bool, List[str]]:
    """
    Evaluates result columns, strips hidden credential columns (password_hash, api_key),
    and dynamically masks SSNs for non-admin roles. Admin SSNs are decrypted but
    left unmasked unless the caller explicitly disables that access.
    Returns (masked_rows, was_masked, masked_column_names).
    """
    # 1. Strip hidden credentials (password_hash, api_key) for ALL roles
    columns, rows = strip_hidden_columns(columns, rows)

    # 2. Identify SSN columns requiring decryption or masking
    masked_cols = []
    mask_actions = {}
    decrypt_indices = []
    can_view_unmasked_ssn = (
        user_role.strip().lower() == "admin"
        and allow_unmasked_ssn is not False
    )

    for idx, col in enumerate(columns):
        col_lower = col.lower()
        if "ssn" in col_lower:
            if can_view_unmasked_ssn:
                decrypt_indices.append(idx)
            else:
                mask_actions[idx] = mask_ssn
                masked_cols.append(col)

    if not mask_actions and not decrypt_indices:
        return rows, False, []

    # 3. Apply decryption or masking transformations
    new_rows = []
    for row in rows:
        row_copy = list(row)
        for col_idx in decrypt_indices:
            if col_idx < len(row_copy) and row_copy[col_idx] is not None:
                row_copy[col_idx] = decrypt_field(row_copy[col_idx])
        for col_idx, masker in mask_actions.items():
            if col_idx < len(row_copy) and row_copy[col_idx] is not None:
                row_copy[col_idx] = masker(row_copy[col_idx])
        new_rows.append(row_copy)

    return new_rows, bool(mask_actions), masked_cols

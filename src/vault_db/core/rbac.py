"""
Role-Based Access Control (RBAC) Module
Enforces table-level and action-level policies based on authenticated user roles.
"""

from typing import Dict, List, Set, Tuple, Optional, Any


class AccessDeniedError(Exception):
    """Raised when an application user attempts an operation prohibited by RBAC policy."""
    def __init__(self, message: str, immudb_record: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.immudb_record = immudb_record or {}


class QueryExecutionError(Exception):
    """Raised when a query fails execution on the database (syntax error, unknown table, etc.)."""
    def __init__(self, message: str, immudb_record: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.immudb_record = immudb_record or {}


# Default role-to-table permissions
DEFAULT_ROLE_PERMISSIONS: Dict[str, Dict[str, Set[str]]] = {
    "customer": {
        "accounts": {"SELECT"},
        "transactions": {"SELECT"}
    },
    "employee": {
        "accounts": {"SELECT"},
        "transactions": {"SELECT", "UPDATE", "INSERT"}
    },
    "admin": {
        "*": {"SELECT", "INSERT", "UPDATE", "DELETE", "DDL"},
        "users": {"SELECT", "INSERT", "UPDATE", "DELETE", "DDL"},
        "accounts": {"SELECT", "INSERT", "UPDATE", "DELETE", "DDL"},
        "transactions": {"SELECT", "INSERT", "UPDATE", "DELETE", "DDL"},
        "audit_logs": {"SELECT"}
    },
    "auditor": {
        "*": {"SELECT"},
        "users": {"SELECT"},
        "accounts": {"SELECT"},
        "transactions": {"SELECT"},
        "audit_logs": {"SELECT"}
    },
    "writer": {
        "*": {"SELECT", "INSERT", "UPDATE"},
        "accounts": {"SELECT", "INSERT", "UPDATE"},
        "transactions": {"SELECT", "INSERT", "UPDATE"},
        "customers": {"SELECT", "INSERT", "UPDATE"},
        "orders": {"SELECT", "INSERT", "UPDATE"},
        "customer_orders": {"SELECT", "INSERT", "UPDATE"},
        "reports": {"SELECT", "INSERT", "UPDATE"}
    },
    "reader": {
        "*": {"SELECT"},
        "users": {"SELECT"},
        "accounts": {"SELECT"},
        "transactions": {"SELECT"},
        "customers": {"SELECT"},
        "orders": {"SELECT"},
        "customer_orders": {"SELECT"},
        "reports": {"SELECT"},
        "audit_logs": {"SELECT"}
    }
}


class RBACManager:
    """Manages role-based authorization for database operations."""

    def __init__(self, permissions: Optional[Dict[str, Dict[str, Set[str]]]] = None):
        self.permissions = permissions or DEFAULT_ROLE_PERMISSIONS

    def check_authorization(self, role: str, action: str, tables: List[str]) -> Tuple[bool, Optional[str]]:
        """
        Validates if the specified role is permitted to perform 'action' on all specified 'tables'.
        Supports explicit table names and wildcard '*' rules for arbitrary external schemas.
        Returns (is_allowed, denial_reason).
        """
        if action == "MULTI_STATEMENT":
            return False, "Multi-statement execution / stacked SQL injection is prohibited by security policy."

        role = role.lower()
        if role not in self.permissions:
            return False, f"Unknown or unauthorized role: '{role}'"

        allowed_tables = self.permissions[role]

        # For queries that don't target a specific table (e.g. SELECT 1, SELECT CURRENT_TIMESTAMP)
        if not tables:
            if action != "SELECT":
                if role != "admin":
                    return False, f"Role '{role}' is not permitted to perform {action} without explicit permissions"
            return True, None

        for table in tables:
            clean_table = table.lower()
            
            # Resolve allowed actions: specific table first, fallback to wildcard '*'
            if clean_table in allowed_tables:
                allowed_actions = allowed_tables[clean_table]
            elif "*" in allowed_tables:
                allowed_actions = allowed_tables["*"]
            else:
                return False, f"Role '{role}' is forbidden from accessing table '{clean_table}'"

            # Check action authorization
            base_action = "DDL" if action.startswith("DDL") else action

            if base_action not in allowed_actions and action not in allowed_actions:
                return False, f"Role '{role}' is not permitted to perform {action} on table '{clean_table}'"

        return True, None

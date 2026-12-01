"""
Unit Tests for RBAC Engine
"""

import pytest
from src.vault_db.core.rbac import RBACManager, DEFAULT_ROLE_PERMISSIONS


def test_customer_permissions():
    rbac = RBACManager()
    
    # Allowed
    allowed, _ = rbac.check_authorization("customer", "SELECT", ["accounts"])
    assert allowed is True
    
    allowed, _ = rbac.check_authorization("customer", "SELECT", ["transactions"])
    assert allowed is True

    # Denied
    allowed, reason = rbac.check_authorization("customer", "INSERT", ["transactions"])
    assert allowed is False
    assert "not permitted" in reason

    allowed, reason = rbac.check_authorization("customer", "SELECT", ["users"])
    assert allowed is False
    assert "forbidden" in reason


def test_employee_permissions():
    rbac = RBACManager()

    # Allowed
    allowed, _ = rbac.check_authorization("employee", "SELECT", ["accounts"])
    assert allowed is True

    allowed, _ = rbac.check_authorization("employee", "UPDATE", ["transactions"])
    assert allowed is True

    # Denied: Modifying balance
    allowed, reason = rbac.check_authorization("employee", "UPDATE", ["accounts"])
    assert allowed is False


def test_admin_permissions():
    rbac = RBACManager()

    for table in ["users", "accounts", "transactions"]:
        for action in ["SELECT", "INSERT", "UPDATE", "DELETE", "DDL:DROP"]:
            allowed, _ = rbac.check_authorization("admin", action, [table])
            assert allowed is True


def test_writer_permissions():
    rbac = RBACManager()
    # Allowed: modify customer + orders tables
    allowed, _ = rbac.check_authorization("writer", "SELECT", ["accounts"])
    assert allowed is True
    allowed, _ = rbac.check_authorization("writer", "INSERT", ["transactions"])
    assert allowed is True
    allowed, _ = rbac.check_authorization("writer", "UPDATE", ["customers"])
    assert allowed is True
    allowed, _ = rbac.check_authorization("writer", "UPDATE", ["orders"])
    assert allowed is True
    # Denied: Writer cannot DELETE or DROP tables
    allowed, _ = rbac.check_authorization("writer", "DELETE", ["customers"])
    assert allowed is False
    allowed, _ = rbac.check_authorization("writer", "DDL:DROP", ["accounts"])
    assert allowed is False


def test_reader_permissions():
    rbac = RBACManager()
    # Allowed SELECT from reports, accounts, users
    allowed, _ = rbac.check_authorization("reader", "SELECT", ["reports"])
    assert allowed is True
    allowed, _ = rbac.check_authorization("reader", "SELECT", ["accounts"])
    assert allowed is True
    allowed, _ = rbac.check_authorization("reader", "SELECT", ["users"])
    assert allowed is True
    # Denied UPDATE, INSERT, or DELETE (can only read)
    allowed, _ = rbac.check_authorization("reader", "UPDATE", ["reports"])
    assert allowed is False
    allowed, _ = rbac.check_authorization("reader", "INSERT", ["reports"])
    assert allowed is False
    allowed, _ = rbac.check_authorization("reader", "DELETE", ["reports"])
    assert allowed is False
    allowed, _ = rbac.check_authorization("reader", "UPDATE", ["accounts"])
    assert allowed is False
    allowed, _ = rbac.check_authorization("reader", "INSERT", ["transactions"])
    assert allowed is False


def test_sensitive_query_detection_fields():
    from src.vault_db.core.parser import SQLParser
    from src.vault_db.core.masking import mask_query_text

    # 1. Credit card detection
    a1 = SQLParser.analyze("SELECT credit_card FROM customers WHERE id = 123;")
    assert a1.is_sensitive is True
    assert "credit_card" in a1.sensitive_fields_found

    # 2. SSN detection
    a2 = SQLParser.analyze("SELECT ssn FROM accounts WHERE id = 1;")
    assert a2.is_sensitive is True
    assert "ssn" in a2.sensitive_fields_found

    # 3. Password detection
    a3 = SQLParser.analyze("SELECT password FROM users WHERE email = 'test@bank.com';")
    assert a3.is_sensitive is True
    assert "password" in a3.sensitive_fields_found

    # 4. Masking of credit card in query text
    masked_q = mask_query_text("SELECT * FROM accounts WHERE credit_card = '4111-2222-3333-4444';")
    assert "4111-2222-3333-4444" not in masked_q


def test_no_wildcard_for_writer_and_reader():
    """Writer and reader must be denied access to unassigned arbitrary tables (no '*' wildcard)."""
    rbac = RBACManager()
    allowed, _ = rbac.check_authorization("writer", "SELECT", ["payroll_secrets"])
    assert allowed is False
    allowed, _ = rbac.check_authorization("writer", "UPDATE", ["payroll_secrets"])
    assert allowed is False
    allowed, _ = rbac.check_authorization("reader", "SELECT", ["payroll_secrets"])
    assert allowed is False


def test_tokenizer_ignores_keywords_in_string_literals():
    """SQL lexical tokenizer must ignore table/DDL keywords appearing inside string literals."""
    from src.vault_db.core.parser import SQLParser

    analysis = SQLParser.analyze("SELECT name FROM app_data.accounts WHERE name = 'DROP TABLE users; FROM secrets';")
    assert analysis.action == "SELECT"
    assert analysis.tables == ["accounts"]




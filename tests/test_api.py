"""
API Endpoint Integration Tests
"""

from fastapi.testclient import TestClient
from src.vault_db.api.app import app
from src.vault_db.auth.jwt_handler import create_access_token

client = TestClient(app)


def get_auth_headers(email: str = "admin@bank.com", role: str = "admin") -> dict:
    """Helper creating valid JWT authorization headers for testing."""
    token = create_access_token({"sub": email, "role": role})
    return {"Authorization": f"Bearer {token}"}


def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["postgres"] == "healthy"
    assert data["immudb"] == "healthy"


def test_ledger_state_endpoint():
    response = client.get("/api/ledger-state")
    assert response.status_code == 200
    data = response.json()
    assert "root_hash" in data
    assert data["tx_id"] > 0


def test_execute_query_authorized():
    response = client.post(
        "/api/execute",
        headers=get_auth_headers("alice@bank.com", "customer"),
        json={
            "query": "SELECT * FROM app_data.accounts;"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "SUCCESS"
    assert data["immudb_verified"] is True
    assert data["immudb_tx_id"] is not None


def test_execute_query_denied():
    response = client.post(
        "/api/execute",
        headers=get_auth_headers("alice@bank.com", "customer"),
        json={
            "query": "DROP TABLE app_data.accounts;"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "DENIED"
    assert "Access Denied" in data["error"]


def test_execute_query_unauthenticated_and_forged_token_rejected():
    """Unauthenticated or forged-token /api/execute calls must return 401 and ignore client-supplied 'user'."""
    no_auth_resp = client.post(
        "/api/execute",
        json={
            "user": "admin@bank.com",
            "query": "SELECT * FROM app_data.accounts;",
        },
    )
    assert no_auth_resp.status_code == 401

    bad_token_resp = client.post(
        "/api/execute",
        headers={"Authorization": "Bearer forged.invalid.token"},
        json={
            "user": "admin@bank.com",
            "query": "SELECT * FROM app_data.accounts;",
        },
    )
    assert bad_token_resp.status_code == 401


def test_execute_query_ignores_client_supplied_user_spoofing():
    """Authenticated customer sending 'user': 'admin@bank.com' cannot escalate privileges."""
    response = client.post(
        "/api/execute",
        headers=get_auth_headers("alice@bank.com", "customer"),
        json={
            "user": "admin@bank.com",
            "query": "DROP TABLE app_data.accounts;",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "DENIED"
    assert "Access Denied" in data["error"]


def test_ssn_unmasked_only_for_authenticated_admin(monkeypatch):
    from src.vault_db.api.routes import query
    from src.vault_db.auth.dependencies import AuthenticatedUser, get_current_user
    from src.vault_db.core.masking import mask_tabular_results

    class StubEngine:
        def __init__(self):
            self.allow_unmasked_ssn = None

        def execute(
            self, query, params, app_user, client_ip, allow_unmasked_ssn=None
        ):
            self.allow_unmasked_ssn = allow_unmasked_ssn
            results, is_masked, masked_fields = mask_tabular_results(
                ["ssn"],
                [["123-45-6789"]],
                "admin" if allow_unmasked_ssn else "customer",
                allow_unmasked_ssn=allow_unmasked_ssn,
            )
            return {
                "results": results,
                "columns": ["ssn"],
                "is_sensitive": True,
                "is_masked": is_masked,
                "masked_fields": masked_fields,
            }

    engine = StubEngine()
    monkeypatch.setattr(query, "get_engine", lambda: engine)

    try:
        async def authenticated_admin():
            return AuthenticatedUser(
                email="admin@bank.com",
                role="admin",
                full_name="Admin",
            )

        app.dependency_overrides[get_current_user] = authenticated_admin
        admin_response = client.post(
            "/api/execute",
            headers={"Authorization": "Bearer test-token"},
            json={"user": "admin@bank.com", "query": "SELECT ssn FROM app_data.accounts;"},
        )
        assert admin_response.status_code == 200
        assert engine.allow_unmasked_ssn is True
        assert admin_response.json()["results"] == [["123-45-6789"]]

        app.dependency_overrides.clear()
        spoofed_admin_response = client.post(
            "/api/execute",
            json={"user": "admin@bank.com", "query": "SELECT ssn FROM app_data.accounts;"},
        )
        assert spoofed_admin_response.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_table_explorer_unmasks_ssn_only_for_authenticated_admin(monkeypatch):
    from src.vault_db.api.routes import audit
    from src.vault_db.auth.dependencies import AuthenticatedUser, get_current_user
    from src.vault_db.core.crypto import encrypt_field

    encrypted_ssn = encrypt_field("123-45-6789")

    class StubPostgres:
        def execute_query(self, sql, params=None):
            if "information_schema.tables" in sql:
                return [("app_data",)], [], None
            if "COUNT(*)" in sql:
                return [(1,)], [], None
            if "information_schema.columns" in sql:
                return [], [], None
            return [(encrypted_ssn,)], ["ssn"], None

    class StubEngine:
        postgres = StubPostgres()

    monkeypatch.setattr(audit, "get_engine", lambda: StubEngine())

    try:
        # Unauthenticated request must be rejected with 401
        unauth_resp = client.get("/api/tables/accounts?limit=1")
        assert unauth_resp.status_code == 401

        async def authenticated_auditor():
            return AuthenticatedUser(
                email="compliance.lead@bank.com",
                role="auditor",
                full_name="Helen Vance",
            )

        app.dependency_overrides[get_current_user] = authenticated_auditor
        masked_response = client.get(
            "/api/tables/accounts?limit=1",
            headers={"Authorization": "Bearer test-token"},
        )
        assert masked_response.status_code == 200
        assert masked_response.json()["rows"] == [["***-**-6789"]]

        async def authenticated_admin():
            return AuthenticatedUser(
                email="admin@bank.com",
                role="admin",
                full_name="Admin",
            )

        app.dependency_overrides[get_current_user] = authenticated_admin
        admin_response = client.get(
            "/api/tables/accounts?limit=1",
            headers={"Authorization": "Bearer test-token"},
        )
        assert admin_response.status_code == 200
        assert admin_response.json()["rows"] == [["123-45-6789"]]
    finally:
        app.dependency_overrides.clear()


def test_query_execution_error_is_audited():
    admin_headers = get_auth_headers("admin@bank.com", "admin")
    response = client.post(
        "/api/execute",
        headers=admin_headers,
        json={
            "query": "SELECT email, password FROM app_data.users;"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ERROR"
    assert data["immudb_log_id"] is not None
    assert data["immudb_tx_id"] is not None

    logs_response = client.get("/api/logs?limit=1", headers=admin_headers)
    assert logs_response.status_code == 200
    latest_log = logs_response.json()[0]
    assert latest_log["id"] == data["immudb_log_id"]
    assert latest_log["status"] == "ERROR"
    assert latest_log["rows_affected"] == 0


def test_query_returns_one_hundred_thousand_rows():
    response = client.post(
        "/api/execute",
        headers=get_auth_headers("admin@bank.com", "admin"),
        json={
            "query": "SELECT generate_series(1, 100000) AS row_num;"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "SUCCESS"
    assert data["rows_affected"] == 100000
    assert len(data["results"]) == 100000


def test_get_logs_endpoint():
    response = client.get("/api/logs?limit=5", headers=get_auth_headers("admin@bank.com", "admin"))
    assert response.status_code == 200
    logs = response.json()
    assert isinstance(logs, list)
    assert len(logs) > 0


def test_get_logs_accepts_15000_limit(monkeypatch):
    from src.vault_db.api.routes import audit

    records = [
        {"id": log_id, "action": "QUERY", "table": "accounts", "status": "SUCCESS", "is_anomaly": True}
        for log_id in range(1, 15001)
    ]

    class StubEngine:
        def get_audit_logs(self, limit, source):
            assert limit == 15050
            assert source == "immudb"
            return records

    monkeypatch.setattr(audit, "get_engine", lambda: StubEngine())

    response = client.get("/api/logs?limit=15000", headers=get_auth_headers("admin@bank.com", "admin"))

    assert response.status_code == 200
    assert len(response.json()) == 15000


def test_verify_log_endpoint():
    admin_headers = get_auth_headers("admin@bank.com", "admin")
    # Execute query to create synchronized test record across immudb and PostgreSQL
    exec_res = client.post(
        "/api/execute",
        headers=admin_headers,
        json={
            "query": "SELECT account_number FROM app_data.accounts LIMIT 1;"
        }
    )
    assert exec_res.status_code == 200
    log_id = exec_res.json()["immudb_log_id"]

    verify_res = client.get(f"/api/verify/{log_id}", headers=admin_headers)
    assert verify_res.status_code == 200
    vdata = verify_res.json()
    assert vdata["verified"] is True
    assert vdata["tamper_detected"] is False


def test_table_pagination_endpoint():
    response = client.get("/api/tables/accounts?limit=2&page=1", headers=get_auth_headers("admin@bank.com", "admin"))
    assert response.status_code == 200
    data = response.json()
    assert data["table"] == "accounts"
    assert "total_count" in data
    assert data["page"] == 1
    assert data["limit"] == 2
    assert "total_pages" in data
    assert len(data["rows"]) <= 2


def test_get_logs_with_filters():
    response = client.get("/api/logs?limit=10&time_range=7d&status=SUCCESS", headers=get_auth_headers("admin@bank.com", "admin"))
    assert response.status_code == 200
    logs = response.json()
    assert isinstance(logs, list)


def test_export_pdf_endpoint():
    response = client.get("/api/reports/pdf?table=accounts&limit=10", headers=get_auth_headers("admin@bank.com", "admin"))
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert len(response.content) > 1000


"""
API Endpoint Integration Tests
"""

from fastapi.testclient import TestClient
from src.vault_db.api.app import app

client = TestClient(app)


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
        json={
            "user": "alice@bank.com",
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
        json={
            "user": "alice@bank.com",
            "query": "DROP TABLE app_data.accounts;"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "DENIED"
    assert "Access Denied" in data["error"]


def test_query_execution_error_is_audited():
    response = client.post(
        "/api/execute",
        json={
            "user": "admin@bank.com",
            "query": "SELECT email, password FROM app_data.users;"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ERROR"
    assert data["immudb_log_id"] is not None
    assert data["immudb_tx_id"] is not None

    logs_response = client.get("/api/logs?limit=1")
    assert logs_response.status_code == 200
    latest_log = logs_response.json()[0]
    assert latest_log["id"] == data["immudb_log_id"]
    assert latest_log["status"] == "ERROR"
    assert latest_log["rows_affected"] == 0


def test_query_returns_one_hundred_thousand_rows():
    response = client.post(
        "/api/execute",
        json={
            "user": "admin@bank.com",
            "query": "SELECT generate_series(1, 100000) AS row_num;"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "SUCCESS"
    assert data["rows_affected"] == 100000
    assert len(data["results"]) == 100000


def test_get_logs_endpoint():
    response = client.get("/api/logs?limit=5")
    assert response.status_code == 200
    logs = response.json()
    assert isinstance(logs, list)
    assert len(logs) > 0


def test_verify_log_endpoint():
    # Execute query to create synchronized test record across immudb and PostgreSQL
    exec_res = client.post(
        "/api/execute",
        json={
            "user": "admin@bank.com",
            "query": "SELECT account_number FROM app_data.accounts LIMIT 1;"
        }
    )
    assert exec_res.status_code == 200
    log_id = exec_res.json()["immudb_log_id"]

    verify_res = client.get(f"/api/verify/{log_id}")
    assert verify_res.status_code == 200
    vdata = verify_res.json()
    assert vdata["verified"] is True
    assert vdata["tamper_detected"] is False


def test_table_pagination_endpoint():
    response = client.get("/api/tables/accounts?limit=2&page=1")
    assert response.status_code == 200
    data = response.json()
    assert data["table"] == "accounts"
    assert "total_count" in data
    assert data["page"] == 1
    assert data["limit"] == 2
    assert "total_pages" in data
    assert len(data["rows"]) <= 2


def test_get_logs_with_filters():
    response = client.get("/api/logs?limit=10&time_range=7d&status=SUCCESS")
    assert response.status_code == 200
    logs = response.json()
    assert isinstance(logs, list)


def test_export_pdf_endpoint():
    response = client.get("/api/reports/pdf?table=accounts&limit=10")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert len(response.content) > 1000


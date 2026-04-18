import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fluentbit_control.main import app
from fluentbit_control.services.fleet import FleetTracker
from fluentbit_control.services.rules import RulesManager

SAMPLE_RULES = [
    {"id": "err", "type": "regex", "pattern": "ERROR", "severity": "critical"}
]


@pytest.fixture
def rules_file(tmp_path: Path) -> Path:
    p = tmp_path / "rules.json"
    p.write_text(json.dumps(SAMPLE_RULES))
    return p


@pytest.fixture
def client(rules_file: Path) -> TestClient:
    app.state.fleet = FleetTracker()
    app.state.rules_manager = RulesManager(str(rules_file))
    app.state.rules_manager.load()
    return TestClient(app, raise_server_exceptions=True)


# ── /health ───────────────────────────────────────────────────────────────────

def test_health_ok(client: TestClient) -> None:
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 0
    assert "healthy" in data


# ── /agents ───────────────────────────────────────────────────────────────────

HEARTBEAT_BODY = {
    "agent_id": "agent-001",
    "hostname": "srv-prod-01",
    "fluent_bit_version": "3.1.0",
    "rules_version": "abc123",
}


def test_heartbeat_registers(client: TestClient) -> None:
    r = client.post("/agents/agent-001/heartbeat", json=HEARTBEAT_BODY)
    assert r.status_code == 200
    data = r.json()
    assert data["agent_id"] == "agent-001"
    assert data["state"] == "healthy"


def test_list_agents_empty(client: TestClient) -> None:
    r = client.get("/agents")
    assert r.status_code == 200
    assert r.json() == []


def test_list_agents_after_heartbeat(client: TestClient) -> None:
    client.post("/agents/agent-001/heartbeat", json=HEARTBEAT_BODY)
    r = client.get("/agents")
    assert len(r.json()) == 1


def test_get_agent_not_found(client: TestClient) -> None:
    r = client.get("/agents/nonexistent")
    assert r.status_code == 404


def test_get_agent_after_heartbeat(client: TestClient) -> None:
    client.post("/agents/agent-001/heartbeat", json=HEARTBEAT_BODY)
    r = client.get("/agents/agent-001")
    assert r.status_code == 200
    assert r.json()["hostname"] == "srv-prod-01"


def test_fleet_summary_counts(client: TestClient) -> None:
    for i in range(3):
        body = {**HEARTBEAT_BODY, "agent_id": f"agent-{i:03}", "hostname": f"srv-{i:03}"}
        client.post(f"/agents/agent-{i:03}/heartbeat", json=body)
    r = client.get("/agents/summary")
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 3
    assert data["healthy"] == 3


# ── /rules ────────────────────────────────────────────────────────────────────

def test_get_rules_returns_ruleset(client: TestClient) -> None:
    r = client.get("/rules")
    assert r.status_code == 200
    data = r.json()
    assert "version" in data
    assert len(data["rules"]) == 1
    assert data["rules"][0]["id"] == "err"


def test_get_rules_etag_header(client: TestClient) -> None:
    r = client.get("/rules")
    assert "etag" in r.headers


def test_get_rules_304_on_matching_etag(client: TestClient) -> None:
    r1 = client.get("/rules")
    etag = r1.headers["etag"]
    r2 = client.get("/rules", headers={"If-None-Match": etag})
    assert r2.status_code == 304


def test_update_rules(client: TestClient) -> None:
    new_rules = [{"id": "new", "type": "regex", "pattern": "CRIT", "severity": "critical"}]
    r = client.put("/rules", json=new_rules)
    assert r.status_code == 200
    data = r.json()
    assert data["rules"][0]["id"] == "new"


def test_update_rules_changes_etag(client: TestClient) -> None:
    r1 = client.get("/rules")
    etag1 = r1.headers["etag"]
    new_rules = [{"id": "changed", "type": "regex", "pattern": "X", "severity": "warning"}]
    client.put("/rules", json=new_rules)
    r2 = client.get("/rules")
    assert r2.headers["etag"] != etag1


def test_reload_rules(client: TestClient) -> None:
    r = client.post("/rules/reload")
    assert r.status_code == 200
    assert "version" in r.json()

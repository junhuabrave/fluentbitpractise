import asyncio
import json
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from fluentbit_control.models.agent import AgentHeartbeat, AgentState
from fluentbit_control.models.rule import Rule
from fluentbit_control.services.fleet import FleetTracker
from fluentbit_control.services.rules import RulesManager


# ── Fleet tracker ─────────────────────────────────────────────────────────────

@pytest.fixture
def fleet() -> FleetTracker:
    return FleetTracker()


@pytest.fixture
def heartbeat() -> AgentHeartbeat:
    return AgentHeartbeat(
        agent_id="agent-001",
        hostname="srv-prod-01",
        fluent_bit_version="3.1.0",
        rules_version="abc123",
    )


async def test_heartbeat_registers_agent(fleet: FleetTracker, heartbeat: AgentHeartbeat) -> None:
    status = await fleet.heartbeat(heartbeat)
    assert status.agent_id == "agent-001"
    assert status.state == AgentState.HEALTHY
    assert status.first_seen == status.last_seen


async def test_heartbeat_preserves_first_seen(fleet: FleetTracker, heartbeat: AgentHeartbeat) -> None:
    first = await fleet.heartbeat(heartbeat)
    await asyncio.sleep(0.01)
    second = await fleet.heartbeat(heartbeat)
    assert second.first_seen == first.first_seen
    assert second.last_seen > first.last_seen


async def test_get_all_returns_all_agents(fleet: FleetTracker) -> None:
    for i in range(5):
        await fleet.heartbeat(
            AgentHeartbeat(agent_id=f"agent-{i:03}", hostname=f"srv-{i:03}")
        )
    agents = await fleet.get_all()
    assert len(agents) == 5


async def test_get_unknown_agent_returns_none(fleet: FleetTracker) -> None:
    assert await fleet.get("nonexistent") is None


async def test_stale_state_after_ttl(fleet: FleetTracker, heartbeat: AgentHeartbeat) -> None:
    status = await fleet.heartbeat(heartbeat)
    now = datetime.now(timezone.utc)
    stale_time = now - timedelta(seconds=100)
    fleet._agents["agent-001"] = status.model_copy(update={"last_seen": stale_time})
    refreshed = await fleet.get("agent-001")
    assert refreshed is not None
    assert refreshed.state == AgentState.STALE


async def test_missing_state_after_double_ttl(fleet: FleetTracker, heartbeat: AgentHeartbeat) -> None:
    status = await fleet.heartbeat(heartbeat)
    now = datetime.now(timezone.utc)
    old_time = now - timedelta(seconds=200)
    fleet._agents["agent-001"] = status.model_copy(update={"last_seen": old_time})
    refreshed = await fleet.get("agent-001")
    assert refreshed is not None
    assert refreshed.state == AgentState.MISSING


async def test_purge_removes_very_old_agents(fleet: FleetTracker, heartbeat: AgentHeartbeat) -> None:
    status = await fleet.heartbeat(heartbeat)
    now = datetime.now(timezone.utc)
    ancient_time = now - timedelta(seconds=300)
    fleet._agents["agent-001"] = status.model_copy(update={"last_seen": ancient_time})
    purged = await fleet.purge_missing()
    assert purged == 1
    assert await fleet.get("agent-001") is None


async def test_summary_counts_by_state(fleet: FleetTracker) -> None:
    now = datetime.now(timezone.utc)
    for i in range(3):
        hb = AgentHeartbeat(agent_id=f"healthy-{i}", hostname=f"h{i}")
        await fleet.heartbeat(hb)

    stale_hb = AgentHeartbeat(agent_id="stale-0", hostname="s0")
    stale_status = await fleet.heartbeat(stale_hb)
    fleet._agents["stale-0"] = stale_status.model_copy(
        update={"last_seen": now - timedelta(seconds=100)}
    )

    summary = await fleet.summary()
    assert summary.healthy == 3
    assert summary.stale == 1
    assert summary.total == 4


# ── Rules manager ─────────────────────────────────────────────────────────────

SAMPLE_RULES = [
    {
        "id": "test-error",
        "type": "regex",
        "pattern": "ERROR",
        "severity": "critical",
    }
]


@pytest.fixture
def rules_file(tmp_path: Path) -> Path:
    p = tmp_path / "rules.json"
    p.write_text(json.dumps(SAMPLE_RULES))
    return p


def test_load_parses_rules(rules_file: Path) -> None:
    mgr = RulesManager(str(rules_file))
    ruleset = mgr.load()
    assert len(ruleset.rules) == 1
    assert ruleset.rules[0].id == "test-error"
    assert ruleset.version != ""


def test_get_returns_cached_ruleset(rules_file: Path) -> None:
    mgr = RulesManager(str(rules_file))
    rs1, etag1 = mgr.get()
    rs2, etag2 = mgr.get()
    assert rs1 is rs2
    assert etag1 == etag2


def test_etag_format(rules_file: Path) -> None:
    mgr = RulesManager(str(rules_file))
    _, etag = mgr.get()
    assert etag.startswith('"') and etag.endswith('"')


def test_update_writes_and_reloads(rules_file: Path) -> None:
    mgr = RulesManager(str(rules_file))
    mgr.load()
    new_rules = [Rule(id="new-rule", type="regex", pattern="WARN", severity="warning")]
    updated = mgr.update(new_rules)
    assert len(updated.rules) == 1
    assert updated.rules[0].id == "new-rule"


def test_update_changes_version(rules_file: Path) -> None:
    mgr = RulesManager(str(rules_file))
    _, etag_before = mgr.get()
    new_rules = [Rule(id="different", type="regex", pattern="CRIT", severity="critical")]
    mgr.update(new_rules)
    _, etag_after = mgr.get()
    assert etag_before != etag_after

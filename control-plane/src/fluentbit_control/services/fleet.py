import asyncio
from datetime import datetime, timezone

from ..core.settings import settings
from ..core.telemetry import agents_active, agents_missing, agents_stale, heartbeats_total
from ..models.agent import AgentHeartbeat, AgentState, AgentStatus, FleetSummary


class FleetTracker:
    def __init__(self) -> None:
        self._agents: dict[str, AgentStatus] = {}
        self._lock = asyncio.Lock()

    async def heartbeat(self, hb: AgentHeartbeat) -> AgentStatus:
        now = datetime.now(timezone.utc)
        async with self._lock:
            existing = self._agents.get(hb.agent_id)
            status = AgentStatus(
                agent_id=hb.agent_id,
                hostname=hb.hostname,
                state=AgentState.HEALTHY,
                fluent_bit_version=hb.fluent_bit_version,
                rules_version=hb.rules_version,
                active_inputs=hb.active_inputs,
                active_outputs=hb.active_outputs,
                records_processed=hb.records_processed,
                errors=hb.errors,
                last_seen=now,
                first_seen=existing.first_seen if existing else now,
            )
            self._agents[hb.agent_id] = status
        heartbeats_total.labels(hostname=hb.hostname).inc()
        return status

    def _compute_state(self, status: AgentStatus, now: datetime) -> AgentState:
        age = (now - status.last_seen).total_seconds()
        if age > settings.agent_ttl_seconds * 2:
            return AgentState.MISSING
        if age > settings.agent_ttl_seconds:
            return AgentState.STALE
        return AgentState.HEALTHY

    async def get_all(self) -> list[AgentStatus]:
        now = datetime.now(timezone.utc)
        async with self._lock:
            return [
                s.model_copy(update={"state": self._compute_state(s, now)})
                for s in self._agents.values()
            ]

    async def get(self, agent_id: str) -> AgentStatus | None:
        now = datetime.now(timezone.utc)
        async with self._lock:
            s = self._agents.get(agent_id)
            if s is None:
                return None
            return s.model_copy(update={"state": self._compute_state(s, now)})

    async def summary(self) -> FleetSummary:
        agents = await self.get_all()
        healthy = sum(1 for a in agents if a.state == AgentState.HEALTHY)
        stale = sum(1 for a in agents if a.state == AgentState.STALE)
        missing = sum(1 for a in agents if a.state == AgentState.MISSING)
        agents_active.set(healthy)
        agents_stale.set(stale)
        agents_missing.set(missing)
        return FleetSummary(total=len(agents), healthy=healthy, stale=stale, missing=missing)

    async def purge_missing(self) -> int:
        cutoff_age = settings.agent_ttl_seconds * 3
        now = datetime.now(timezone.utc)
        async with self._lock:
            before = len(self._agents)
            self._agents = {
                k: v
                for k, v in self._agents.items()
                if (now - v.last_seen).total_seconds() <= cutoff_age
            }
            return before - len(self._agents)

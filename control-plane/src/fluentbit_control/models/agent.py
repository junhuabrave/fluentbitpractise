from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class AgentState(StrEnum):
    HEALTHY = "healthy"
    STALE = "stale"
    MISSING = "missing"


class AgentHeartbeat(BaseModel):
    agent_id: str
    hostname: str
    fluent_bit_version: str = "unknown"
    rules_version: str = "unknown"
    active_inputs: int = 0
    active_outputs: int = 0
    records_processed: int = 0
    errors: int = 0


class AgentStatus(BaseModel):
    agent_id: str
    hostname: str
    state: AgentState
    fluent_bit_version: str
    rules_version: str
    active_inputs: int
    active_outputs: int
    records_processed: int
    errors: int
    last_seen: datetime
    first_seen: datetime


class FleetSummary(BaseModel):
    total: int
    healthy: int
    stale: int
    missing: int

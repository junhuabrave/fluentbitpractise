from fastapi import APIRouter, Depends, HTTPException
from opentelemetry import trace

from ..dependencies import get_fleet
from ..models.agent import AgentHeartbeat, AgentStatus, FleetSummary
from ..services.fleet import FleetTracker

router = APIRouter(prefix="/agents", tags=["agents"])
tracer = trace.get_tracer(__name__)


@router.post("/{agent_id}/heartbeat", response_model=AgentStatus)
async def heartbeat(
    agent_id: str,
    body: AgentHeartbeat,
    fleet: FleetTracker = Depends(get_fleet),
) -> AgentStatus:
    with tracer.start_as_current_span("agent.heartbeat") as span:
        span.set_attribute("agent.id", agent_id)
        span.set_attribute("agent.hostname", body.hostname)
        body = body.model_copy(update={"agent_id": agent_id})
        return await fleet.heartbeat(body)


@router.get("", response_model=list[AgentStatus])
async def list_agents(fleet: FleetTracker = Depends(get_fleet)) -> list[AgentStatus]:
    return await fleet.get_all()


@router.get("/summary", response_model=FleetSummary)
async def fleet_summary(fleet: FleetTracker = Depends(get_fleet)) -> FleetSummary:
    return await fleet.summary()


@router.get("/{agent_id}", response_model=AgentStatus)
async def get_agent(
    agent_id: str, fleet: FleetTracker = Depends(get_fleet)
) -> AgentStatus:
    agent = await fleet.get(agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    return agent

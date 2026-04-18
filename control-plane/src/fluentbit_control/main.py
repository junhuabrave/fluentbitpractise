import asyncio
import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

import structlog
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from prometheus_client import make_asgi_app

from .api.agents import router as agents_router
from .api.rules import router as rules_router
from .core.settings import settings
from .core.telemetry import setup_tracing
from .models.agent import FleetSummary
from .services.fleet import FleetTracker
from .services.rules import RulesManager

structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer(),
    ],
)
log = structlog.get_logger()


async def _purge_loop(fleet: FleetTracker) -> None:
    while True:
        await asyncio.sleep(60)
        purged = await fleet.purge_missing()
        if purged:
            log.info("purged_stale_agents", count=purged)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    setup_tracing()

    fleet = FleetTracker()
    rules_manager = RulesManager(settings.rules_path)
    rules_manager.load()

    app.state.fleet = fleet
    app.state.rules_manager = rules_manager

    task = asyncio.create_task(_purge_loop(fleet))
    log.info("control_plane_started", host=settings.host, port=settings.port)
    yield
    task.cancel()
    log.info("control_plane_stopped")


app = FastAPI(
    title="Fluent Bit Control Plane",
    description="Fleet management for Fluent Bit log scrapers at scale",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(agents_router)
app.include_router(rules_router)
app.mount("/metrics", make_asgi_app())

FastAPIInstrumentor.instrument_app(app)


@app.get("/health", response_model=FleetSummary, tags=["observability"])
async def health() -> FleetSummary:
    return await app.state.fleet.summary()


def serve() -> None:
    uvicorn.run(
        "fluentbit_control.main:app",
        host=settings.host,
        port=settings.port,
        log_config=None,
    )


if __name__ == "__main__":
    serve()

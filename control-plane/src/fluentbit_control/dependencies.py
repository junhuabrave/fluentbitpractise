from fastapi import Request

from .services.fleet import FleetTracker
from .services.rules import RulesManager


def get_fleet(request: Request) -> FleetTracker:
    return request.app.state.fleet  # type: ignore[no-any-return]


def get_rules_manager(request: Request) -> RulesManager:
    return request.app.state.rules_manager  # type: ignore[no-any-return]

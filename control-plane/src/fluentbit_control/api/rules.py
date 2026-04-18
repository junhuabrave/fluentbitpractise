from fastapi import APIRouter, Depends, HTTPException, Request, Response
from opentelemetry import trace

from ..dependencies import get_rules_manager
from ..models.rule import Rule, RuleSet
from ..services.rules import RulesManager

router = APIRouter(prefix="/rules", tags=["rules"])
tracer = trace.get_tracer(__name__)


@router.get("", response_model=RuleSet)
async def get_rules(
    request: Request,
    response: Response,
    mgr: RulesManager = Depends(get_rules_manager),
) -> RuleSet | Response:
    ruleset, etag = mgr.get()
    if request.headers.get("If-None-Match") == etag:
        return Response(status_code=304)
    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = "max-age=30, must-revalidate"
    return ruleset


@router.put("", response_model=RuleSet)
async def update_rules(
    rules: list[Rule],
    mgr: RulesManager = Depends(get_rules_manager),
) -> RuleSet:
    with tracer.start_as_current_span("rules.update") as span:
        span.set_attribute("rules.count", len(rules))
        try:
            return mgr.update(rules)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/reload", response_model=RuleSet)
async def reload_rules(mgr: RulesManager = Depends(get_rules_manager)) -> RuleSet:
    try:
        return mgr.load()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

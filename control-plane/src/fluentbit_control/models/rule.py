from pydantic import BaseModel


class Rule(BaseModel):
    id: str
    type: str
    pattern: str
    severity: str
    source_filter: list[str] = []
    tags: list[str] = []
    runbook_url: str = ""
    owner_team: str = ""
    count: int | None = None
    window_seconds: int | None = None
    silence_seconds: int | None = None


class RuleSet(BaseModel):
    version: str
    rules: list[Rule]

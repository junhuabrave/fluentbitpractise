import hashlib
import json
from pathlib import Path

from ..core.telemetry import rules_loaded, rules_version_info
from ..models.rule import Rule, RuleSet

_prev_version: str = ""


class RulesManager:
    def __init__(self, rules_path: str) -> None:
        self._path = Path(rules_path)
        self._ruleset: RuleSet | None = None
        self._etag: str = ""

    def load(self) -> RuleSet:
        global _prev_version
        raw_bytes = self._path.read_bytes()
        version = hashlib.sha256(raw_bytes).hexdigest()[:12]
        rules = [Rule.model_validate(r) for r in json.loads(raw_bytes)]
        self._ruleset = RuleSet(version=version, rules=rules)
        self._etag = f'"{version}"'

        rules_loaded.set(len(rules))
        if version != _prev_version:
            if _prev_version:
                rules_version_info.labels(version=_prev_version).set(0)
            rules_version_info.labels(version=version).set(1)
            _prev_version = version

        return self._ruleset

    def get(self) -> tuple[RuleSet, str]:
        if self._ruleset is None:
            self.load()
        assert self._ruleset is not None
        return self._ruleset, self._etag

    def update(self, rules: list[Rule]) -> RuleSet:
        payload = [r.model_dump(exclude_none=True) for r in rules]
        self._path.write_text(json.dumps(payload, indent=2))
        return self.load()

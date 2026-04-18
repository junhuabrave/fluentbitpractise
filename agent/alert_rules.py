import hashlib
import json
import os
import time
import urllib.request
import uuid

RULES_PATH = os.path.join(os.path.dirname(__file__), "rules.json")
RULES_URL = os.getenv("FB_RULES_URL")          # e.g. http://control-plane:8080/rules
CONTROL_URL = os.getenv("FB_CONTROL_URL")       # e.g. http://control-plane:8080
AGENT_ID = os.getenv("FB_AGENT_ID", str(uuid.uuid4()))
HOSTNAME = os.getenv("HOSTNAME", "")
FB_VERSION = os.getenv("FB_VERSION", "unknown")

_rules: list = []
_rules_version: str = ""
_rules_mtime: float = 0.0
_last_fetch: float = -999.0
_FETCH_INTERVAL = 30

_windows: dict = {}
_last_seen: dict = {}


def _fetch_remote(url: str) -> tuple[list, str]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read())
        return data["rules"], data["version"]


def _load_local() -> tuple[list, str]:
    with open(RULES_PATH) as f:
        rules = json.load(f)
    version = f"{os.path.getmtime(RULES_PATH):.0f}"
    return rules, version


def get_rules() -> list:
    global _rules, _rules_version, _rules_mtime, _last_fetch
    now = time.monotonic()

    if RULES_URL:
        if not _rules or now - _last_fetch >= _FETCH_INTERVAL:
            try:
                rules, version = _fetch_remote(RULES_URL)
                if version != _rules_version:
                    _rules, _rules_version = rules, version
                _last_fetch = now
            except Exception:
                if not _rules and os.path.exists(RULES_PATH):
                    _rules, _rules_version = _load_local()
        return _rules

    mtime = os.path.getmtime(RULES_PATH)
    if mtime != _rules_mtime:
        _rules, _rules_version = _load_local()
        _rules_mtime = mtime
    return _rules


def _send_heartbeat(ts: float) -> None:
    if not CONTROL_URL:
        return
    payload = json.dumps({
        "agent_id": AGENT_ID,
        "hostname": HOSTNAME,
        "fluent_bit_version": FB_VERSION,
        "rules_version": _rules_version,
    }).encode()
    url = f"{CONTROL_URL}/agents/{AGENT_ID}/heartbeat"
    req = urllib.request.Request(
        url, data=payload, method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        urllib.request.urlopen(req, timeout=3)
    except Exception:
        pass


_last_heartbeat: float = -999.0
_HEARTBEAT_INTERVAL = 30


def fingerprint(rule_id: str, source_path: str) -> str:
    raw = f"{rule_id}:{source_path}"
    return hashlib.sha1(raw.encode()).hexdigest()[:16]


def iso_now(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def source_matches(rule: dict, source_id: str) -> bool:
    allowed = rule.get("source_filter", [])
    return not allowed or source_id in allowed


def make_alert(rule: dict, record: dict, ts: float, match_count: int = 1) -> dict:
    return {
        "alert_id":      str(uuid.uuid4()),
        "rule_id":       rule["id"],
        "rule_type":     rule["type"],
        "severity":      rule["severity"],
        "status":        "firing",
        "matched_line":  record.get("log") or record.get("message", ""),
        "match_count":   match_count,
        "source_path":   record.get("source_path", ""),
        "source_id":     record.get("source_id", ""),
        "host":          record.get("host", HOSTNAME),
        "detected_time": iso_now(ts),
        "fingerprint":   fingerprint(rule["id"], record.get("source_path", "")),
        "tags":          rule.get("tags", []),
        "runbook_url":   rule.get("runbook_url", ""),
        "owner_team":    rule.get("owner_team", ""),
    }


def eval_regex(rule, record, ts):
    line = record.get("log") or record.get("message", "")
    if rule["pattern"] in line:
        return make_alert(rule, record, ts)
    return None


def eval_threshold(rule, record, ts):
    key = f"{rule['id']}:{record.get('source_id','')}:{record.get('source_path','')}"
    line = record.get("log") or record.get("message", "")
    cutoff = ts - rule["window_seconds"]
    bucket = [t for t in _windows.get(key, []) if t > cutoff]
    if rule["pattern"] in line:
        bucket.append(ts)
    _windows[key] = bucket
    if len(bucket) >= rule["count"]:
        _windows[key] = []
        return make_alert(rule, record, ts, match_count=len(bucket))
    return None


def eval_absence(rule, record, ts):
    key = f"{rule['id']}:{record.get('source_id','')}:{record.get('source_path','')}"
    line = record.get("log") or record.get("message", "")
    if rule["pattern"] in line:
        _last_seen[key] = ts
        return None
    last = _last_seen.get(key, ts - rule["silence_seconds"] - 1)
    if (ts - last) > rule["silence_seconds"]:
        _last_seen[key] = ts
        return make_alert(rule, record, ts)
    return None


EVALUATORS = {
    "regex":     eval_regex,
    "threshold": eval_threshold,
    "absence":   eval_absence,
}


def evaluate(tag: str, timestamp: float, record: dict) -> tuple:
    global _last_heartbeat
    now = time.monotonic()
    if now - _last_heartbeat >= _HEARTBEAT_INTERVAL:
        _send_heartbeat(timestamp)
        _last_heartbeat = now

    rules = get_rules()
    source_id = record.get("source_id", "")
    for rule in rules:
        if not source_matches(rule, source_id):
            continue
        evaluator = EVALUATORS.get(rule["type"])
        if not evaluator:
            continue
        alert = evaluator(rule, record, timestamp)
        if alert:
            return 1, timestamp, alert
    return -1, 0, {}


if not RULES_URL:
    get_rules()

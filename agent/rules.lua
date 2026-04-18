return {
  { id = "error-pls-call", type = "regex", pattern = "ERROR, pls call", severity = "critical", source_filter = {}, tags = {"vartmp", "critical"}, runbook_url = "https://wiki.internal/runbooks/error-pls-call", owner_team = "platform-infra" },
  { id = "error-burst", type = "threshold", pattern = "ERROR", count = 5, window_seconds = 30, severity = "warning", source_filter = {}, tags = {"vartmp", "burst"}, runbook_url = "https://wiki.internal/runbooks/error-burst", owner_team = "platform-infra" },
  { id = "heartbeat-missing", type = "absence", pattern = "HEARTBEAT OK", silence_seconds = 60, severity = "critical", source_filter = {"app-c"}, tags = {"heartbeat"}, runbook_url = "https://wiki.internal/runbooks/heartbeat", owner_team = "platform-infra" },
}

# Fluent Bit log monitoring and alerting

A flexible, production-ready log monitoring pipeline built on Fluent Bit with a Python rule engine. Watches all files under `/var/tmp` (and any other configured paths), evaluates configurable alert rules against every ingested line, and dispatches normalised alert events to PagerDuty, Slack, or any HTTP sink — in real time.

---

## Architecture overview

```
Log sources
  ├── App A / B  (plain text, size or date rotation)   → tail plugin
  ├── App C      (binary, needs decoder subprocess)    → exec_watcher plugin
  └── App N…     (systemd, syslog, …)                  → systemd / syslog plugin
        │
        ▼
  Parser filter        extract structured fields (timestamp, level, pid, message)
        │
        ▼
  Modify filter        stamp static metadata per source (host, source_id, service, owner_team)
        │
        ▼
  Rule engine filter ──── alert_rules.py  ─────── rules.json
    (Python or Lua)    └── alert_rules.lua ─────── rules.lua   (generated)
    • regex match
    • threshold sliding window
    • absence / heartbeat detection
        │
        │  non-matching lines → dropped (return code -1)
        │  matching lines     → normalised alert event
        ▼
  Rewrite tag filter   alert.critical / alert.warning / alert.info
        │
        ▼
  Output match rules
    ├── alert.critical  → PagerDuty Events API v2
    ├── alert.*         → Slack webhook
    └── alert.*         → S3 archive / Elasticsearch
```

---

## Repository layout

```
.
├── fluent-bit.conf       Production pipeline config (Python filter, all outputs)
├── local-dev.conf        Local dev config — Python filter, stdout only
├── local-dev-lua.conf    Local dev config — Lua filter, stdout only
├── parsers.conf          Log format parsers (regex, JSON)
│
├── alert_rules.py        Python rule engine  (production default)
├── alert_rules.lua       Lua rule engine     (no external dependencies)
│
├── rules.json            Alert rule definitions — source of truth
├── rules.lua             Lua-format rules compiled from rules.json (do not edit by hand)
├── gen_rules_lua.py      Script: regenerates rules.lua from rules.json
│
├── test_alert_rules.py   Unit tests — rule engine logic (8 tests)
└── test_rotation.py      Integration tests — file rotation scenarios (5 tests)
```

---

## Normalised alert event

Every alert that passes through the pipeline carries this structure:

```json
{
  "alert_id":       "a3f9c1d2-8b4e-4f1a-9c6d-2e7f0a1b3c5d",
  "rule_id":        "error-pls-call",
  "rule_type":      "regex",
  "severity":       "critical",
  "status":         "firing",
  "matched_line":   "ERROR, pls call — payment service OOM",
  "match_count":    1,
  "source_path":    "/var/tmp/payment/payment.log",
  "source_id":      "vartmp",
  "host":           "srv-prod-04",
  "detected_time":  "2026-04-14T09:12:34Z",
  "fingerprint":    "f63030e675860d37",
  "tags":           ["vartmp", "critical"],
  "runbook_url":    "https://wiki.internal/runbooks/error-pls-call",
  "owner_team":     "platform-infra"
}
```

`fingerprint` is a stable hash of `rule_id + source_path`. Use it as the PagerDuty dedup key so repeated firings of the same condition update one incident rather than opening a new one.

---

## Rule types

Rules are defined in `rules.json` and hot-reloaded whenever the file changes on disk — no Fluent Bit restart needed.

### Regex

Fires when a log line contains a fixed string or matches a pattern.

```json
{
  "id":            "error-pls-call",
  "type":          "regex",
  "pattern":       "ERROR, pls call",
  "severity":      "critical",
  "source_filter": [],
  "tags":          ["vartmp", "critical"],
  "runbook_url":   "https://wiki.internal/runbooks/error-pls-call",
  "owner_team":    "platform-infra"
}
```

`source_filter` is a list of `source_id` values the rule applies to. An empty list means all sources.

### Threshold

Fires when N or more pattern matches occur within a sliding time window.

```json
{
  "id":             "error-burst",
  "type":           "threshold",
  "pattern":        "ERROR",
  "count":          5,
  "window_seconds": 30,
  "severity":       "warning",
  "source_filter":  []
}
```

The window resets after firing, preventing alert storms.

### Absence

Fires when an expected pattern has *not* been seen for longer than `silence_seconds`. Useful for heartbeat and watchdog monitoring.

```json
{
  "id":              "heartbeat-missing",
  "type":            "absence",
  "pattern":         "HEARTBEAT OK",
  "silence_seconds": 120,
  "severity":        "critical",
  "source_filter":   ["app-c"]
}
```

---

## File rotation handling

The `tail` plugin tracks files by inode and byte offset, persisted in a SQLite database (`DB` config key). The following rotation strategies are all handled correctly:

| Strategy | Detection mechanism |
|---|---|
| `copytruncate` | Same inode, `cur_size < saved_offset` → reset offset to 0 |
| `rename + create` | Inode change at watched path → switch to new file |
| Date suffix (new path) | New `TailReader` opened on the new dated filename |
| `rename + gzip` | Path disappears (gap poll), `had_gap` flag set in DB; reappearance treated as new file unconditionally |

The `had_gap` flag is the key insight: inode number alone is not reliable because Linux tmpfs recycles inodes aggressively. After a path disappears and reappears, the new file must be read from offset 0 regardless of whether the inode number changed.

In production Fluent Bit, `Rotate_Wait 10` achieves the equivalent by keeping the old file descriptor open for 10 seconds after rotation, draining any final writes before switching.

---

## Local development

Two configs are provided for running Fluent Bit on your laptop against `/tmp`:

| Config | Filter | When to use |
|---|---|---|
| `local-dev.conf` | Python (`alert_rules.py`) | Python is available in your Fluent Bit build |
| `local-dev-lua.conf` | Lua (`alert_rules.lua`) | Default for Fluent Bit 5.x (Python filter not required) |

### Quick start (Lua)

```bash
# 1. Seed some test log lines
mkdir -p /tmp/test
echo "INFO normal startup"  >> /tmp/test/app.log
echo "ERROR, pls call"      >> /tmp/test/app.log
echo "ERROR burst1"         >> /tmp/test/app.log

# 2. Compile rules.json → rules.lua (run this whenever rules.json changes)
python3 gen_rules_lua.py

# 3. Run — alerts appear on stdout as JSON
fluent-bit -c local-dev-lua.conf
```

### Updating rules locally

Edit `rules.json`, then regenerate `rules.lua`:

```bash
python3 gen_rules_lua.py
```

The Lua filter reloads `rules.lua` automatically every 30 seconds, so you do not need to restart Fluent Bit.

### Override the rules path

```bash
FB_RULES_PATH=/path/to/other-rules.lua fluent-bit -c local-dev-lua.conf
```

---

## Running the tests

No dependencies beyond the Python standard library.

```bash
# Rule engine unit tests (8 tests)
python3 test_alert_rules.py

# File rotation integration tests (5 tests)
python3 test_rotation.py
```

### Test coverage

#### Rule engine (`test_alert_rules.py`)

| Test | What it proves |
|---|---|
| 1 — Regex exact match | Pattern fires; INFO/WARN lines are dropped; different files produce different fingerprints |
| 2 — Near-miss patterns | Wrong wording and wrong case are correctly ignored; superstrings still match |
| 3 — Threshold fires at count | Alert fires exactly on the Nth event; window resets after firing |
| 4 — Threshold window expiry | Events spread beyond the window do not accumulate to a threshold |
| 5 — source_filter blocks wrong source | Absence rule scoped to `app-c` does not fire for `app-b` |
| 6 — Absence rule lifecycle | Heartbeat seen → no alert → silence exceeded → alert fires → suppressed → resets on resume |
| 7 — Fingerprint uniqueness | Same rule on two different file paths → two distinct fingerprints |
| 8 — Hot-reload | New rule added to `rules.json` at runtime → picked up on next evaluation without restart |

#### Rotation (`test_rotation.py`)

| Test | Strategy | Key finding |
|---|---|---|
| R1 | copytruncate | Needs two poll cycles: one to detect truncation, one to read new content |
| R2 | rename + create | Inode change detected in the same poll; cleanest rotation strategy |
| R3 | Date suffix | Two independent readers on different paths both alert correctly |
| R4 | rename + gzip (gap) | Inode reuse on tmpfs requires `had_gap` DB flag; mtime and inode alone are insufficient |
| R5 | Threshold spanning rotation | Sliding window state survives rotation; fires correctly across file boundary |

---

## Querying monitored files at runtime

```bash
# Which files is Fluent Bit currently tracking?
sqlite3 /var/lib/fluentbit/vartmp.db \
  "SELECT file, offset, datetime(last_stat, 'unixepoch') as last_seen
   FROM in_tail_files
   ORDER BY last_seen DESC;"

# Live metrics via the built-in HTTP API
curl -s http://localhost:2020/api/v1/metrics | python3 -m json.tool
```

---

## Design decisions

**Two filter implementations.** The rule engine exists in both Python (`alert_rules.py`) and Lua (`alert_rules.lua`) because they have different dependency profiles:

- **Python** is the production default. It has access to `hashlib`, `json`, `uuid`, and `urllib` from the standard library, which enables proper UUIDs, SHA-1 fingerprints, and HTTP heartbeats to the control plane. Requires Fluent Bit to be built with `--enable-python`.
- **Lua** requires no compiled extensions. Fluent Bit 5.x ships LuaJIT but does not expose `cjson` via `require`, so rules are pre-compiled to `rules.lua` (a plain Lua table) using `gen_rules_lua.py`. Alert IDs are pseudo-random hex rather than UUIDs, and fingerprints use a simple djb2-style hash — both are fine for dedup purposes. No heartbeat support.

Use Lua locally or in environments where Python is unavailable; use Python in production containers.

**Fingerprint vs alert ID.** `alert_id` is unique per firing. `fingerprint` is stable across repeated firings of the same rule + file combination. PagerDuty dedup keys, Alertmanager grouping, and suppression logic should all key off `fingerprint`.

**In-process state.** The `_windows` and `_last_seen` dicts live in the Python filter module's global scope. Fluent Bit calls the filter single-threadedly, so no locking is needed. State is lost on Fluent Bit restart; for threshold/absence rules that need to survive restarts, persist state to the same SQLite DB used by `tail`.

**Hot-reload.** `get_rules()` compares `os.path.getmtime(RULES_PATH)` on every call. The overhead is a single `stat` syscall per record — negligible against log I/O. Update `rules.json` and changes take effect on the next ingested line.

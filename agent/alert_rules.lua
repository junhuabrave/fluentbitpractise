-- Rules are loaded from a Lua file (rules.lua) generated from rules.json.
-- Generate with: python3 gen_rules_lua.py
local SCRIPT_DIR = debug.getinfo(1, "S").source:sub(2):gsub("[^/]+$", "")
local RULES_PATH = os.getenv("FB_RULES_PATH") or (SCRIPT_DIR .. "rules.lua")
local HOSTNAME   = os.getenv("HOSTNAME") or ""

local _rules      = nil
local _last_load  = 0
local RELOAD_SECS = 30

local _windows   = {}   -- threshold: key -> {timestamp, ...}
local _last_seen = {}   -- absence:   key -> timestamp

math.randomseed(os.time())

-- ── helpers ───────────────────────────────────────────────────────────────────

local function load_rules()
    local ok, data = pcall(dofile, RULES_PATH)
    if ok and data then
        _rules     = data
        _last_load = os.time()
    end
end

local function get_rules()
    if not _rules or (os.time() - _last_load) >= RELOAD_SECS then
        load_rules()
    end
    return _rules or {}
end

local function source_matches(rule, source_id)
    local f = rule.source_filter
    if not f or #f == 0 then return true end
    for _, v in ipairs(f) do
        if v == source_id then return true end
    end
    return false
end

local function simple_id()
    return string.format("%08x%08x%08x%08x",
        math.random(0, 0xFFFFFF), math.random(0, 0xFFFFFF),
        math.random(0, 0xFFFFFF), math.random(0, 0xFFFFFF))
end

local function fingerprint(rule_id, source_path)
    local s = (rule_id or "") .. ":" .. (source_path or "")
    local h = 5381
    for i = 1, #s do
        h = ((h * 33) + string.byte(s, i)) % 0x100000000
    end
    return string.format("%016x", h):sub(1, 16)
end

local function iso_now(ts)
    return os.date("!%Y-%m-%dT%H:%M:%SZ", math.floor(ts))
end

local function make_alert(rule, record, ts, match_count)
    return {
        alert_id      = simple_id(),
        rule_id       = rule.id,
        rule_type     = rule.type,
        severity      = rule.severity,
        status        = "firing",
        matched_line  = record["log"] or record["message"] or "",
        match_count   = match_count or 1,
        source_path   = record["source_path"] or "",
        source_id     = record["source_id"]   or "",
        host          = record["host"]         or HOSTNAME,
        detected_time = iso_now(ts),
        fingerprint   = fingerprint(rule.id, record["source_path"]),
        runbook_url   = rule.runbook_url  or "",
        owner_team    = rule.owner_team   or "",
    }
end

-- ── evaluators ────────────────────────────────────────────────────────────────

local function eval_regex(rule, record, ts)
    local line = record["log"] or record["message"] or ""
    if string.find(line, rule.pattern, 1, true) then
        return make_alert(rule, record, ts)
    end
end

local function eval_threshold(rule, record, ts)
    local key    = rule.id .. ":" .. (record["source_id"] or "") .. ":" .. (record["source_path"] or "")
    local line   = record["log"] or record["message"] or ""
    local cutoff = ts - rule.window_seconds

    local bucket = {}
    for _, t in ipairs(_windows[key] or {}) do
        if t > cutoff then bucket[#bucket + 1] = t end
    end
    if string.find(line, rule.pattern, 1, true) then
        bucket[#bucket + 1] = ts
    end
    _windows[key] = bucket

    if #bucket >= rule.count then
        _windows[key] = {}
        return make_alert(rule, record, ts, #bucket)
    end
end

local function eval_absence(rule, record, ts)
    local key  = rule.id .. ":" .. (record["source_id"] or "") .. ":" .. (record["source_path"] or "")
    local line = record["log"] or record["message"] or ""

    if string.find(line, rule.pattern, 1, true) then
        _last_seen[key] = ts
        return nil
    end

    local last = _last_seen[key] or (ts - rule.silence_seconds - 1)
    if (ts - last) > rule.silence_seconds then
        _last_seen[key] = ts
        return make_alert(rule, record, ts)
    end
end

local EVALUATORS = {
    regex     = eval_regex,
    threshold = eval_threshold,
    absence   = eval_absence,
}

-- ── entry point ───────────────────────────────────────────────────────────────

function evaluate(tag, timestamp, record)
    local source_id = record["source_id"] or ""
    for _, rule in ipairs(get_rules()) do
        if source_matches(rule, source_id) then
            local fn = EVALUATORS[rule.type]
            if fn then
                local alert = fn(rule, record, timestamp)
                if alert then
                    return 1, timestamp, alert
                end
            end
        end
    end
    return -1, 0, {}
end

load_rules()

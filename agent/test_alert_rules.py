import sys
import time
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import alert_rules

# ── ANSI colours ──────────────────────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
GREY   = "\033[90m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def sep(title):
    print(f"\n{BOLD}{CYAN}{'─'*60}{RESET}")
    print(f"{BOLD}{CYAN}  {title}{RESET}")
    print(f"{BOLD}{CYAN}{'─'*60}{RESET}")

def send(tag, ts, record, expect_alert=None):
    code, out_ts, out_rec = alert_rules.evaluate(tag, ts, record)
    line = record.get("log") or record.get("message", "")
    short = line[:60] + ("…" if len(line) > 60 else "")

    if code == 1:
        sev = out_rec.get("severity", "")
        col = RED if sev == "critical" else YELLOW
        rule = out_rec.get("rule_id", "")
        count = out_rec.get("match_count", 1)
        cnt_str = f"  count={count}" if count > 1 else ""
        print(f"  {col}{BOLD}ALERT [{sev}]{RESET}  rule={rule}{cnt_str}")
        print(f"  {GREY}line : {short}{RESET}")
        print(f"  {GREY}fp   : {out_rec.get('fingerprint')}{RESET}")
        print(f"  {GREY}path : {out_rec.get('source_path')}{RESET}")
        if expect_alert is False:
            print(f"  {RED}FAIL — expected no alert{RESET}")
        else:
            print(f"  {GREEN}PASS{RESET}")
    else:
        print(f"  {GREY}dropped{RESET}  line={short!r}")
        if expect_alert is True:
            print(f"  {RED}FAIL — expected an alert{RESET}")
        else:
            print(f"  {GREEN}PASS{RESET}")

def record(log, source_id="vartmp", source_path="/var/tmp/app/app.log", host="srv-prod-01"):
    return {"log": log, "source_id": source_id, "source_path": source_path, "host": host}

BASE_TS = time.time()

# ─────────────────────────────────────────────────────────────────────────────
# TEST 1 — regex rule: exact pattern match
# ─────────────────────────────────────────────────────────────────────────────
sep("Test 1 · Regex rule — exact pattern")

send("vartmp.app", BASE_TS,
     record("2026-04-14 09:00:01 INFO  service started"),
     expect_alert=False)

send("vartmp.app", BASE_TS + 1,
     record("2026-04-14 09:00:02 ERROR, pls call the on-call engineer immediately"),
     expect_alert=True)

send("vartmp.app", BASE_TS + 2,
     record("2026-04-14 09:00:03 WARN  disk usage at 80%"),
     expect_alert=False)

send("vartmp.app", BASE_TS + 3,
     record("2026-04-14 09:00:04 ERROR, pls call — second occurrence different file",
            source_path="/var/tmp/other/service.log"),
     expect_alert=True)

# ─────────────────────────────────────────────────────────────────────────────
# TEST 2 — regex rule: partial / near miss should NOT fire
# ─────────────────────────────────────────────────────────────────────────────
sep("Test 2 · Regex rule — near-miss patterns (should not fire)")

send("vartmp.app", BASE_TS + 4,
     record("ERROR please call"),        expect_alert=False)   # wrong pattern
send("vartmp.app", BASE_TS + 5,
     record("error, pls call"),          expect_alert=False)   # wrong case
send("vartmp.app", BASE_TS + 6,
     record("ERROR, pls call" + "x"),    expect_alert=True)    # superstring — still matches

# ─────────────────────────────────────────────────────────────────────────────
# TEST 3 — threshold rule: 5 ERRORs within 30 s
# ─────────────────────────────────────────────────────────────────────────────
sep("Test 3 · Threshold rule — 5 ERRORs in 30 s window")

# reset engine state for a clean slate on a distinct path
alert_rules._windows.clear()

path2 = "/var/tmp/svc/svc.log"
for i in range(1, 7):
    msg = f"ERROR something went wrong (event {i})"
    expect = True if i == 5 else False   # fires on the 5th hit
    send("vartmp.svc", BASE_TS + i,
         record(msg, source_path=path2),
         expect_alert=expect)

# ─────────────────────────────────────────────────────────────────────────────
# TEST 4 — threshold rule: window expiry
# ─────────────────────────────────────────────────────────────────────────────
sep("Test 4 · Threshold rule — events spread > 30 s, should NOT fire")

alert_rules._windows.clear()

path3 = "/var/tmp/spread/spread.log"
# 4 events each 10 s apart = 40 s span, never reaching 5 inside any 30 s window
for i in range(4):
    send("vartmp.spread", BASE_TS + i * 10,
         record("ERROR spread out event", source_path=path3),
         expect_alert=False)

# ─────────────────────────────────────────────────────────────────────────────
# TEST 5 — absence rule: source_filter respected
# ─────────────────────────────────────────────────────────────────────────────
sep("Test 5 · Absence rule — source_filter blocks non-app-c sources")

alert_rules._last_seen.clear()

# heartbeat-missing rule has source_filter=["app-c"]
# sending from a different source_id should never trigger it
send("vartmp.other", BASE_TS - 200,
     record("nothing useful", source_id="app-b"),
     expect_alert=False)

# ─────────────────────────────────────────────────────────────────────────────
# TEST 6 — absence rule: silence exceeded for app-c
# ─────────────────────────────────────────────────────────────────────────────
sep("Test 6 · Absence rule — heartbeat missing > 60 s for app-c")

alert_rules._last_seen.clear()

path4 = "/var/tmp/app-c/app.log"
r_appc = lambda log: record(log, source_id="app-c", source_path=path4)

# heartbeat seen at T=0
send("vartmp.appc", BASE_TS,       r_appc("HEARTBEAT OK"), expect_alert=False)
# normal line at T+30 — still within silence window, no alert
send("vartmp.appc", BASE_TS + 30,  r_appc("INFO processing"), expect_alert=False)
# non-heartbeat at T+65 — silence exceeded, alert fires
send("vartmp.appc", BASE_TS + 65,  r_appc("INFO processing"), expect_alert=True)
# immediately after alert, next non-heartbeat at T+66 — suppressed
send("vartmp.appc", BASE_TS + 66,  r_appc("INFO processing"), expect_alert=False)
# heartbeat resumes at T+70 — resets timer, no alert
send("vartmp.appc", BASE_TS + 70,  r_appc("HEARTBEAT OK"), expect_alert=False)

# ─────────────────────────────────────────────────────────────────────────────
# TEST 7 — fingerprint uniqueness across files
# ─────────────────────────────────────────────────────────────────────────────
sep("Test 7 · Fingerprint — same rule, different files → different fingerprints")

_, _, a1 = alert_rules.evaluate("vartmp.a", BASE_TS,
    record("ERROR, pls call", source_path="/var/tmp/dir1/a.log"))
_, _, a2 = alert_rules.evaluate("vartmp.b", BASE_TS,
    record("ERROR, pls call", source_path="/var/tmp/dir2/b.log"))

fp1, fp2 = a1.get("fingerprint",""), a2.get("fingerprint","")
ok = fp1 != fp2
print(f"  fp dir1/a.log : {fp1}")
print(f"  fp dir2/b.log : {fp2}")
print(f"  {'PASS — fingerprints differ' if ok else 'FAIL — fingerprints collide'}")
if ok:
    print(f"  {GREEN}PASS{RESET}")
else:
    print(f"  {RED}FAIL{RESET}")

# ─────────────────────────────────────────────────────────────────────────────
# TEST 8 — hot-reload: add a new rule to rules.json, re-evaluate
# ─────────────────────────────────────────────────────────────────────────────
sep("Test 8 · Hot-reload — add new rule, engine picks it up without restart")

import copy, os

rules_path = Path(__file__).parent / "rules.json"
original = rules_path.read_text()
rules_data = json.loads(original)

new_rule = {
    "id": "disk-full",
    "type": "regex",
    "pattern": "No space left on device",
    "severity": "critical",
    "source_filter": [],
    "tags": ["disk"],
    "runbook_url": "",
    "owner_team": "infra"
}
rules_data.append(new_rule)
rules_path.write_text(json.dumps(rules_data, indent=2))
# nudge mtime so hot-reload triggers
os.utime(rules_path, None)

print("  rules.json updated with 'disk-full' rule")
send("vartmp.app", BASE_TS + 100,
     record("No space left on device writing to /var/tmp/app/app.log"),
     expect_alert=True)

# restore original
rules_path.write_text(original)
print("  rules.json restored")

print(f"\n{BOLD}{'─'*60}{RESET}")
print(f"{BOLD}  All tests complete{RESET}")
print(f"{'─'*60}\n")

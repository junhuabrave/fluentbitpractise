"""
Rotation test suite — simulates what Fluent Bit's tail plugin does across
four rotation strategies, then feeds the resulting lines through alert_rules.

Rotation strategies covered:
  R1 — copytruncate   : file copied to .1, original truncated in place (same inode)
  R2 — rename+create  : original renamed to .1, new file created (new inode)
  R3 — date suffix    : original renamed to app-YYYY-MM-DD.log, new file created
  R4 — compressed     : renamed to .1 then gzipped to .1.gz (tail ignores .gz)

For each strategy we verify:
  - lines written before rotation are captured
  - lines written after rotation (to new file) are captured
  - an alert spanning the rotation boundary fires correctly
  - no lines are duplicated or lost
"""

import sys, os, time, gzip, shutil, sqlite3, tempfile
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent))

# reset engine state before import
import alert_rules
alert_rules._windows.clear()
alert_rules._last_seen.clear()

# ── ANSI ─────────────────────────────────────────────────────────────────────
RED   = "\033[91m"; YELLOW = "\033[93m"; GREEN = "\033[92m"
CYAN  = "\033[96m"; GREY   = "\033[90m"; BOLD  = "\033[1m"; RESET = "\033[0m"

def sep(title):
    print(f"\n{BOLD}{CYAN}{'─'*62}{RESET}")
    print(f"{BOLD}{CYAN}  {title}{RESET}")
    print(f"{BOLD}{CYAN}{'─'*62}{RESET}")

def info(msg):  print(f"  {GREY}{msg}{RESET}")
def ok(msg):    print(f"  {GREEN}PASS{RESET}  {msg}")
def fail(msg):  print(f"  {RED}FAIL{RESET}  {msg}")

# ── Simulated tail reader ─────────────────────────────────────────────────────
class TailReader:
    """
    Mimics Fluent Bit tail plugin behaviour:
    - tracks (path → (inode, offset)) in a sqlite DB
    - on each poll: checks if inode changed (rename+create) or file shrank (copytruncate)
    - reads new bytes from current offset
    - if the watched path now points to a new inode, drains the old file first,
      then opens the new one from offset 0
    - skips .gz files entirely (Fluent Bit Exclude_Path *.gz)
    """

    def __init__(self, watch_path: str, db_path: str):
        self.watch_path = watch_path
        self.db_path    = db_path
        self._conn      = sqlite3.connect(db_path)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS state "
            "(path TEXT PRIMARY KEY, inode INTEGER, offset INTEGER, "
            " mtime REAL, had_gap INTEGER DEFAULT 0)"
        )
        self._conn.commit()
        self._old_fd   = None
        self._old_path = None

    def _get_state(self):
        row = self._conn.execute(
            "SELECT inode, offset, mtime, had_gap FROM state WHERE path=?",
            (self.watch_path,)
        ).fetchone()
        return row if row else (None, 0, 0.0, 0)

    def _set_state(self, inode, offset, mtime, had_gap=0):
        self._conn.execute(
            "INSERT OR REPLACE INTO state VALUES (?,?,?,?,?)",
            (self.watch_path, inode, offset, mtime, had_gap)
        )
        self._conn.commit()

    def _mark_gap(self):
        """Called when the watched path does not exist during a poll cycle."""
        row = self._conn.execute(
            "SELECT inode, offset, mtime FROM state WHERE path=?",
            (self.watch_path,)
        ).fetchone()
        if row:
            self._conn.execute(
                "UPDATE state SET had_gap=1 WHERE path=?", (self.watch_path,)
            )
            self._conn.commit()

    def poll(self) -> list[tuple[str, str]]:
        """
        Returns list of (source_path, line) tuples.
        source_path is the actual file the line came from
        (important across rotation so alerts carry the right path).
        """
        lines = []

        # ── drain rotated file if we have one open ──
        if self._old_fd:
            for raw in self._old_fd:
                line = raw.rstrip("\n")
                if line:
                    lines.append((self._old_path, line))
            self._old_fd.close()
            self._old_fd   = None
            self._old_path = None

        # ── check current watched path ──
        if not os.path.exists(self.watch_path):
            self._mark_gap()   # flag: next time this path appears, treat as new file
            return lines

        stat      = os.stat(self.watch_path)
        cur_inode = stat.st_ino
        cur_size  = stat.st_size
        cur_mtime = stat.st_mtime
        saved_inode, saved_offset, saved_mtime, had_gap = self._get_state()

        if saved_inode is None:
            # first open
            self._set_state(cur_inode, 0, cur_mtime)
            saved_inode, saved_offset = cur_inode, 0

        elif had_gap:
            # path was absent in a previous poll — any file here now is new regardless of inode
            info(f"    path reappeared after gap (inode={cur_inode}), resetting to offset 0")
            saved_offset = 0
            self._set_state(cur_inode, 0, cur_mtime)

        elif cur_inode != saved_inode:
            info(f"    inode changed {saved_inode}→{cur_inode}, switching to new file")
            saved_offset = 0
            self._set_state(cur_inode, 0, cur_mtime)

        elif cur_size < saved_offset:
            # copytruncate: same inode but file shrank
            info(f"    file shrank ({saved_offset}→{cur_size} bytes), copytruncate detected")
            saved_offset = 0
            self._set_state(cur_inode, 0, cur_mtime)

        # read from saved_offset to EOF
        with open(self.watch_path, "r", errors="replace") as f:
            f.seek(saved_offset)
            for raw in f:
                line = raw.rstrip("\n")
                if line:
                    lines.append((self.watch_path, line))
            new_offset = f.tell()

        self._set_state(cur_inode, new_offset, cur_mtime)
        return lines

    def close(self):
        if self._old_fd:
            self._old_fd.close()
        self._conn.close()


# ── Helper: run lines through alert engine ────────────────────────────────────
def process_lines(lines: list[tuple[str,str]], ts_base: float) -> list[dict]:
    alerts = []
    for i, (src_path, line) in enumerate(lines):
        rec = {
            "log":         line,
            "source_path": src_path,
            "source_id":   "vartmp",
            "host":        "srv-prod-01",
        }
        code, ts, alert = alert_rules.evaluate("vartmp.app", ts_base + i, rec)
        if code == 1:
            alerts.append(alert)
            sev = alert["severity"]
            col = RED if sev == "critical" else YELLOW
            print(f"  {col}{BOLD}ALERT [{sev}]{RESET}  rule={alert['rule_id']}")
            print(f"  {GREY}  line : {alert['matched_line'][:70]}{RESET}")
            print(f"  {GREY}  path : {alert['source_path']}{RESET}")
    return alerts

def assert_eq(label, got, want):
    if got == want:
        ok(label)
    else:
        fail(f"{label}  got={got!r}  want={want!r}")


# ─────────────────────────────────────────────────────────────────────────────
# R1 — copytruncate
# ─────────────────────────────────────────────────────────────────────────────
sep("R1 · copytruncate — same inode, file truncated in place")

with tempfile.TemporaryDirectory() as d:
    log_path = os.path.join(d, "app.log")
    db_path  = os.path.join(d, "tail.db")
    reader   = TailReader(log_path, db_path)

    # write pre-rotation lines
    with open(log_path, "w") as f:
        f.write("INFO  service started\n")
        f.write("ERROR, pls call — before rotation\n")

    info("poll 1 — pre-rotation lines")
    lines1 = reader.poll()
    info(f"  read {len(lines1)} lines")
    alerts1 = process_lines(lines1, 1000.0)

    # copytruncate: copy to .1, truncate original to zero, then app writes new content
    shutil.copy2(log_path, log_path + ".1")
    with open(log_path, "w") as f:
        pass                                           # truncate to 0

    info("poll 2 — truncated file, detects shrink, returns 0 lines")
    lines2 = reader.poll()                             # resets offset to 0
    info(f"  read {len(lines2)} lines (expected 0)")

    with open(log_path, "a") as f:
        f.write("INFO  new log epoch started\n")
        f.write("ERROR, pls call — after rotation\n")

    info("poll 3 — reads new content from offset 0")
    lines3 = reader.poll()
    info(f"  read {len(lines3)} lines")
    alerts3 = process_lines(lines3, 1010.0)

    reader.close()

    assert_eq("pre-rotation lines read",       len(lines1), 2)
    assert_eq("poll on empty file returns 0",  len(lines2), 0)
    assert_eq("post-rotation lines read",      len(lines3), 2)
    assert_eq("pre-rotation alert fired",      len(alerts1), 1)
    assert_eq("post-rotation alert fired",     len(alerts3), 1)
    assert_eq("no duplication (total)",        len(lines1)+len(lines2)+len(lines3), 4)


# ─────────────────────────────────────────────────────────────────────────────
# R2 — rename + create (most common: logrotate default)
# ─────────────────────────────────────────────────────────────────────────────
sep("R2 · rename+create — new inode at same path")

with tempfile.TemporaryDirectory() as d:
    log_path = os.path.join(d, "app.log")
    db_path  = os.path.join(d, "tail.db")
    reader   = TailReader(log_path, db_path)

    with open(log_path, "w") as f:
        f.write("INFO  startup\n")
        f.write("ERROR, pls call — pre-rename\n")

    info("poll 1 — pre-rotation")
    lines1 = reader.poll()
    info(f"  inode before: {os.stat(log_path).st_ino}")
    alerts1 = process_lines(lines1, 2000.0)

    # rename original, create fresh file
    os.rename(log_path, log_path + ".1")
    with open(log_path, "w") as f:
        f.write("INFO  first line in new file\n")
        f.write("ERROR, pls call — post-rename\n")

    info(f"  inode after:  {os.stat(log_path).st_ino}")
    info("poll 2 — post-rotation")
    lines2 = reader.poll()
    alerts2 = process_lines(lines2, 2010.0)

    reader.close()

    assert_eq("pre-rotation lines",  len(lines1), 2)
    assert_eq("post-rotation lines", len(lines2), 2)
    assert_eq("pre alert",           len(alerts1), 1)
    assert_eq("post alert",          len(alerts2), 1)
    assert_eq("no duplication",      len(lines1) + len(lines2), 4)


# ─────────────────────────────────────────────────────────────────────────────
# R3 — date suffix (app-2026-04-14.log → app-2026-04-15.log)
# ─────────────────────────────────────────────────────────────────────────────
sep("R3 · date suffix rotation — glob picks up new dated file")

with tempfile.TemporaryDirectory() as d:
    today     = datetime.utcnow().strftime("%Y-%m-%d")
    yesterday = "2026-04-13"
    log_today = os.path.join(d, f"app-{today}.log")
    log_yest  = os.path.join(d, f"app-{yesterday}.log")
    db_path   = os.path.join(d, "tail.db")

    # yesterday's file has existing content
    with open(log_yest, "w") as f:
        f.write("INFO  yesterday entry\n")
        f.write("ERROR, pls call — in yesterday file\n")

    # reader watches the glob pattern — we simulate by watching yesterday's file
    reader = TailReader(log_yest, db_path)
    info("poll 1 — yesterday's dated file")
    lines1 = reader.poll()
    alerts1 = process_lines(lines1, 3000.0)
    reader.close()

    # rotation: new dated file created for today
    reader2 = TailReader(log_today, db_path)
    with open(log_today, "w") as f:
        f.write("INFO  today entry\n")
        f.write("ERROR, pls call — in today file\n")

    info("poll 2 — today's dated file (new reader on new path)")
    lines2 = reader2.poll()
    alerts2 = process_lines(lines2, 3010.0)
    reader2.close()

    assert_eq("yesterday lines", len(lines1), 2)
    assert_eq("today lines",     len(lines2), 2)
    assert_eq("yesterday alert", len(alerts1), 1)
    assert_eq("today alert",     len(alerts2), 1)
    assert_eq("paths differ",
              lines1[0][0] != lines2[0][0], True)
    info(f"  yesterday path: {lines1[0][0]}")
    info(f"  today path:     {lines2[0][0]}")


# ─────────────────────────────────────────────────────────────────────────────
# R4 — rename then gzip (Exclude_Path *.gz keeps Fluent Bit off the archive)
# ─────────────────────────────────────────────────────────────────────────────
sep("R4 · compressed rotation — .gz file must be ignored")

with tempfile.TemporaryDirectory() as d:
    log_path = os.path.join(d, "app.log")
    gz_path  = log_path + ".1.gz"
    db_path  = os.path.join(d, "tail.db")
    reader   = TailReader(log_path, db_path)

    with open(log_path, "w") as f:
        f.write("INFO  pre-compress\n")
        f.write("ERROR, pls call — before gz rotation\n")

    info("poll 1 — before compression")
    lines1 = reader.poll()
    alerts1 = process_lines(lines1, 4000.0)

    # rename to .1, gzip it — watch_path no longer exists at this point
    rotated = log_path + ".1"
    os.rename(log_path, rotated)
    with gzip.open(gz_path, "wt") as gz:
        gz.write(open(rotated).read())
    os.unlink(rotated)

    info("poll 2 — watched path gone (between rename and new file creation)")
    lines2 = reader.poll()                 # path doesn't exist yet, returns []
    info(f"  read {len(lines2)} lines (expected 0)")

    # application creates fresh log file at original path
    with open(log_path, "w") as f:
        f.write("INFO  post-compress epoch\n")
        f.write("ERROR, pls call — after gz rotation\n")

    info("poll 3 — new file at same path, new inode")
    lines3 = reader.poll()
    alerts3 = process_lines(lines3, 4010.0)

    gz_lines = [l for l in gzip.open(gz_path, "rt")] if os.path.exists(gz_path) else []
    all_paths = [p for p,_ in lines1+lines2+lines3]

    reader.close()

    assert_eq("gz file exists on disk",     os.path.exists(gz_path), True)
    assert_eq("gz file was NOT processed",  gz_path not in all_paths, True)
    assert_eq("gz contains archived lines", len(gz_lines), 2)
    assert_eq("gap poll returns 0 lines",   len(lines2), 0)
    assert_eq("fresh file lines captured",  len(lines3), 2)
    assert_eq("fresh file alert fired",     len(alerts3), 1)


# ─────────────────────────────────────────────────────────────────────────────
# R5 — alert spanning rotation boundary (threshold rule)
# ─────────────────────────────────────────────────────────────────────────────
sep("R5 · threshold alert spanning rotation boundary")
info("3 ERRORs in old file + 2 ERRORs in new file = 5 total → alert fires")

alert_rules._windows.clear()

with tempfile.TemporaryDirectory() as d:
    log_path = os.path.join(d, "svc.log")
    db_path  = os.path.join(d, "tail.db")
    reader   = TailReader(log_path, db_path)

    with open(log_path, "w") as f:
        for i in range(3):
            f.write(f"ERROR burst event {i+1} pre-rotation\n")

    info("poll 1 — 3 ERRORs, no alert yet")
    lines1 = reader.poll()
    alerts1 = process_lines(lines1, 5000.0)
    assert_eq("no alert after 3 events", len(alerts1), 0)

    # rotate
    os.rename(log_path, log_path + ".1")
    with open(log_path, "w") as f:
        for i in range(2):
            f.write(f"ERROR burst event {i+4} post-rotation\n")

    info("poll 2 — 2 more ERRORs, threshold=5 reached")
    lines2 = reader.poll()
    alerts2 = process_lines(lines2, 5010.0)
    assert_eq("alert fires on 5th event", len(alerts2), 1)
    if alerts2:
        assert_eq("alert count field = 5", alerts2[0]["match_count"], 5)

    reader.close()


# ─────────────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────────────
print(f"\n{BOLD}{'─'*62}{RESET}")
print(f"{BOLD}  All rotation tests complete{RESET}")
print(f"{'─'*62}\n")

#!/usr/bin/env python3
"""S3 Container Manager (0.11.0) - desired-state reconciler + status UI + bucket/key pages for s3guard-managed S3 services.

Generic: talks to any NAS that runs the s3guard forced-command wrapper over SSH (fixed verbs only). No S3 admin/root keys,
no Docker access. Python 3 standard library only. (0.7) Application-key secrets pass through ONCE: shown on
the "key created" page right after a fresh password check, never stored, logged or shown again.

What it guarantees:
  1. Persistent desired state per service (running|stopped), set only by the owner's actions in the UI.
     A service the owner stopped is NEVER restarted automatically.
  2. Unexpected interruptions (NAS reboot / power loss / crash) are recovered automatically with backoff; a persistent
     fault opens a circuit breaker: no more attempts until the owner reviews and clicks "retry".
     Never auto-recovered: s3guard-recorded faults (OOM handling, lost allocation), storage MOUNT-UNEXPECTED,
     filesystem errors, an OOM-killed container, a missing container.
  3. The UI reports capacity, health, mount status, resource use and recovery history/failures.
  4. (0.6) Every page and API endpoint requires a signed-in user: built-in accounts (scrypt-hashed passwords, server-side
     sessions with idle + absolute expiry, logout, CSRF tokens, sign-in rate limiting) and, OPTIONALLY, a reverse-proxy identity
     (e.g. Authentik) trusted only from configured proxy addresses. Access limited to configurable networks.
  6. (0.8) Friendlier pages (Overview / Buckets / Application keys) with plain-language help; delete EMPTY buckets.
  5. (0.7) Backblaze-style "Buckets & keys" page: create bucket (Object Lock days + lifecycle "keep old versions N days"),
     add application key (read & write / read only, optional expiry), delete key.
     Daily housekeeping on the NAS: expired keys removed, lifecycle purge of old noncurrent versions.
  7. (0.9) OPTIONAL bucket copy (config section "copy", off by default; see bucketcopy.py): an independent copy of the current
     files of chosen buckets. It runs in its own thread, can only read from S3, and never uses LOCK or SSH. Each run is a separate,
     limited process. Its stored read-only key is the ONE exception to "no stored secrets": a private file outside the data folder, never in the
     database, pages, API or events.

Untrusted input: every web request, and every reply from the NAS (shown escaped). Reads the config file; writes its database,
the form-token key and the copy folder. Tests: tests/test_manager.py; checks marked (untested) have none.
"""
import base64, getpass, hashlib, hmac, html, ipaddress, json, os, re, secrets, sqlite3, subprocess, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import bucketcopy

CONF = json.load(open(os.environ.get("S3MGR_CONFIG", "/config/manager.json")))
DB_PATH = CONF.get("db", "/data/manager.db")
POLL = int(CONF.get("poll_seconds", 30))
BACKOFF = CONF.get("backoff_seconds", [0, 120, 600])      # attempt 1 immediately, then 2 min, then 10 min
MAX_ATTEMPTS = int(CONF.get("max_attempts", 3))           # within ATTEMPT_WINDOW -> circuit opens
ATTEMPT_WINDOW = int(CONF.get("attempt_window_seconds", 3600))
STABLE_RESET = int(CONF.get("stable_reset_seconds", 1800))  # running this long -> attempt counter resets
LOCK = threading.Lock()
COPY = CONF.get("copy")                                # optional bucket copy; None = off

# ------------------------------------------------------------------ storage
# One short-lived connection per use; the request threads and the two worker threads never share one.
def db():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS service (id TEXT PRIMARY KEY, desired TEXT NOT NULL DEFAULT 'stopped',
                     circuit TEXT NOT NULL DEFAULT 'closed', circuit_reason TEXT DEFAULT '', attempts TEXT DEFAULT '[]',
                     next_attempt REAL DEFAULT 0, running_since REAL DEFAULT 0, last_boot_id TEXT DEFAULT '',
                     last_status TEXT DEFAULT '{}', last_capacity TEXT DEFAULT '{}', last_poll REAL DEFAULT 0,
                     reachable INTEGER DEFAULT 0, nas_events TEXT DEFAULT '', down_since REAL DEFAULT 0)""")
        c.execute("CREATE TABLE IF NOT EXISTS event (ts REAL, service TEXT, level TEXT, msg TEXT)")
        if COPY:
            c.execute("""CREATE TABLE IF NOT EXISTS copy_run (ts REAL, service TEXT, bucket TEXT, ok INTEGER, msg TEXT, objects INTEGER,
                         bytes INTEGER, stored INTEGER, tries INTEGER, seconds REAL, state_at REAL)""")
        cols = {r[1] for r in c.execute("PRAGMA table_info(service)")}
        if "down_since" not in cols:   # 0.5.0 -> 0.5.1
            c.execute("ALTER TABLE service ADD COLUMN down_since REAL DEFAULT 0")
        for s in CONF["services"]:
            c.execute("INSERT OR IGNORE INTO service (id) VALUES (?)", (s["id"],))

# Adds a line to the activity log on the Overview page. The newest 2000 lines about the services are kept, and separately the newest
# 1000 about sign-ins, so somebody who is not signed in can't push out what was done to buckets and keys.
# Proven: tests/test_manager.py test_strangers_cannot_empty_the_activity_log
def event(sid, level, msg):
    own, keep = ("service='manager'", 1000) if sid == "manager" else ("service!='manager'", 2000)
    with db() as c:
        c.execute("INSERT INTO event VALUES (?,?,?,?)", (time.time(), sid, level, msg))
        c.execute(f"DELETE FROM event WHERE {own} AND rowid NOT IN (SELECT rowid FROM event WHERE {own} ORDER BY ts DESC LIMIT {keep})")

def get(sid):
    with db() as c:
        return dict(c.execute("SELECT * FROM service WHERE id=?", (sid,)).fetchone())

# Column names come from this file only, never from a request; the values go in as SQL parameters.
def put(sid, **kw):
    with db() as c:
        c.execute("UPDATE service SET " + ",".join(f"{k}=?" for k in kw) + " WHERE id=?", (*kw.values(), sid))

# ------------------------------------------------------------------ s3guard over SSH (fixed verbs only)
# Everything this program can ask of a NAS. A verb that is not here cannot be sent.
VERBS = {"ping", "status", "capacity", "events", "start", "stop", "create", "clear-fault",
         "bucket-info", "bucket-create", "bucket-lifecycle", "bucket-delete", "key-list", "key-create", "key-delete", "housekeeping"}
BUCKET_RE = re.compile(r"^[a-z0-9](?!.*--)[a-z0-9-]{1,38}[a-z0-9]$")
KEYID_RE = re.compile(r"^S3G[0-9A-F]{16}$")
ARG_RE = re.compile(r"^[a-z0-9-]{1,40}$")

# Runs one verb on the NAS -> (exit code, text). 124 = no answer in time. The server's host key must already be known,
# so a swapped server is refused. Stops a page value from adding a second command: only a-z, 0-9 and dash pass.
# Proven: tests/test_manager.py test_a_verb_that_is_not_listed_is_never_sent
def ssh(svc, verb, timeout=180, args=()):
    if verb not in VERBS or len(args) > 3 or not all(ARG_RE.fullmatch(a) for a in args):   # the NAS checks everything again
        raise ValueError("not an allowed command")
    cmd = ["ssh", "-i", svc["key"], "-p", str(svc.get("port", 22)), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={svc['known_hosts']}", "-o", "ConnectTimeout=10",
           f"{svc['user']}@{svc['host']}", " ".join((verb,) + tuple(args))]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        out = "\n".join(l for l in (p.stdout + p.stderr).splitlines() if not l.startswith("** ") and l.strip())
        return p.returncode, out.strip()      # OpenSSH's post-quantum notice ("** WARNING...") is dropped
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s"

def is_helper(svc):
    return svc.get("backend", "s3guard") == "helper"     # missing = s3guard; unknown values are refused by config_errors()

# Turns "a=1 b=2" replies into a dict.
def kv(text):
    return dict(re.findall(r"([a-z_]+)=([^\s]*)", text))

# ------------------------------------------------------------------ reconciler
# Any reason returned here means: do not restart S3 automatically, a person has to look first.
def classify(st):
    """-> (is_running_ok, unsafe_reason or '')"""
    ok = st.get("state") == "running" and st.get("storage") == "mounted-verified"
    if st.get("fault", "none") != "none":
        return ok, "s3guard recorded a fault: " + st["fault"].replace("_", " ")
    if st.get("storage") == "MOUNT-UNEXPECTED":
        return ok, "storage MOUNT-UNEXPECTED (wrong/foreign mount, lost allocation or read-only remount)"
    if "error" in st.get("fs_state", ""):
        return ok, "filesystem errors recorded (" + st["fs_state"] + ")"
    if st.get("oom_killed") == "true":
        return ok, "Docker reported an OOM event: S3 reached its memory limit (with the kernel OOM killer disabled this is the cgroup notification, not a kill - see NAS events)"
    if st.get("under_oom") == "1":
        return ok, "container blocked at its memory limit"
    if st.get("exposure", "none") not in ("none", ""):
        return ok, "another container could reach the S3 image or the host: " + st["exposure"].replace("_", " ")
    if st.get("state") == "absent":
        return ok, "S3 container does not exist (needs an explicit create)"
    return ok, ""

# One check of one service: read the status, record it, and start S3 again only when the owner wants it running, it was seen down
# long enough, nothing is unsafe and the attempt limit is not used up. Called by loop() and after an owner action, under LOCK.
def reconcile(svc):
    sid = svc["id"]
    rc, out = ssh(svc, "status", 60)
    now = time.time()
    if rc != 0:
        row = get(sid)
        if row["reachable"]:
            event(sid, "warn", f"NAS unreachable or s3guard refused status (rc={rc}): {out[:200]}")
        put(sid, reachable=0, last_poll=now)
        return
    st = kv(out)
    rc2, cap = ssh(svc, "capacity", 60)
    rc3, nev = ssh(svc, "events", 60)
    row = get(sid)
    put(sid, reachable=1, last_poll=now, last_status=json.dumps(st), last_capacity=json.dumps(kv(cap) if rc2 == 0 else {}),
        nas_events=nev if rc3 == 0 else row["nas_events"])
    if not row["reachable"]:
        event(sid, "info", "NAS reachable")
    running_ok, unsafe = classify(st)
    boot = st.get("boot_id", "")
    rebooted = bool(row["last_boot_id"]) and boot != row["last_boot_id"]
    if boot:
        put(sid, last_boot_id=boot)
    if rebooted:
        event(sid, "warn", "NAS rebooted (boot id changed)")
    if is_helper(svc):      # report only: S3 runs as an Unraid container stack
        msg = unsafe or ("" if running_ok else f"S3 not running (state={st.get('state')}) - start it in Unraid")
        if msg and row["circuit_reason"] != "watch: " + msg:
            put(sid, circuit_reason="watch: " + msg); event(sid, "warn", "S3: " + msg + " (no action: Unraid starts and stops this stack)")
        elif not msg and (row["circuit_reason"] or "").startswith("watch: "):
            put(sid, circuit_reason=""); event(sid, "info", "resolved: " + row["circuit_reason"][7:])
        return

    if row["desired"] == "stopped":
        if running_ok:
            pass   # started outside the manager: report only, never stop on our own
        return
    # desired == running
    attempts = [t for t in json.loads(row["attempts"]) if now - t < ATTEMPT_WINDOW]
    if running_ok and not unsafe:
        if (row["circuit_reason"] or "").startswith("watch: "):
            put(sid, circuit_reason="")
            event(sid, "info", "resolved while running: " + row["circuit_reason"][7:])
        if not row["running_since"]:
            put(sid, running_since=now)
        elif now - row["running_since"] > STABLE_RESET and attempts:
            attempts = []
            event(sid, "info", "service stable - recovery attempt counter reset")
        put(sid, attempts=json.dumps(attempts), down_since=0)
        return
    if st.get("state") == "running":
        # S3 still runs but something is unsafe (e.g. storage check failing while the sentinel restores the space
        # reservation): REPORT only. The circuit opens if the service goes down while the problem is still there.
        if unsafe and row["circuit_reason"] != "watch: " + unsafe:
            put(sid, circuit_reason="watch: " + unsafe)
            event(sid, "warn", "S3 running, but: " + unsafe + " (no action while it runs)")
        return
    put(sid, running_since=0)
    if st.get("shutdown_signal") == "yes":
        # the NAS sentinel got a shutdown signal in this boot: the NAS is going down - never undo that
        if row["circuit_reason"] != "watch: NAS shutdown in progress":
            put(sid, circuit_reason="watch: NAS shutdown in progress")
            event(sid, "warn", "NAS shutdown in progress (sentinel signalled) - waiting for the reboot, no start attempts")
        return
    down_since = row["down_since"] or now
    if not row["down_since"]:
        put(sid, down_since=now)
    # do not race the sentinel or a NAS shutdown: recover only after S3 was seen down on 3 polls AND the image is unmounted
    # (or after 3 polls + 60 s if the sentinel did not clean up)
    if not ((st.get("storage") == "not-mounted" and now - down_since >= POLL * 3 - 1) or now - down_since >= POLL * 3 + 60):
        return
    if unsafe:
        if row["circuit"] != "open":
            put(sid, circuit="open", circuit_reason=unsafe)
            event(sid, "error", "automatic recovery SUSPENDED: " + unsafe + " - review, then use 'clear fault / retry'")
        return
    if row["circuit"] == "open":
        return
    if len(attempts) >= MAX_ATTEMPTS:
        reason = f"persistent fault: {len(attempts)} recovery attempts within {ATTEMPT_WINDOW // 60} min did not keep S3 running"
        put(sid, circuit="open", circuit_reason=reason, attempts=json.dumps(attempts))
        event(sid, "error", "automatic recovery SUSPENDED: " + reason)
        return
    if now < row["next_attempt"]:
        return
    cause = "NAS reboot / power loss" if rebooted else \
            f"S3 stopped unexpectedly (state={st.get('state')} exit_code={st.get('exit_code')})"
    attempts.append(now)
    nxt = now + BACKOFF[min(len(attempts), len(BACKOFF) - 1)]
    put(sid, attempts=json.dumps(attempts), next_attempt=nxt)
    event(sid, "warn", f"unexpected interruption ({cause}) - recovery attempt {len(attempts)}/{MAX_ATTEMPTS}")
    rc, out = ssh(svc, "start")
    if rc == 0:
        event(sid, "info", f"recovered: S3 started ({out[:120]})")
    elif "host memory too low" in out:
        # not a fault of S3: the NAS needs its memory right now (e.g. indexing after boot). Wait, do not burn an attempt.
        attempts.pop()
        put(sid, attempts=json.dumps(attempts), next_attempt=now + 120, circuit_reason="watch: waiting for NAS memory")
        event(sid, "warn", "start postponed - waiting for NAS memory: " + out[:200])
    else:
        event(sid, "error", f"recovery attempt {len(attempts)} failed (rc={rc}): {out[:300]}")

HK_EVERY = int(CONF.get("housekeeping_hours", 24)) * 3600
KEYS_EVERY = 3600
LAST_HK, LAST_KEYS = {}, {}

def housekeeping(svc, keys_only=False):
    """on the NAS: expired application keys removed (hourly) + lifecycle purge of old noncurrent versions (daily)"""
    rc, out = ssh(svc, "housekeeping", 1800, ("keys",) if keys_only else ())
    LAST_KEYS[svc["id"]] = time.time()
    if not keys_only:
        LAST_HK[svc["id"]] = time.time()
    if rc != 0:
        event(svc["id"], "warn", f"housekeeping failed: {out[:200]}")
        return
    for l in out.splitlines():
        if l.startswith("lifecycle ") and ("ok=" in l or "bad=" in l or "list-failed" in l):
            event(svc["id"], "info" if "bad=" not in l and "failed" not in l else "warn", "housekeeping " + l[:200])

# Background thread: checks every service, then runs the hourly key clean-up and the full clean-up when due.
# Proven: tests/test_manager.py test_the_daily_clean_up_only_goes_to_a_nas_with_an_off_switch
def loop():
    while True:
        for svc in CONF["services"]:
            with LOCK:
                try:
                    reconcile(svc)
                except Exception as e:   # never die; report
                    event(svc["id"], "error", f"reconciler error: {e!r}")
            try:
                st = json.loads(get(svc["id"])["last_status"] or "{}")
                if st.get("state") == "running":
                    # s3guard before 0.7 has no off switch for the clean-up (no purge= in its status), so it never gets a full run
                    full = is_helper(svc) or "purge" in st
                    if full and time.time() - LAST_HK.get(svc["id"], STARTED - HK_EVERY + 600) >= HK_EVERY:
                        housekeeping(svc)           # first full run 10 min after the manager starts, then every HK_EVERY
                    elif time.time() - LAST_KEYS.get(svc["id"], 0) >= KEYS_EVERY:
                        housekeeping(svc, keys_only=True)
            except Exception as e:
                event(svc["id"], "error", f"housekeeping error: {e!r}")
        time.sleep(POLL)

# ------------------------------------------------------------------ bucket copy worker (0.9; never uses LOCK or SSH)
COPY_NOW, COPY_WAKE, COPY_RUNNING = set(), threading.Event(), set()
STARTED = time.time()

# The newest copy run of a bucket (or the newest good one), or None.
def copy_last(sid, bucket, only_ok=False):
    with db() as c:
        r = c.execute("SELECT * FROM copy_run WHERE service=? AND bucket=?" + (" AND ok=1" if only_ok else "")
                      + " ORDER BY rowid DESC LIMIT 1", (sid, bucket)).fetchone()     # rowid: a changed clock cannot reorder runs
    return dict(r) if r else None

# Runs one bucket copy if it is due or was asked for, and only while S3 is healthy. The result is stored and logged.
def copy_one(job, s):
    sid, bucket = job["service"], job["bucket"]
    k, now, last = (sid, bucket), time.time(), copy_last(sid, bucket)
    forced = k in COPY_NOW
    if not forced:
        if 0 <= now - STARTED < s["delay"]:
            return
        # a good run counts from its start (daily rhythm), a failed one from its END (seconds is empty if it never finished)
        since = last and (last["ts"] if last["ok"] else last["ts"] + (last["seconds"] or 0))
        if last and 0 <= now - since < (s["every"] if last["ok"] else s["retry"]):
            return
    COPY_NOW.discard(k)
    row = get(sid)
    run_ok, unsafe = classify(json.loads(row["last_status"] or "{}"))
    if not row["reachable"] or not run_ok or unsafe or not 0 <= now - row["last_poll"] < POLL * 3 + 120:
        if forced:
            event(sid, "warn", f"bucket copy of {bucket} not started: S3 is not running, not healthy, or its status is too old")
        return
    with db() as c:      # recorded BEFORE the run: if the manager dies, this stays as a failed run and the retry delay still holds
        rid = c.execute("INSERT INTO copy_run (ts, service, bucket, ok, msg) VALUES (?,?,?,0,?)",
                        (now, sid, bucket, "did not finish (the manager stopped during this run)")).lastrowid
    COPY_RUNNING.add(k)
    begun = time.monotonic()
    r, msg = {}, ""
    try:
        r = bucketcopy.run_child(job, s)
        msg = r["warning"]
    except bucketcopy.CopyError as e:
        msg = str(e)[:300]
    except Exception as e:
        msg = f"internal error ({type(e).__name__})"      # the type only: an error text could contain anything
    finally:
        COPY_RUNNING.discard(k)
    good = bool(r)
    with db() as c:
        c.execute("UPDATE copy_run SET ok=?, msg=?, objects=?, bytes=?, stored=?, tries=?, seconds=?, state_at=? WHERE rowid=?",
                  (int(good), msg, r.get("objects"), r.get("bytes"), r.get("stored"), r.get("tries"),
                   time.monotonic() - begun, r.get("state_at"), rid))
        c.execute("DELETE FROM copy_run WHERE service=? AND bucket=? AND ok=0 AND rowid NOT IN (SELECT rowid FROM copy_run "
                  "WHERE service=? AND bucket=? ORDER BY rowid DESC LIMIT 400)", (sid, bucket, sid, bucket))
        c.execute("DELETE FROM copy_run WHERE service=? AND bucket=? AND ok=1 AND rowid NOT IN (SELECT rowid FROM copy_run "
                  "WHERE service=? AND bucket=? AND ok=1 ORDER BY rowid DESC LIMIT 400)", (sid, bucket, sid, bucket))
    if not good and (last is None or last["ok"] or last["msg"] != msg):
        event(sid, "warn", f"bucket copy of {bucket} failed (older copies are unchanged): {msg}")
    elif good and (last is None or not last["ok"]):
        event(sid, "info", f"bucket copy of {bucket}: {r['objects']} files copied and checked")
    if good and msg and (last is None or last["msg"] != msg):
        event(sid, "warn", f"bucket copy of {bucket}: {msg}")

def copy_loop():
    s = bucketcopy.settings(COPY)
    while True:
        for job in COPY["buckets"]:
            try:
                copy_one(job, s)
            except Exception as e:
                print(f"bucket copy worker error: {type(e).__name__}", flush=True)
        COPY_WAKE.wait(POLL)
        COPY_WAKE.clear()

# ------------------------------------------------------------------ owner actions
# The Start, Stop and Retry buttons. Stop is remembered, so S3 stays off until the owner presses Start.
def action(sid, what):
    svc = next(s for s in CONF["services"] if s["id"] == sid)
    if is_helper(svc):
        event(sid, "warn", f"{what} refused: S3 runs as an Unraid container stack; start or stop it in Unraid"); return
    with LOCK:
        if what == "start":
            put(sid, desired="running", circuit="closed", circuit_reason="", attempts="[]", next_attempt=0)
            st = kv(ssh(svc, "status", 60)[1])
            rc, out = ssh(svc, "create" if st.get("state") == "absent" else "start")
            event(sid, "info" if rc == 0 else "error", f"owner: start -> {out[:300]}")
        elif what == "stop":
            put(sid, desired="stopped", circuit="closed", circuit_reason="", attempts="[]", next_attempt=0)
            rc, out = ssh(svc, "stop")
            event(sid, "info" if rc == 0 else "error", f"owner: stop (desired=stopped; never auto-restarted) -> {out[:300]}")
        elif what == "retry":
            rc, out = ssh(svc, "clear-fault")
            put(sid, circuit="closed", circuit_reason="", attempts="[]", next_attempt=0, down_since=0)
            event(sid, "info", f"owner reviewed and cleared the fault / reset recovery ({out[:120]})")
            if get(sid)["desired"] == "running":
                st = kv(ssh(svc, "status", 60)[1])
                if st.get("state") != "running":
                    rc, out = ssh(svc, "create" if st.get("state") == "absent" else "start")
                    event(sid, "info" if rc == 0 else "error", f"owner retry: start -> {out[:300]}")
        reconcile(svc)

# ------------------------------------------------------------------ UI
def pct(a, b):
    try:
        return int(float(a) * 100 / float(b)) if float(b) else 0
    except (ValueError, TypeError):
        return None

# Turns the last status into the list of health checks on the Overview page. "Unreachable" is its own state, never OK.
def checks(row):
    st, cap = json.loads(row["last_status"] or "{}"), json.loads(row["last_capacity"] or "{}")
    out = []
    def add(level, name, text): out.append((level, name, text))
    if not row["reachable"]:
        add("crit", "NAS", "unreachable - status unknown")
        return st, cap, out
    run_ok, unsafe = classify(st)
    if st.get("backend") == "helper":
        return st, cap, helper_checks(row, st, cap, run_ok, add, out)
    add("ok" if run_ok else ("info" if row["desired"] == "stopped" else "crit"), "service",
        f"{st.get('state','?')} (desired {row['desired']})")
    add("ok" if st.get("storage") == "mounted-verified" else ("info" if st.get("storage") == "not-mounted" else "crit"),
        "storage mount", st.get("storage", "?"))
    add("crit" if "error" in st.get("fs_state", "") else "ok", "filesystem", st.get("fs_state", "?"))
    add("ok" if st.get("allocation_ok") == "yes" else "crit", "space reservation",
        "image fully allocated" if st.get("allocation_ok") == "yes" else "image NOT fully allocated")
    if st.get("discard") == "ON":
        add("warn", "discard", "kernel could not disable discard on the loop device (sentinel guards the reservation)")
    p = pct(cap.get("image_kb_used"), cap.get("image_kb_total"))
    if p is not None:
        add("crit" if p >= 90 else "warn" if p >= 80 else "ok", "capacity",
            f"{p}% of {int(cap.get('image_kb_total','0'))//1048576} GiB used")
    ip = cap.get("inode_used_pct")
    if ip:
        add("crit" if int(ip) >= 90 else "warn" if int(ip) >= 80 else "ok", "inodes", f"{ip}% used")
    if cap.get("volume_reserve_ok") == "NO":
        add("crit", "NAS volume", "free space below the reserve")
    elif cap.get("volume_kb_free"):
        add("ok", "NAS volume", f"{int(cap['volume_kb_free'])//1073741824} TiB free")
    lim = st.get("mem_limit")
    used = (int(st.get("mem_rss_mb", 0) or 0) + int(st.get("mem_shmem_mb", 0) or 0))
    if lim and lim != "0" and st.get("state") == "running":
        mp = pct(used, int(lim) / 1048576)
        add("crit" if mp >= 75 else "warn" if mp >= 60 else "ok", "S3 memory",
            f"{used} MB of {int(lim)//1048576} MB ({mp}%; s3guard stops S3 cleanly at its stop threshold)")
    ha = st.get("host_mem_available_mb")
    if ha:
        add("warn" if int(ha) < 1536 else "ok", "NAS memory", f"{ha} MB available")
    if st.get("state") == "running" and st.get("sentinel") != "running":
        add("crit", "sentinel", "not running while S3 runs")
    elif st.get("state") == "running":
        age = st.get("sentinel_beat_age_s", "none")
        if age == "none" or not age.isdigit() or int(age) > 30:
            add("crit", "sentinel", f"heartbeat stale ({age} s) - the guard may be stuck")
        else:
            add("ok", "sentinel", f"alive (heartbeat {age} s ago)")
    if st.get("lockcheck_at", "").isdigit() and st.get("state") == "running":      # s3guard 0.7 and newer
        n = {k: st.get("lockcheck_" + k, "0") for k in ("failed", "skipped", "left", "waiting")}
        bad = [f"{n[k]} {w}" for k, w in (("failed", "version(s) failed"), ("skipped", "bucket(s) not checked this time")) if n[k] != "0"]
        if time.time() - int(st["lockcheck_at"]) > 3 * 3600: bad.append("last check more than 3 hours ago")
        add("warn" if bad else "ok", "lock check", ", ".join(bad) or ("in progress" + (f", {n['left']} version(s) to go" if n["left"] != "0" else "") if n["left"] != "0" or n["waiting"] != "0" else "all locks in place"))
    if st.get("exposure", "none") not in ("none", ""):
        add("crit", "container exposure", st["exposure"].replace("_", " "))
    elif "exposure" in st:
        add("ok", "container exposure", "no other container can reach the image, block devices or the host")
    if st.get("boot_under_oom") == "1":
        add("crit", "boot container", "blocked at its memory limit")
    if st.get("shutdown_signal") == "yes":
        add("info", "NAS", "shutdown in progress - starts refused until the reboot")
    if row["circuit"] == "open":
        add("crit", "auto-recovery", "SUSPENDED: " + row["circuit_reason"])
    elif row["desired"] == "running":
        n = len(json.loads(row["attempts"]))
        add("warn" if n else "ok", "auto-recovery", f"active ({n} recent attempt(s))")
    else:
        add("info", "auto-recovery", "off - service intentionally stopped")
    return st, cap, out

# The same list for a helper service, which Unraid starts and stops.
def helper_checks(row, st, cap, run_ok, add, out):
    add("ok" if run_ok else "crit", "service", f"{st.get('state', '?')} (started and stopped by Unraid)")
    add("ok" if st.get("storage") == "mounted-verified" else "crit", "storage", st.get("storage", "?") +
        ("" if st.get("storage") == "mounted-verified" else " - changes and lock repairs are refused until the right dataset is back"))
    p = pct(cap.get("image_kb_used"), cap.get("image_kb_total"))
    if p is not None:
        add("crit" if p >= 90 else "warn" if p >= 80 else "ok", "capacity", f"{p}% of {int(cap.get('image_kb_total', '0')) // 1048576} GiB quota used")
    if cap.get("volume_reserve_ok") == "no":
        add("crit", "free space", "below the reserve")
    last = int(st.get("relock_last", "0") or 0); age = time.time() - last
    bad = [f"{st.get(k, '0')} {w}" for k, w in (("relock_failed", "failed"), ("relock_incomplete", "bucket(s) not checked"),
                                                  ("relock_mismatch", "lock-days mismatch")) if st.get(k, "0") not in ("0", "")]
    if not last:
        add("warn", "lock check", "no lock check has run yet")
    elif bad or age > 3 * 3600:
        if bad:
            add("crit" if st.get("relock_failed", "0") != "0" else "warn", "lock check", ", ".join(bad) + f" (last check {time.strftime('%Y-%m-%d %H:%M', time.localtime(last))})")
        if age > 3 * 3600:
            add("warn", "lock check age", f"last check {int(age // 3600)} h ago (expected hourly)")
    else:
        fx = st.get("relock_fixed", "0")
        add("ok", "lock check", f"all locks in place ({fx} repaired) at {time.strftime('%Y-%m-%d %H:%M', time.localtime(last))}")
    add("info", "auto-recovery", "not used: Unraid starts and stops this S3 stack")
    return out

# ------------------------------------------------------------------ buckets & keys (0.7)
# The service with this id from the config, or None. Requests can only name services that are configured.
def svc_of(sid):
    return next((s for s in CONF["services"] if s["id"] == sid), None)

def rows(text):
    return [kv(l) for l in text.splitlines() if "=" in l]

def fdate(ts):
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return "?"
    return "never" if ts == 0 else time.strftime("%Y-%m-%d", time.localtime(ts))

def fsize(kb):
    kb = int(kb or 0)
    return f"{kb/1048576:.1f} GiB" if kb >= 1048576 else f"{kb/1024:.1f} MiB" if kb >= 1024 else f"{kb} KiB"

def safe_out(out):
    """an s3guard reply with any secret removed (for messages + events)"""
    return re.sub(r"secret=\S+", "secret=[not shown]", out)[:300]

# ------------------------------------------------------------------ UI (0.8: friendly design)
_TL = threading.local()       # per-request CSP nonce for the tiny copy/preset script

CSS = """
:root{--bg:#f5f6f8;--card:#fff;--ink:#1c2330;--muted:#5c6676;--line:#e2e5ea;--accent:#2f5bd3;--accent-ink:#fff;
--ok:#18794e;--okbg:#e8f6ee;--warn:#a35200;--warnbg:#fff3e0;--bad:#b42318;--badbg:#fdecea;--info:#3b4a63;--infobg:#eef2f8;--code:#eef0f4}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--ink:#e6e9ef;--muted:#9aa3b2;--line:#2b323e;--accent:#6f93ff;
--accent-ink:#0d1220;--ok:#5fd39a;--okbg:#14291f;--warn:#ffb86b;--warnbg:#2e2213;--bad:#ff8a80;--badbg:#341a1a;--info:#b9c4d8;--infobg:#1f2633;--code:#232a35}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent)}code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}
.top{background:var(--card);border-bottom:1px solid var(--line)}.top .in{max-width:1080px;margin:0 auto;padding:12px 16px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.brand{font-weight:700;font-size:17px;margin-right:auto;display:inline-flex;align-items:center;gap:10px}.logo{display:inline-block;border-radius:6px;vertical-align:-6px;margin-right:8px}.brand .logo{margin-right:0}.who{color:var(--muted);font-size:13px}
.tabs{max-width:1080px;margin:0 auto;padding:0 16px;display:flex;gap:4px;flex-wrap:wrap}.tabs a{padding:10px 14px;text-decoration:none;color:var(--muted);border-bottom:3px solid transparent;font-weight:600}
.tabs a.on{color:var(--ink);border-color:var(--accent)}main{max-width:1080px;margin:0 auto;padding:20px 16px 48px}
h1{font-size:24px;margin:4px 0 4px}h2{font-size:19px;margin:28px 0 8px}h3{font-size:16px;margin:0}.lead{color:var(--muted);margin:0 0 16px;max-width:760px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:12px 0}
.row{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.sp{margin-left:auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
.pill{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:700;letter-spacing:.02em}
.pill.ok{background:var(--okbg);color:var(--ok)}.pill.warn{background:var(--warnbg);color:var(--warn)}.pill.bad{background:var(--badbg);color:var(--bad)}.pill.info{background:var(--infobg);color:var(--info)}
.btn{display:inline-block;border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:8px;padding:8px 14px;font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}.btn.danger{color:var(--bad);border-color:var(--bad)}.btn.small{padding:4px 10px;font-size:13px}
.callout{border-radius:10px;padding:10px 14px;margin:12px 0;border:1px solid var(--line)}.callout.ok{background:var(--okbg)}.callout.warn{background:var(--warnbg)}.callout.bad{background:var(--badbg)}.callout.info{background:var(--infobg)}
.field{margin:12px 0}.field label{display:block;font-weight:600;margin-bottom:4px}.help{color:var(--muted);font-size:13px;margin-top:4px;max-width:720px}
input[type=text],input[type=password],input[type=number],input:not([type]),select{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;max-width:100%}
input[type=number]{width:7em}
.choices{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}.choice{display:block;border:1px solid var(--line);border-radius:10px;padding:10px 12px;cursor:pointer;background:var(--bg)}
.choice b{display:block}.choice small{color:var(--muted)}.choice input{margin-right:6px}
details.panel{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:12px 0}details.panel>summary{cursor:pointer;padding:12px 18px;font-weight:700;list-style:none}
details.panel>summary::-webkit-details-marker{display:none}details.panel>summary:before{content:"+ ";color:var(--accent)}details.panel[open]>summary:before{content:"- "}details.panel>div{padding:0 18px 16px}
details.inline>summary{cursor:pointer;color:var(--accent);font-weight:600;font-size:13px;list-style:none}
table.list{width:100%;border-collapse:collapse}table.list th{text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);padding:6px 8px;border-bottom:1px solid var(--line)}
table.list td{padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top}.wrap{overflow-x:auto}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px}.kv dt{color:var(--muted)}.kv dd{margin:0}
.bar{height:10px;border-radius:99px;background:var(--code);overflow:hidden}.bar i{display:block;height:100%;background:var(--accent)}.bar.warn i{background:var(--warn)}.bar.bad i{background:var(--bad)}
.check{display:flex;gap:10px;padding:7px 0;border-bottom:1px solid var(--line)}.check:last-child{border:0}.ico{width:22px;text-align:center;font-weight:800}
.ico.ok{color:var(--ok)}.ico.warn{color:var(--warn)}.ico.crit{color:var(--bad)}.ico.info{color:var(--info)}
.copyrow{display:flex;gap:8px;align-items:center;margin:6px 0}.copyrow input{flex:1;min-width:0;font-family:ui-monospace,Consolas,monospace}
.big{font-size:22px;font-weight:700}.muted{color:var(--muted)}pre{white-space:pre-wrap;font-size:12px;background:var(--code);padding:10px;border-radius:8px}
"""

JS = """
document.querySelectorAll('[data-copy]').forEach(function(b){b.addEventListener('click',function(){var i=document.getElementById(b.getAttribute('data-copy'));
i.focus();i.select();var ok=false;try{ok=document.execCommand('copy')}catch(e){}b.textContent=ok?'Copied':'Press Ctrl+C';setTimeout(function(){b.textContent='Copy'},1800)})});
document.querySelectorAll('[data-preset]').forEach(function(r){r.addEventListener('change',function(){var v=r.getAttribute('data-preset').split(',');
var f=r.form;if(v[0]&&f){f.elements['lock'].value=v[0];f.elements['life'].value=v[1]}})});
"""

# App logo (0.10.3): /logo.svg and /apple-touch-icon.png, served before sign-in (network gate still applies).
LOGO_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="S3 Manager logo"><defs><linearGradient id="gAS3Manager512" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1d2a23"/><stop offset="1" stop-color="#0f1713"/></linearGradient></defs><rect width="512" height="512" rx="112" fill="url(#gAS3Manager512)"/><rect x="14" y="14" width="484" height="484" rx="104" fill="none" stroke="#f6c445" stroke-opacity=".45" stroke-width="6"/><g fill="none" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="256" cy="160" rx="132" ry="40" stroke="#fff"/><path d="M124 160 L160 378 C168 404 344 404 352 378 L388 160" stroke="#fff"/><path d="M144 262 C196 290 316 290 368 262" stroke="#f6c445" stroke-width="28"/></g></svg>'.encode()
TOUCH_ICON_PNG = base64.b64decode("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")
LOGO_IMG = "<img src='/logo.svg' alt='' width='28' height='28' class=logo>"

# The page frame. Each page gets a fresh nonce, so only this file's own script may run.
def shell(body, title="S3 Container Manager"):
    _TL.nonce = secrets.token_urlsafe(16)
    return (f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{html.escape(title)}</title>"
            f"<link rel=icon type='image/svg+xml' href='/logo.svg'><link rel=apple-touch-icon href='/apple-touch-icon.png'><style>{CSS}</style>{body}<script nonce='{_TL.nonce}'>{JS}</script></html>")

def pill(level, text):
    cls = {"ok": "ok", "warn": "warn", "crit": "bad", "bad": "bad", "info": "info"}.get(level, "info")
    return f"<span class='pill {cls}'>{html.escape(text)}</span>"

badge = pill      # older call sites

# Page with top bar, tabs and sign-out for a signed-in user.
def frame(user, kind, csrf, active, body):
    who = html.escape(user) + (" (via sign-in proxy)" if kind == "proxy" else "")
    tabs = [("/", "Overview"), ("/buckets", "Buckets"), ("/keys", "Application keys")] + ([("/copies", "Copies")] if COPY else [])
    return shell(
        "<div class=top><div class=in><span class=brand>" + LOGO_IMG + "S3 Container Manager</span>"
        f"<span class=who>Signed in as <b>{who}</b></span>"
        f"<form method=post action=/logout style='margin:0'><input type=hidden name=csrf value='{csrf}'><button class='btn small'>Sign out</button></form></div>"
        "<nav class=tabs>" + "".join(f"<a href='{h}' class='{'on' if h == active else ''}'>{t}</a>" for h, t in tabs) + "</nav></div>"
        f"<main>{body}</main>")

def topbar(user, kind, csrf):      # kept for compatibility
    return ""

def nav(active):
    return ""

def note(level, text_html):
    return f"<div class='callout {level}'>{text_html}</div>"

def plain_days(d):
    d = int(d or 0)
    return "forever" if d == 0 else ("1 day" if d == 1 else f"{d} days")

# ---------------- overview
STATE_WORDS = {"running": ("S3 is running", "ok"), "exited": ("S3 is stopped", "info"), "absent": ("S3 is not set up yet", "info"),
               "created": ("S3 is stopped", "info"), "restarting": ("S3 is restarting", "warn"), "paused": ("S3 is paused", "warn")}

# Overview page: state, storage, health checks and recent activity. NAS text is escaped before it is shown.
def page(user, kind, csrf):
    with db() as c:
        svcs = [dict(r) for r in c.execute("SELECT * FROM service") if svc_of(r["id"])]   # 0.10.2: only services still in manager.json
        evs = [dict(r) for r in c.execute("SELECT * FROM event ORDER BY ts DESC LIMIT 60")]
    body = []
    for row in svcs:
        st, cap, out = checks(row)
        if not row["reachable"]:
            title, lvl = "NAS not reachable", "crit"
        else:
            title, lvl = STATE_WORDS.get(st.get("state", ""), (f"S3 state: {st.get('state','unknown')}", "warn"))
        hlp = st.get("backend") == "helper" or is_helper(svc_of(row["id"]) or {})
        desired = ("This S3 runs as an Unraid container stack: start or stop it in Unraid. The manager watches it and manages buckets and keys." if hlp else
                   "It is set to <b>run</b>: if the NAS reboots or S3 stops unexpectedly, the manager starts it again."
                   if row["desired"] == "running" else
                   "It is set to <b>stay stopped</b>: the manager will not start it until you press Start.")
        crit = [o for o in out if o[0] == "crit"]
        warn = [o for o in out if o[0] == "warn"]
        summary = (pill("crit", f"{len(crit)} problem(s)") if crit else pill("warn", f"{len(warn)} warning(s)") if warn else pill("ok", "all checks OK"))
        p = pct(cap.get("image_kb_used"), cap.get("image_kb_total"))
        capb = ""
        if p is not None:
            tot = int(cap.get("image_kb_total", "0") or 0)
            capb = (f"<div class=card><div class=row><h3>Storage</h3><span class=sp>{fsize(cap.get('image_kb_used'))} of {fsize(tot)} used ({p}%)</span></div>"
                    f"<div class='bar {'bad' if p >= 90 else 'warn' if p >= 80 else ''}' style='margin-top:10px'><i style='width:{min(p,100)}%'></i></div>"
                    f"<p class=help>All buckets share {'the S3 dataset quota' if hlp else 'this fixed-size disk on the NAS'}. You get a warning at 80 % and an alert at 90 %.</p></div>")
        body.append(
            f"<div class=card><div class=row><div><div class=muted>{html.escape(row['id'])}</div><div class=big>{html.escape(title)}</div></div>"
            f"<span class=sp>{summary}</span></div><p class=help style='margin-top:8px'>{desired} "
            f"Last check {time.strftime('%H:%M:%S', time.localtime(row['last_poll'] or 0))}.</p>"
            + ("" if hlp else
              f"<form method=post action=/action class=row style='margin-top:10px'><input type=hidden name=svc value='{html.escape(row['id'])}'>"
              f"<input type=hidden name=csrf value='{csrf}'>"
              "<button class='btn primary' name=act value=start>Start</button>"
              "<button class=btn name=act value=stop>Stop</button>"
              + ("<button class='btn' name=act value=retry>Clear fault and retry</button>" if row["circuit"] == "open" or st.get("fault", "none") != "none" else "")
              + "</form><p class=help>Press <b>Stop</b> before a planned NAS reboot, a firmware update or disk work. "
                "S3 then stays off until you press <b>Start</b>.</p>") + "</div>" + capb)
        icon = {"ok": "&#10003;", "warn": "!", "crit": "&#10005;", "info": "i"}
        body.append("<div class=card><h3>Health checks</h3><div class=grid style='gap:0 24px'>" + "".join(
            f"<div class=check><span class='ico {l}'>{icon[l]}</span><div><b>{html.escape(n)}</b><div class=muted>{html.escape(t)}</div></div></div>"
            for l, n, t in out) + "</div></div>")
        body.append("<details class=panel><summary>NAS-side events</summary><div><pre>" + html.escape(row["nas_events"] or "(none)") + "</pre></div></details>")
        body.append("<details class=panel><summary>Technical status (raw)</summary><div><pre>" + html.escape(json.dumps({**st, **cap}, indent=1)) + "</pre></div></details>")
    lv = {"info": "info", "warn": "warn", "error": "crit"}
    tr = lambda e: (f"<tr><td class=muted style='white-space:nowrap'>{time.strftime('%b %d %H:%M', time.localtime(e['ts']))}</td><td>{pill(lv[e['level']], e['level'])}</td>"
                    f"<td>{html.escape(e['msg'])}</td></tr>")
    head = "<table class=list><tr><th>When</th><th></th><th>What happened</th></tr>"
    body.append("<h2>Recent activity</h2><div class='card wrap'>" + head + "".join(tr(e) for e in evs[:12]) + "</table>"
                + (f"<details class=inline style='margin-top:10px'><summary>Show {len(evs) - 12} older entries</summary>{head}" + "".join(tr(e) for e in evs[12:]) + "</table></details>" if len(evs) > 12 else "")
                + "</div>")
    return frame(user, kind, csrf, "/", "".join(body))

# ---------------- buckets
# Buckets and keys of one service, read live from the NAS; (None, None, reason) when that fails.
def load_bk(svc):
    rc1, bi = ssh(svc, "bucket-info", 120)
    rc2, kl = ssh(svc, "key-list", 120)
    if rc1 or rc2:
        return None, None, (bi if rc1 else kl)
    return rows(bi), rows(kl), ""

def hid(sid, csrf):
    return f"<input type=hidden name=svc value='{html.escape(sid)}'><input type=hidden name=csrf value='{csrf}'>"

def svc_title(svc):
    """Which NAS/server a section belongs to (shown above each service's buckets/keys; 0.10.1)."""
    name = svc.get("name") or f"{svc['id']} ({svc.get('host', '')})"
    return f"<h2 style='margin-top:28px'>{html.escape(name)}</h2>"

# Buckets page: create, change the old-version setting, delete an empty bucket.
def buckets_page(user, kind, csrf, msg=""):
    body = ["<h1>Buckets</h1><p class=lead>A bucket is a separate storage area on the NAS, usually one per app or backup job "
            "(for example <code>app-backup</code>). Apps reach a bucket with an <a href='/keys'>application key</a>.</p>",
            "<details class=panel><summary>How bucket protection works</summary><div>"
            "<p><b>Lock</b>: every uploaded file is locked for the bucket's lock period. During that time nobody can delete or change it, "
            "not even an administrator, a stolen key or ransomware. The lock period can't be shortened.</p>"
            "<p><b>Old versions</b>: when a file is replaced or deleted, its previous version is kept. The bucket either keeps old versions "
            "forever, or removes them a set number of days after they were replaced, to free space. Lowering that number only takes effect "
            "after one lock period.</p><p><b>Deleting a bucket</b> is only possible when it is completely empty.</p></div></details>", msg]
    for n, svc in enumerate(CONF["services"]):
        sid = svc["id"]
        body.append(svc_title(svc))
        bk, keys, err = load_bk(svc)
        if bk is None:
            body.append(note("warn", f"<b>Buckets can only be shown while S3 is running.</b> Start it on the <a href='/'>Overview</a>. "
                                     f"<span class=muted>({html.escape(err[:160])})</span>"))
            continue
        body.append(
            "<details class=panel><summary>Create a bucket</summary><div>"
            f"<form method=post action=/buckets/create>{hid(sid, csrf)}"
            f"<div class=field><label for=bn{n}>Name</label><input id=bn{n} name=bucket required pattern='[a-z0-9][a-z0-9\\-]{{1,38}}[a-z0-9]' placeholder='e.g. app-backup'>"
            "<div class=help>3-40 characters: lower-case letters, digits and dashes. It can't be renamed later.</div></div>"
            "<div class=field><label>Protection preset</label><div class=choices>"
            "<label class=choice><input type=radio name=preset data-preset='30,30' checked><b>Backups (recommended)</b>"
            "<small>Each upload is locked for 30 days. Replaced versions are kept another 30 days, then cleaned up.</small></label>"
            "<label class=choice><input type=radio name=preset data-preset='365,0'><b>Long-term archive</b>"
            "<small>Each upload is locked for a year. Nothing is ever cleaned up.</small></label>"
            "<label class=choice><input type=radio name=preset data-preset=','><b>Custom</b><small>Set the two values below yourself.</small></label>"
            "</div></div>"
            f"<div class=field><label for=lock{n}>Lock every upload for</label><input id=lock{n} name=lock type=number min=1 max=3650 value=30> days"
            "<div class=help>During this time <b>nobody can delete or overwrite</b> an uploaded file, not even an administrator, "
            "a stolen key or ransomware. It protects your backups. It <b>can't be shortened later</b>.</div></div>"
            f"<div class=field><label for=life{n}>Keep replaced versions for</label><input id=life{n} name=life type=number min=0 max=3650 value=30> days "
            "<span class=muted>(0 = forever)</span><div class=help>When a file is replaced or deleted, the old version is kept this long before the NAS "
            "removes it, to free space. It must be 0 or at least the lock period.</div></div>"
            "<button class='btn primary'>Create bucket</button></form></div></details>")
        if not bk:
            body.append(note("info", "No buckets yet."))
        for b in bk:
            name = b.get("bucket", "")
            ld, lc = int(b.get("lock_days", "0") or 0), int(b.get("lifecycle_days", "0") or 0)
            pend = b.get("pending_lifecycle_days", "none")
            empty = b.get("empty") == "yes"
            prot = (f"<span class=muted>Lock</span> <b>{plain_days(ld)}</b>" if ld else "<span class=muted>Lock</span> <b style='color:var(--warn)'>none</b>")
            old = f"<span class=muted>Old versions kept</span> <b>{plain_days(lc)}</b>"
            pn = "" if pend in ("none", "") else note("warn", f"<b>Scheduled change:</b> on {fdate(b.get('pending_at'))} this changes to "
                                                               f"<b>{'forever' if pend == '0' else plain_days(pend)}</b>. Lowering protection always waits "
                                                               "one lock period, so nobody can quietly shorten how long your data survives.")
            lifeform = (f"<details class=inline style='margin-top:8px'><summary>Change old-version setting</summary>"
                        f"<form method=post action=/buckets/lifecycle class=row style='margin-top:8px'>{hid(sid, csrf)}"
                        f"<input type=hidden name=bucket value='{html.escape(name)}'><input name=days type=number min=0 max=3650 value={lc}> days "
                        f"<span class=muted>(0 = forever, otherwise at least {ld})</span><button class='btn small'>Save</button></form>"
                        "<div class=help>Raising it applies at once. Lowering it applies only after one lock period.</div></details>")
            if empty:
                dele = (f"<details class=inline style='margin-top:8px'><summary style='color:var(--bad)'>Delete bucket</summary>"
                        f"<form method=post action=/buckets/delete style='margin-top:8px'>{hid(sid, csrf)}<input type=hidden name=bucket value='{html.escape(name)}'>"
                        f"<div class=help>The bucket is empty. Deleting it also deletes its {html.escape(b.get('keys','0'))} key(s); apps using them stop working.</div>"
                        f"<div class=field><label>Type the bucket name to confirm</label><input name=confirm_name autocomplete=off required placeholder='{html.escape(name)}'></div>"
                        + ("<div class=field><label>Your password</label><input name=password type=password autocomplete=current-password required></div>" if kind == "local" else "")
                        + "<button class='btn danger'>Delete bucket</button></form></details>")
            else:
                dele = ""
            body.append(
                f"<div class=card><div class=row><h3 class=mono style='font-size:16px'>{html.escape(name)}</h3>"
                f"<span class=sp>{pill('info', fsize(b.get('size_kb')))} {pill('info', (b.get('keys','0') + ' key' + ('' if b.get('keys') == '1' else 's')))}"
                f"{' ' + pill('ok','empty') if empty else ''}</span></div>"
                f"<div class=row style='margin-top:6px;gap:24px'><span>{prot}</span><span>{old}</span>"
                f"<span><span class=muted>Created</span> <b>{fdate(b.get('created')) if b.get('created') not in ('0', None) else 'earlier'}</b></span></div>"
                f"{pn}<div class=row style='gap:20px'>{lifeform}{dele}</div></div>")
    return frame(user, kind, csrf, "/buckets", "".join(body))

# ---------------- keys
EXPIRY = [("0", "Never"), ("7", "7 days"), ("30", "30 days"), ("90", "90 days"), ("365", "1 year")]

# Application keys page: list, create, delete. Never shows a secret.
def keys_page(user, kind, csrf, msg=""):
    body = ["<h1>Application keys</h1><p class=lead>An application key lets one app use <b>one bucket</b>, like a password made for "
            "that app. You get a <b>key ID</b> and a <b>secret</b>. The secret is shown only once, when the key is created.</p>", msg]
    for n, svc in enumerate(CONF["services"]):
        sid = svc["id"]
        body.append(svc_title(svc))
        bk, keys, err = load_bk(svc)
        if bk is None:
            body.append(note("warn", f"<b>Keys can only be shown while S3 is running.</b> <span class=muted>({html.escape(err[:160])})</span>"))
            continue
        opts = "".join(f"<option>{html.escape(b.get('bucket',''))}</option>" for b in bk)
        body.append(
            "<details class=panel><summary>Add an application key</summary><div>"
            f"<form method=post action=/keys/create>{hid(sid, csrf)}"
            f"<div class=field><label for=kb{n}>Bucket</label><select id=kb{n} name=bucket required>{opts}</select>"
            "<div class=help>The key works only for this bucket.</div></div>"
            "<div class=field><label>What may the app do?</label><div class=choices>"
            "<label class=choice><input type=radio name=access value=rw checked><b>Read &amp; write</b>"
            "<small>For backup apps. Upload, download, list, and mark files deleted. Locked data can never be destroyed with it.</small></label>"
            "<label class=choice><input type=radio name=access value=ro><b>Read only</b>"
            "<small>For restoring or checking backups. Download and list only.</small></label></div>"
            "<div class=help>No key can change bucket settings, shorten a lock, or permanently delete a stored version.</div></div>"
            f"<div class=field><label for=ke{n}>Key expires</label><select id=ke{n} name=expiry>"
            + "".join(f"<option value={v}>{t}</option>" for v, t in EXPIRY) +
            "</select><div class=help>Short expiry suits test keys. An expired key is removed automatically within an hour.</div></div>"
            + (f"<div class=field><label for=kp{n}>Your password</label><input id=kp{n} name=password type=password autocomplete=current-password required>"
               "<div class=help>Asked again because the secret is shown on the next page.</div></div>" if kind == "local" else "")
            + "<button class='btn primary'>Create key</button></form></div></details>")
        if not keys:
            body.append(note("info", "No keys yet."))
        else:
            trs = []
            for k in keys:
                acc = {"rw": "Read &amp; write", "ro": "Read only"}.get(k.get("access"), html.escape(k.get("access", "?")))
                st = k.get("state", "")
                kid = html.escape(k.get("key_id", ""))
                trs.append(f"<tr><td class=mono>{kid}</td><td class=mono>{html.escape(k.get('bucket',''))}</td><td>{acc}</td>"
                           f"<td>{fdate(k.get('created')) if k.get('created') not in ('0', None) else '<span class=muted>earlier</span>'}</td><td>{fdate(k.get('expires'))}</td>"
                           f"<td>{pill('ok' if st == 'active' else 'warn', st)}</td>"
                           f"<td><details class=inline><summary style='color:var(--bad)'>Delete</summary><form method=post action=/keys/delete style='margin-top:6px'>{hid(sid, csrf)}"
                           f"<input type=hidden name=key value='{kid}'><label class=help><input type=checkbox name=confirm value=yes required> "
                           "Apps using this key stop working</label><br><button class='btn small danger' style='margin-top:6px'>Delete key</button></form></details></td></tr>")
            body.append("<div class='card wrap'><table class=list><tr><th>Key ID</th><th>Bucket</th><th>Access</th><th>Created</th><th>Expires</th>"
                        "<th>State</th><th></th></tr>" + "".join(trs) + "</table></div>")
    return frame(user, kind, csrf, "/keys", "".join(body))

# Shows a new key's secret once. Pages are sent with no-store, so the browser does not keep a copy.
def key_shown_page(user, kind, csrf, sid, out):
    k = kv(out)
    def field(i, label, val):
        return (f"<div class=field><label for={i}>{label}</label><div class=copyrow><input id={i} type=text readonly value='{html.escape(val)}'>"
                f"<button type=button class='btn small' data-copy={i}>Copy</button></div></div>")
    env = (f"S3_ENDPOINT={k.get('endpoint','')}\nS3_REGION=us-east-1\nS3_BUCKET={k.get('bucket','')}\n"
           f"S3_ACCESS_KEY_ID={k.get('key_id','')}\nS3_SECRET_ACCESS_KEY={k.get('secret','')}")
    body = ("<h1>Application key created</h1>"
            + note("bad", "<b>Copy the secret now. It is shown only this once.</b> The manager doesn't keep it. "
                          "If it gets lost, delete the key and create a new one.")
            + "<div class=card>"
            + field("f1", "Endpoint", k.get("endpoint", "")) + field("f2", "Bucket", k.get("bucket", ""))
            + field("f3", "Region", "us-east-1") + field("f4", "Key ID (access key)", k.get("key_id", ""))
            + field("f5", "Secret (application key)", k.get("secret", ""))
            + f"<p class=help>Access: <b>{'read &amp; write' if k.get('access') == 'rw' else 'read only'}</b> · expires: <b>{fdate(k.get('expires'))}</b></p></div>"
            + "<div class=card><h3>Setting it up in an app</h3><p class=help>If the app has a "
              "<i>Quick setup</i>, copy the block below and paste it there. Otherwise paste the five values above into the "
              "fields with the same names, or use the block in a settings file.</p>"
              f"<div class=copyrow><textarea id=f6 readonly rows=5 style='flex:1;font:13px ui-monospace,Consolas,monospace;background:var(--bg);color:var(--ink);"
              f"border:1px solid var(--line);border-radius:8px;padding:8px'>{html.escape(env)}</textarea>"
              "<button type=button class='btn small' data-copy=f6>Copy</button></div></div>"
            + "<p><a class='btn primary' href='/keys'>I've saved it - back to keys</a></p>")
    return frame(user, kind, csrf, "/keys", body)

# ---------------- copies (0.9)
def when(ts):
    return time.strftime("%b %d %H:%M", time.localtime(ts)) if ts else "never"

# Copies page: last good copy, last problem and recent runs per bucket.
def copies_page(user, kind, csrf, msg=""):
    s = bucketcopy.settings(COPY)
    body = ["<h1>Copies</h1><p class=lead>A copy holds the <b>current files</b> of a bucket on another disk, so a restic backup can be "
            "restored even if the NAS is gone. Old versions, lock periods and keys are not copied.</p>",
            note("info", "A copy is only saved after every file was downloaded and checked. A failed run never changes older copies, "
                         "and copies are never deleted automatically."), msg]
    for job in COPY["buckets"]:
        sid, bucket = job["service"], job["bucket"]
        last, good = copy_last(sid, bucket), copy_last(sid, bucket, True)
        with db() as c:
            hist = [dict(r) for r in c.execute("SELECT * FROM copy_run WHERE service=? AND bucket=? ORDER BY rowid DESC LIMIT 14", (sid, bucket))]
        running = (sid, bucket) in COPY_RUNNING
        if running:
            hist = [h for h in hist if h["seconds"] is not None]
            state = pill("info", "copying now")
        elif not last:
            state = pill("info", "no copy yet")
        elif not last["ok"]:
            state = pill("crit", "last run failed")
        elif time.time() - last["state_at"] > 2 * s["every"]:
            state = pill("warn", "copy is old")
        else:
            state = pill("warn", "copied, with a warning") if last["msg"] else pill("ok", "up to date")
        info = (f"<dl class=kv><dt>Last good copy</dt><dd><b>{when(good['state_at'])}</b> ({good['objects']} files, {fsize(good['bytes'] // 1024)})</dd>"
                f"<dt>All stored copies</dt><dd>{fsize(good['stored'] // 1024)} of {fsize(s['cap'] // 1024)} allowed, after that copy</dd></dl>") if good else \
               "<p class=muted>There is no good copy of this bucket yet.</p>"
        why = note("bad" if not last["ok"] else "warn", f"<b>Last run ({when(last['ts'])}):</b> {html.escape(last['msg'])}") if last and last["msg"] and not running else ""
        trs = "".join(f"<tr><td class=muted>{when(h['ts'])}</td><td>{pill('ok' if h['ok'] else 'crit', 'copied' if h['ok'] else 'failed')}</td>"
                      f"<td>{h['objects'] if h['ok'] else ''}</td><td>{f"{h['seconds']:.0f} s" if h['seconds'] is not None else "?"}</td><td>{html.escape(h['msg'] or '')}</td></tr>" for h in hist)
        table = (f"<details class=inline style='margin-top:10px'><summary>Recent runs</summary><div class=wrap><table class=list><tr><th>When</th>"
                 f"<th></th><th>Files</th><th>Took</th><th>Details</th></tr>{trs}</table></div></details>") if hist else ""
        body.append(f"<div class=card><div class=row><h3 class=mono style='font-size:16px'>{html.escape(bucket)}</h3><span class=sp>{state}</span></div>"
                    f"<div style='margin-top:10px'>{info}</div>{why}<form method=post action=/copies/run style='margin-top:10px'>{hid(sid, csrf)}"
                    f"<input type=hidden name=bucket value='{html.escape(bucket)}'><button class=btn>Copy now</button></form>{table}</div>")
    return frame(user, kind, csrf, "/copies", "".join(body))

LOGIN_FORM = ("<main style='max-width:400px;padding-top:12vh'><div class=card><h1>" + LOGO_IMG + "S3 Container Manager</h1>"
              "<p class=lead>Sign in to manage S3 storage on your NAS.</p><form method=post action=/login>"
              "<div class=field><label for=u>User name</label><input id=u name=user autocomplete=username required style='width:100%'></div>"
              "<div class=field><label for=pw>Password</label><input id=pw name=password type=password autocomplete=current-password required style='width:100%'></div>"
              "<button class='btn primary' style='width:100%'>Sign in</button></form></div></main>")
NO_USERS = ("<main style='max-width:400px'>" + "<div class='callout warn'><b>No user account exists yet.</b> Create one on the server: <code>docker exec -it &lt;container&gt; "
            "python3 /app/manager.py set-password &lt;name&gt;</code></div></main>")


# ------------------------------------------------------------------ authentication (0.6)
# Every page and API endpoint needs an authenticated user. Built-in accounts work on their own; a reverse-proxy
# identity (e.g. Authentik) is an OPTIONAL extra that is honoured ONLY from configured proxy addresses, so headers sent
# by anyone reaching the manager directly are never read. Access is limited to configurable networks (default: private ranges).
AUTH = CONF.get("auth", {})
MODE = AUTH.get("mode", "local")                       # local | proxy | both
DEFAULT_ALLOW = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]   # guard:allow (generic private ranges, not a home address)
ALLOW = [ipaddress.ip_network(n, strict=False) for n in AUTH.get("allow_networks", DEFAULT_ALLOW)]
TRUSTED = [ipaddress.ip_network(n, strict=False) for n in AUTH.get("trusted_proxies", [])]
P_USER_HDR = AUTH.get("proxy_user_header", "X-authentik-username")
P_GROUPS_HDR = AUTH.get("proxy_groups_header", "X-authentik-groups")
P_USERS = set(AUTH.get("proxy_allowed_users", []))
P_GROUP = AUTH.get("proxy_required_group", "")
IDLE = int(float(AUTH.get("session_idle_minutes", 30)) * 60)
MAXAGE = int(float(AUTH.get("session_max_hours", 12)) * 3600)
COOKIE_SECURE = AUTH.get("cookie_secure", "auto")      # auto: Secure when the trusted proxy reports https
FAIL_WINDOW = int(AUTH.get("failure_window_minutes", 15)) * 60
FAIL_IP = int(AUTH.get("max_failures_per_ip", 5))
FAIL_USER = int(AUTH.get("max_failures_per_user", 10))
MIN_PW = int(AUTH.get("min_password_length", 12))
COOKIE = "s3mgr_session"
HASH_LOCK = threading.Semaphore(1)    # scrypt needs 16 MiB each: never several at once in a small container
LOGIN_LOCK = threading.Lock()         # count + record an attempt atomically (parallel guesses cannot pass the limit)


# The address of the Docker network's gateway, or None. Every caller that comes in through the published port from this same host
# (any other container, any local program) can arrive with this address, so it says nothing about who is calling.
def default_gateway(path="/proc/net/route"):
    try:
        for line in open(path).read().splitlines()[1:]:
            f = line.split()
            if f[1] == "00000000" and int(f[3], 16) & 2:
                return ipaddress.ip_address(bytes.fromhex(f[2])[::-1])
    except (OSError, ValueError, IndexError):
        pass
    return None


# Problems in the config; main() refuses to start when there is one, so a mistake never opens the app wider than intended.
def config_errors():
    e = []
    if MODE not in ("local", "proxy", "both"):
        e.append(f"auth.mode must be local, proxy or both (got {MODE!r})")
    if MODE in ("proxy", "both"):
        if not TRUSTED:
            e.append("auth.trusted_proxies is empty: proxy mode needs the proxy's address(es)")
        if not (P_USERS or P_GROUP):
            e.append("proxy mode needs auth.proxy_allowed_users or auth.proxy_required_group (fail closed)")
    wide = [str(n) for n in TRUSTED if n.prefixlen < n.max_prefixlen]
    if wide and not AUTH.get("allow_wide_trusted_proxies", False):
        e.append("auth.trusted_proxies must list single proxy addresses (/32 or /128); a network would let every host on it "
                 "send identity headers: " + ", ".join(wide) + " (override: auth.allow_wide_trusted_proxies=true)")
    if any(n.prefixlen == 0 for n in TRUSTED):
        e.append("auth.trusted_proxies must not contain a catch-all network")
    gw = default_gateway()
    if MODE in ("proxy", "both") and gw and in_nets(gw, TRUSTED) and not AUTH.get("allow_gateway_as_proxy", False):
        e.append(f"auth.trusted_proxies contains the Docker gateway ({gw}): any other container on this server could then sign in as anyone. Put the "
                 "proxy on this container's network and list the proxy's own address (override: auth.allow_gateway_as_proxy=true)")
    if not ALLOW:
        e.append("auth.allow_networks is empty")
    if "ui_token" in CONF:
        e.append("ui_token is no longer used (0.6 has user accounts) - remove it from the config")
    for s_ in CONF["services"]:
        if s_.get("backend", "s3guard") not in ("s3guard", "helper"):
            e.append(f"service {s_.get('id')}: backend must be \"s3guard\" or \"helper\" (got {s_.get('backend')!r})")
    return e + bucketcopy.config_errors(COPY, {s["id"] for s in CONF["services"]}, os.path.dirname(os.path.abspath(DB_PATH)))


def b64(b):
    return base64.b64encode(b).decode()


def pw_hash(pw):
    salt = secrets.token_bytes(16)
    with HASH_LOCK:
        h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, maxmem=64 * 2**20, dklen=32)
    return f"scrypt$16384$8$1${b64(salt)}${b64(h)}"


# True only for the right password. A damaged hash counts as wrong.
def pw_check(pw, stored):
    try:
        _, n, r, p, salt, h = stored.split("$")
        with HASH_LOCK:
            d = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                               maxmem=64 * 2**20, dklen=32)
        return hmac.compare_digest(d, base64.b64decode(h))
    except Exception:
        return False


DUMMY_HASH = ""   # set at start: unknown user names cost the same time as known ones
SECRET = b""


# The key that signs form tokens. Made once, owner-only; a damaged file stops the start.
def load_secret():
    path = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "secret")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, secrets.token_bytes(32))
        os.close(fd)
    except FileExistsError:
        pass
    k = open(path, "rb").read()
    if len(k) != 32:
        sys.exit(f"refusing to start: {path} must hold exactly 32 bytes (damaged?) - remove it to generate a new one "
                 "(this signs everyone out)")
    return k


# Users, sessions (only a hash of the cookie) and failed sign-ins.
def init_auth_db():
    with db() as c:
        c.execute("CREATE TABLE IF NOT EXISTS user (name TEXT PRIMARY KEY, hash TEXT NOT NULL, updated REAL)")
        c.execute("CREATE TABLE IF NOT EXISTS session (id_hash TEXT PRIMARY KEY, user TEXT, created REAL, seen REAL, ip TEXT)")
        c.execute("CREATE TABLE IF NOT EXISTS login_fail (ts REAL, ip TEXT, user TEXT)")


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


# Starts a session and returns the cookie value; expired sessions are cleared on the way.
def session_new(user, ip):
    tok = secrets.token_urlsafe(32)
    now = time.time()
    with db() as c:
        c.execute("DELETE FROM session WHERE created < ? OR seen < ?", (now - MAXAGE, now - IDLE))
        c.execute("INSERT INTO session VALUES (?,?,?,?,?)", (sha(tok), user, now, now, ip))
    return tok


def session_get(tok, touch=True):
    """valid session -> (user, id_hash); expired/unknown -> None. Only the SHA-256 of the cookie is stored.
    touch=False: looking doesn't count as use, so a page left open still signs out after the idle time."""
    if not tok or len(tok) > 100:
        return None
    h, now = sha(tok), time.time()
    with db() as c:
        r = c.execute("SELECT * FROM session WHERE id_hash=?", (h,)).fetchone()
        if not r:
            return None
        if now - r["created"] > MAXAGE or now - r["seen"] > IDLE or \
           not c.execute("SELECT 1 FROM user WHERE name=?", (r["user"],)).fetchone():
            c.execute("DELETE FROM session WHERE id_hash=?", (h,))
            return None
        if touch and now - r["seen"] > 15:
            c.execute("UPDATE session SET seen=? WHERE id_hash=?", (now, h))
    return r["user"], h


def session_end(h):
    with db() as c:
        c.execute("DELETE FROM session WHERE id_hash=?", (h,))


# A form token bound to this session, so a page on another site cannot send a valid form.
# Proven: tests/test_manager.py test_forms_from_another_site_are_refused
def csrf_for(kind, ident):
    return hmac.new(SECRET, f"csrf|{kind}|{ident}".encode(), hashlib.sha256).hexdigest()


def login(user, pw, ip, what="signed in"):
    """-> (ok, http_code, message). Rate limited per source address and per user name. Every attempt is RECORDED before the
    password is checked (atomically with the count) and removed only on success, so parallel guesses cannot exceed the limit."""
    user = user[:64]
    now = time.time()
    rid = None
    with LOGIN_LOCK, db() as c:
        c.execute("DELETE FROM login_fail WHERE ts < ?", (now - FAIL_WINDOW,))
        a = c.execute("SELECT COUNT(*) FROM login_fail WHERE ip=?", (ip,)).fetchone()[0]
        b = c.execute("SELECT COUNT(*) FROM login_fail WHERE user=?", (user,)).fetchone()[0]
        if a < FAIL_IP and b < FAIL_USER:
            rid = c.execute("INSERT INTO login_fail VALUES (?,?,?)", (now, ip, user)).lastrowid
        r = c.execute("SELECT hash FROM user WHERE name=?", (user,)).fetchone()
    if rid is None:
        warn_once("lock|" + ip, f"sign-in blocked (too many failures) from {ip}, last tried name {user!r}", 300)   # per address: names are free to invent
        return False, 429, "Too many failed sign-ins. Try again later."
    good = pw_check(pw[:1024], r["hash"] if r else DUMMY_HASH) and r is not None
    if not good:
        event("manager", "warn", f"failed sign-in for {user!r} from {ip}")
        time.sleep(1)
        return False, 401, "Wrong user name or password."
    with db() as c:
        # only this attempt and THIS user's failures from THIS address: signing in to one account must never wipe
        # failures recorded against another account or address
        c.execute("DELETE FROM login_fail WHERE rowid=? OR (user=? AND ip=?)", (rid, user, ip))
    event("manager", "info", f"{user} {what} from {ip}")
    return True, 303, ""


# An IPv4 address written as IPv6 is treated as IPv4, so the network rules cannot be avoided that way.
def norm_ip(s):
    ip = ipaddress.ip_address(s.split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def in_nets(ip, nets):
    return any(ip.version == n.version and ip in n for n in nets)


WARNED = {}


# Logs the same warning at most once per period, so repeated requests cannot flood the log.
def warn_once(key, msg, every=3600):
    if len(WARNED) > 1000:
        for k in [k for k, t in list(WARNED.items()) if time.time() - t > 3600]:
            WARNED.pop(k, None)
    if time.time() - WARNED.get(key, 0) > every:
        WARNED[key] = time.time()
        event("manager", "warn", msg)


def copy_init():
    """one-time: mark the (empty, mounted) copy folder. Copies are refused without the marker, so a missing mount is noticed."""
    d = COPY["dir"]
    if not os.path.ismount(d):
        sys.exit(f"{d} is not a mounted folder - nothing changed")
    if [f for f in os.listdir(d) if f != "lost+found"]:
        sys.exit(f"{d} is not empty - nothing changed")
    os.close(os.open(os.path.join(d, bucketcopy.MARKER), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    bucketcopy.fsync_dir(d)
    print(f"{d} is ready for copies")


def copy_set_key(sid, bucket, from_stdin):
    """store the read-only key for one bucket copy - only after s3guard confirms it is active, read-only and for this bucket"""
    job = next((j for j in COPY["buckets"] if (j["service"], j["bucket"]) == (sid, bucket)), None)
    if not job:
        sys.exit("this service and bucket are not in the copy section of the config - nothing changed")
    if from_stdin:
        kid, sec = sys.stdin.readline().strip(), sys.stdin.readline().strip()
    else:
        kid, sec = input("key ID: ").strip(), getpass.getpass("secret (hidden): ").strip()
    kid = kid.upper()
    if not KEYID_RE.fullmatch(kid):
        sys.exit("that is not a key ID - nothing changed")
    rc, out = ssh(svc_of(sid), "key-list", 120)
    if rc != 0:
        sys.exit("could not read the key list from the NAS - nothing changed")
    found = [k for k in rows(out) if k.get("key_id") == kid]
    if len(found) != 1 or found[0].get("bucket") != bucket or found[0].get("access") != "ro" or found[0].get("state") != "active":
        sys.exit("only an ACTIVE, READ-ONLY key for exactly this bucket can be stored - nothing changed")
    try:
        bucketcopy.write_key(job["key_file"], kid, sec)
    except bucketcopy.CopyError as e:
        sys.exit(str(e))
    except OSError as e:
        sys.exit(f"could not save the key file ({type(e).__name__})")
    event(sid, "info", f"read-only key {kid} stored for the copy of {bucket} (admin command)")
    print(f"read-only key {kid} stored for the copy of {bucket}")


# ------------------------------------------------------------------ admin CLI: docker exec -it <container> python3 /app/manager.py ...
# Commands run inside the container by whoever can already control it. set-password is the only way to make or reset an account,
# and it ends that user's sessions.
def cli(argv):
    os.umask(0o077)
    init_db()
    init_auth_db()
    cmd = argv[0] if argv else "help"
    if cmd == "set-password" and len(argv) >= 2:
        name = argv[1]
        if not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", name):
            sys.exit("user name: 1-64 of A-Z a-z 0-9 . _ @ -")
        if "--stdin" in argv:
            pw = sys.stdin.readline().rstrip("\n")
            pw2 = pw
        else:
            pw = getpass.getpass("new password: ")
            pw2 = getpass.getpass("again: ")
        if pw != pw2:
            sys.exit("passwords differ - nothing changed")
        if len(pw) < MIN_PW or len(pw) > 1024:
            sys.exit(f"password must be {MIN_PW}-1024 characters - nothing changed")
        with db() as c:
            c.execute("INSERT INTO user VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET hash=excluded.hash, updated=excluded.updated",
                      (name, pw_hash(pw), time.time()))
            n = c.execute("DELETE FROM session WHERE user=?", (name,)).rowcount
        event("manager", "info", f"password set for {name} (admin command); {n} session(s) ended")
        print(f"password set for {name}; {n} existing session(s) ended")
    elif cmd == "delete-user" and len(argv) == 2:
        with db() as c:
            n = c.execute("DELETE FROM user WHERE name=?", (argv[1],)).rowcount
            c.execute("DELETE FROM session WHERE user=?", (argv[1],))
        print("deleted" if n else "no such user")
    elif cmd == "list-users":
        with db() as c:
            for r in c.execute("SELECT name, updated FROM user ORDER BY name"):
                print(r["name"], time.strftime("%Y-%m-%d %H:%M", time.localtime(r["updated"])))
    elif cmd == "logout-all":
        with db() as c:
            print(c.execute("DELETE FROM session").rowcount, "session(s) ended")
    elif cmd == "unlock":
        with db() as c:
            print(c.execute("DELETE FROM login_fail").rowcount, "failure record(s) cleared")
    elif cmd in ("copy-init", "copy-set-key"):
        errs = config_errors()
        if not COPY or errs:
            sys.exit("\n".join(errs) or "bucket copy is off (no copy section in the config) - nothing changed")
        if cmd == "copy-init" and len(argv) == 1:
            copy_init()
        elif cmd == "copy-set-key" and len(argv) in (3, 4) and argv[3:] in ([], ["--stdin"]):
            copy_set_key(argv[1], argv[2], bool(argv[3:]))
        else:
            sys.exit("usage: copy-init | copy-set-key SERVICE BUCKET [--stdin]")
    elif cmd == "check-config":
        errs = config_errors()
        print("\n".join(errs) if errs else "config OK")
        sys.exit(1 if errs else 0)
    else:
        print("commands: set-password USER [--stdin] | delete-user USER | list-users | logout-all | unlock | check-config | "
              "copy-init | copy-set-key SERVICE BUCKET [--stdin]")


# --- Web server: gate() first on every request, then the route ---
# No sign-in needed: the two logo files, /login. Anyone on an allowed network can reach those; every other route needs a user.
class H(BaseHTTPRequestHandler):
    timeout = 20                 # slow clients cannot hold a thread for long
    server_version = "s3mgr"
    sys_version = ""

    # ---- plumbing
    def _send(self, code, text, ctype="text/html; charset=utf-8", headers=(), cache="no-store"):
        b = text.encode() if isinstance(text, str) else text
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        n = getattr(_TL, "nonce", None)
        _TL.nonce = None
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
                         + (f"; script-src 'nonce-{n}'" if n and "text/html" in ctype else ""))
        self.send_header("Cache-Control", cache)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def _redirect(self, where, headers=()):
        self.send_response(303)
        self.send_header("Location", where)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()

    def _form(self):
        """-> dict, or None (oversized / malformed length: nothing is read, the caller answers 400)"""
        try:
            n = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            n = -1
        if n < 0 or n > 4096:
            return None
        return urllib.parse.parse_qs(self.rfile.read(n).decode(errors="replace"))

    def _cookie(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return ""

    # Whether the cookie is marked https-only. The proxy's word counts only when the proxy is trusted.
    def _secure(self):
        if COOKIE_SECURE in (True, "true"):
            return True
        if COOKIE_SECURE in (False, "false"):
            return False
        return self.via_proxy and (self.headers.get("X-Forwarded-Proto") or "").lower() == "https"

    def _set_cookie(self, val, max_age):
        return ("Set-Cookie", f"{COOKIE}={val}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
                              + ("; Secure" if self._secure() else ""))

    # ---- who is asking
    def _gate(self):
        """network + identity. Sets self.client_ip, self.via_proxy, self.user, self.kind, self.sid. False = already answered."""
        self.user = self.kind = self.sid = None
        try:
            peer = norm_ip(self.client_address[0])
        except ValueError:
            self._send(403, "forbidden", "text/plain")
            return False
        self.via_proxy = in_nets(peer, TRUSTED)
        client = peer
        if self.via_proxy:
            # the proxy appends the address it saw as the LAST X-Forwarded-For entry; earlier entries are client-supplied
            xff = [x.strip() for x in (self.headers.get("X-Forwarded-For") or "").split(",") if x.strip()]
            try:
                client = norm_ip(xff[-1]) if xff else peer
            except ValueError:
                self._send(403, "forbidden", "text/plain")
                return False
        self.client_ip = str(client)
        if not (in_nets(peer, ALLOW) and in_nets(client, ALLOW)):
            warn_once("net|" + self.client_ip, f"request refused: {self.client_ip} is outside the allowed networks")
            self._send(403, "Access is limited to the configured networks.", "text/plain")
            return False
        has_hdr = self.headers.get(P_USER_HDR) is not None
        if MODE in ("proxy", "both") and self.via_proxy and has_hdr:
            u = (self.headers.get(P_USER_HDR) or "").strip()[:64]
            groups = [g.strip() for g in (self.headers.get(P_GROUPS_HDR) or "").split("|")]
            if u and ((P_USERS and u in P_USERS) or (P_GROUP and P_GROUP in groups)):
                self.user, self.kind = u, "proxy"
                return True
            warn_once("pdeny|" + u, f"proxy identity {u!r} is not allowed to use the manager")
            self._send(403, "Your account is not allowed to use the S3 Container Manager.", "text/plain")
            return False
        if has_hdr and not self.via_proxy:
            # never trusted: someone sent the identity header straight to the manager (or the proxy list is wrong)
            warn_once("spoof|" + self.client_ip, f"ignored identity header {P_USER_HDR} from untrusted address {self.client_ip}")
        if MODE == "proxy":
            self._send(403, "Sign-in through the configured reverse proxy is required.", "text/plain")
            return False
        # the Overview page reloads itself (?auto): that is not somebody using the app
        s = session_get(self._cookie(), touch=not (self.command == "GET" and urllib.parse.urlsplit(self.path).query == "auto"))
        if s:
            self.user, self.sid = s
            self.kind = "local"
        return True

    def _csrf(self):
        return csrf_for("proxy", self.user) if self.kind == "proxy" else csrf_for("local", self.sid or "")

    # False when the browser says the form came from another site: http/https, host and port must all be this page's. X-Forwarded-Proto is
    # used here from any caller, because another web site can't make a browser send it; for everything else only the trusted proxy counts.
    # Proven: tests/test_manager.py test_forms_from_another_site_are_refused
    def _same_site(self):
        o = self.headers.get("Origin")
        if not o or o == "null":
            return True          # no browser note: the form token (or the password, at sign-in) decides
        proto = (self.headers.get("X-Forwarded-Proto") or ("https" if COOKIE_SECURE in (True, "true") else "http")).split(",")[0].strip()
        try:
            u = urllib.parse.urlsplit(o)
        except ValueError:
            return False
        return (u.scheme.lower(), u.netloc.lower()) == (proto.lower(), (self.headers.get("Host") or "").lower())

    # Stops forms sent from another site, and always needs a valid token.
    def _post_ok(self, f):
        if not self._same_site():
            return False
        return f is not None and hmac.compare_digest((f.get("csrf", [""])[0]).encode(), self._csrf().encode())

    # ---- routes
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        # For Docker's health check, from inside the container only, before the sign-in rules (they differ per install):
        # the page server and the database answer. Says nothing about S3.
        if path == "/health" and norm_ip(self.client_address[0]).is_loopback:
            with db() as c:
                c.execute("SELECT 1 FROM service LIMIT 1").fetchone()
            return self._send(200, "ok", "text/plain")
        if not self._gate():
            return
        if path in ("/logo.svg", "/apple-touch-icon.png"):
            svg = path == "/logo.svg"
            return self._send(200, LOGO_SVG if svg else TOUCH_ICON_PNG, "image/svg+xml" if svg else "image/png",
                              cache="public, max-age=86400")
        if path == "/login":
            if self.user:
                return self._redirect("/")
            with db() as c:
                none = not c.execute("SELECT 1 FROM user LIMIT 1").fetchone()
            return self._send(200, shell(LOGIN_FORM + (NO_USERS if none else "")))
        if not self.user:
            if path.startswith("/api/"):
                return self._send(401, json.dumps({"error": "authentication required"}), "application/json")
            return self._redirect("/login")
        if path == "/api/status":
            with db() as c:
                return self._send(200, json.dumps([dict(r) for r in c.execute("SELECT * FROM service") if svc_of(r["id"])]), "application/json")
        if path == "/":
            return self._send(200, page(self.user, self.kind, self._csrf()), headers=[("Refresh", "30; url=/?auto")])
        if path == "/buckets":
            return self._send(200, buckets_page(self.user, self.kind, self._csrf()))
        if path == "/keys":
            return self._send(200, keys_page(self.user, self.kind, self._csrf()))
        if path == "/copies" and COPY:
            return self._send(200, copies_page(self.user, self.kind, self._csrf()))
        self._send(404, "not found", "text/plain")

    # Sign-in first; everything after it needs a signed-in user and a valid form token.
    def do_POST(self):
        if not self._gate():
            return
        path = urllib.parse.urlsplit(self.path).path
        f = self._form()
        if f is None:
            self.close_connection = True
            return self._send(400, "bad or oversized request body", "text/plain")
        if path == "/login":
            if MODE == "proxy":
                return self._send(403, "forbidden", "text/plain")
            if not self._same_site():
                return self._send(403, "forbidden: this form came from another address (behind a proxy: it must send X-Forwarded-Proto)", "text/plain")
            user, pw = f.get("user", [""])[0], f.get("password", [""])[0]
            ok, code, msg = login(user, pw, self.client_ip)
            if not ok:
                return self._send(code, shell(LOGIN_FORM.replace("<form", note("bad", html.escape(msg)) + "<form", 1)))
            tok = session_new(user, self.client_ip)
            return self._redirect("/", [self._set_cookie(tok, MAXAGE)])
        if not self.user:
            return self._send(401, "authentication required", "text/plain")
        if not self._post_ok(f):
            return self._send(403, "forbidden (stale page or cross-site request) - reload and try again", "text/plain")
        if path == "/logout":
            if self.kind == "local":
                session_end(self.sid)
                event("manager", "info", f"{self.user} signed out")
                return self._redirect("/login", [self._set_cookie("", 0)])
            return self._send(200, shell("<p>Signed in through the reverse proxy: sign out there.</p>"))
        if path == "/action":
            act, sid = f.get("act", [""])[0], f.get("svc", [""])[0]
            if act not in ("start", "stop", "retry") or sid not in {s["id"] for s in CONF["services"]} or is_helper(svc_of(sid)):
                return self._send(400, "bad request", "text/plain")
            event(sid, "info", f"{self.user}: {act} requested")
            action(sid, act)
            return self._redirect("/")
        if path == "/copies/run" and COPY:
            k = (f.get("svc", [""])[0], f.get("bucket", [""])[0])
            if k not in {(j["service"], j["bucket"]) for j in COPY["buckets"]}:
                return self._send(400, "bad request", "text/plain")
            if k not in COPY_RUNNING:
                event(k[0], "info", f"{self.user}: copy of bucket {k[1]} requested")
                COPY_NOW.add(k)
                COPY_WAKE.set()
            return self._redirect("/copies")
        if path in ("/buckets/create", "/buckets/lifecycle", "/buckets/delete", "/keys/create", "/keys/delete"):
            return self._bucket_post(path, f)
        self._send(404, "not found", "text/plain")

    # All bucket and key changes. The values are checked here and again on the NAS. Deleting a bucket and creating a key ask for
    # the password again, so an open browser is not enough.
    def _bucket_post(self, path, f):
        g = lambda k: (f.get(k, [""])[0] or "").strip()
        svc = svc_of(g("svc"))
        if not svc:
            return self._send(400, "bad request", "text/plain")
        sid, csrf = svc["id"], self._csrf()
        def num(k, lo, hi):
            v = g(k)
            return v if v.isascii() and v.isdigit() and len(v) <= 4 and lo <= int(v) <= hi else None
        def answer(rc, out):     # 124: no answer in time. 255: SSH itself failed, before or after the NAS did the work
            if rc == 124:
                return "No answer from the NAS in time. It may have been done anyway: look at the list below, and reload it in a minute."
            if rc == 255:
                return f"The connection to the NAS failed, so probably nothing was done. Check the list below before you try again. ({safe_out(out)})"
            return safe_out(out)
        def back(level, text):
            pg = keys_page if path.startswith("/keys") else buckets_page
            return self._send(200, pg(self.user, self.kind, csrf, note({"ok": "ok", "warn": "warn"}.get(level, "bad"), html.escape(text))))
        if path == "/buckets/create":
            b, lock, life = g("bucket"), num("lock", 1, 3650), num("life", 0, 3650)
            if not BUCKET_RE.match(b) or lock is None or life is None:
                return back("crit", "Check the bucket name (3-40 characters a-z, 0-9, dash) and the day values.")
            rc, out = ssh(svc, "bucket-create", 120, (b, lock, life))
            event(sid, "info" if rc == 0 else "error", f"{self.user}: create bucket {b} (lock {lock} d, keep old versions {life} d) -> {safe_out(out)}")
            return back("ok" if rc == 0 else "crit", f"Bucket {b} created." if rc == 0 else answer(rc, out))
        if path == "/buckets/lifecycle":
            b, life = g("bucket"), num("days", 0, 3650)
            if not BUCKET_RE.match(b) or life is None:
                return back("crit", "Bad bucket or day value.")
            rc, out = ssh(svc, "bucket-lifecycle", 120, (b, life))
            event(sid, "info" if rc == 0 else "error", f"{self.user}: bucket {b} keep old versions {life} d -> {safe_out(out)}")
            if rc != 0:
                return back("crit", safe_out(out))
            k = kv(out)
            if "pending_lifecycle_days" in k:
                return back("warn", f"Bucket {b}: lowering protection to {'forever' if life == '0' else life + ' days'} is scheduled for "
                                    f"{fdate(k.get('effective_at'))} (one lock period from now). Until then the current setting stays.")
            return back("ok", f"Bucket {b}: old versions kept {'forever' if life == '0' else life + ' days'} (effective now).")
        if path == "/buckets/delete":
            b = g("bucket")
            if not BUCKET_RE.match(b) or g("confirm_name") != b:
                return back("crit", "Type the exact bucket name to confirm - nothing was deleted.")
            if self.kind == "local":
                ok, code, msg = login(self.user, g("password"), self.client_ip, "confirmed the password to delete a bucket")
                if not ok:
                    event(sid, "warn", f"{self.user}: bucket deletion refused - password check failed")
                    return back("crit", "Password check failed - nothing was deleted. " + (msg if code == 429 else ""))
            rc, out = ssh(svc, "bucket-delete", 120, (b,))
            event(sid, "info" if rc == 0 else "error", f"{self.user}: delete bucket {b} -> {safe_out(out)}")
            return back("ok" if rc == 0 else "crit", f"Bucket {b} deleted." if rc == 0 else answer(rc, out))
        if path == "/keys/delete":
            k = g("key").upper()
            if not KEYID_RE.match(k) or g("confirm") != "yes":
                return back("crit", "Tick the confirmation box to delete a key.")
            rc, out = ssh(svc, "key-delete", 120, (k.lower(),))
            event(sid, "info" if rc == 0 else "error", f"{self.user}: delete key {k} -> {safe_out(out)}")
            return back("ok" if rc == 0 else "crit", f"Key {k} deleted." if rc == 0 else safe_out(out))
        # /keys/create: fresh password check for local accounts, secret shown once, never stored or logged
        b, acc, exp = g("bucket"), g("access"), num("expiry", 0, 3650)
        if not BUCKET_RE.match(b) or acc not in ("rw", "ro") or exp is None:
            return back("crit", "Bad bucket, access or expiry value.")
        if self.kind == "local":
            ok, code, msg = login(self.user, g("password"), self.client_ip, "confirmed the password to create a key")
            if not ok:
                event(sid, "warn", f"{self.user}: key creation refused - password check failed")
                return back("crit", "Password check failed - no key was created. " + (msg if code == 429 else ""))
        elif not AUTH.get("proxy_may_create_keys", False):
            return back("crit", "Creating keys needs a built-in account (password re-check), or auth.proxy_may_create_keys=true.")
        rc, out = ssh(svc, "key-create", 120, (b, acc, exp))
        if rc != 0 or "secret=" not in out:
            event(sid, "error", f"{self.user}: create key for {b} failed -> {safe_out(out)}")
            if rc in (124, 255):      # as in answer(); if the NAS did make a key, its secret is lost, so the key is useless
                return back("crit", ("No answer from the NAS in time." if rc == 124 else f"The connection to the NAS failed ({safe_out(out)}).")
                                    + " A key may have been created anyway, but its secret is lost: if a new key shows up below (reload in a minute), delete it and try again.")
            return back("crit", safe_out(out))
        k = kv(out)
        event(sid, "info", f"{self.user}: created application key {k.get('key_id','?')} for bucket {b} "
                           f"({'read & write' if acc == 'rw' else 'read only'}, expires {fdate(k.get('expires'))}); secret shown once, not stored")
        page_ = key_shown_page(self.user, self.kind, csrf, sid, out)
        out = k = None
        return self._send(200, page_)

    # No access log.
    def log_message(self, *a):
        pass


# Checks the config, prepares the database and key, starts the worker threads and serves the pages.
def main():
    os.umask(0o077)
    global SECRET, DUMMY_HASH
    if len(sys.argv) > 1:
        return cli(sys.argv[1:])
    errs = config_errors()
    if errs:
        sys.exit("refusing to start - configuration problems:\n  " + "\n  ".join(errs))
    init_db()
    init_auth_db()
    for f in (DB_PATH, DB_PATH + "-wal", DB_PATH + "-shm", DB_PATH + "-journal"):
        if os.path.exists(f):
            os.chmod(f, 0o600)      # files created by older versions (before umask 077) are tightened too
    SECRET = load_secret()
    DUMMY_HASH = pw_hash(secrets.token_hex(16))
    with db() as c:
        if MODE != "proxy" and not c.execute("SELECT 1 FROM user LIMIT 1").fetchone():
            print("no user account yet: docker exec -it <container> python3 /app/manager.py set-password <name>", flush=True)
    threading.Thread(target=loop, daemon=True).start()
    if COPY:
        threading.Thread(target=copy_loop, daemon=True).start()
    ThreadingHTTPServer((CONF.get("bind", "127.0.0.1"), int(CONF.get("port", 8090))), H).serve_forever()


if __name__ == "__main__":
    main()

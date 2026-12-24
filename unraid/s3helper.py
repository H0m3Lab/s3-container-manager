#!/usr/bin/env python3
"""s3helper 0.1.6 - the Unraid S3 helper for S3 Container Manager.

Runs unprivileged in its own container, next to Versity on a private network. No Docker socket, no data mount.
  python3 s3helper.py --run           container entry: sshd (forced command = this file) + the relock loop
  python3 s3helper.py --local init    first install only (docker exec): writes the storage-id object
  (forced command)                    one verb from SSH_ORIGINAL_COMMAND, replies in the same form as s3guard
Verbs: ping status capacity events bucket-info bucket-create bucket-lifecycle bucket-delete key-list key-create key-delete
       housekeeping [keys] relock-status. Start/stop belong to Unraid, not to this helper.
Reads /config (settings, admin login); writes /state (registry, events, scan results). A new key's secret is printed once and never
stored. Tests of bucket deletion and key expiry: tests/test_manager.py; checks marked (untested) have none.
"""
import calendar, datetime, fcntl, html, hashlib, hmac, http.client, json, os, re, secrets, signal, subprocess, sys, threading, time
import urllib.parse

VERSION = "0.1.6"
CONF_DIR, STATE = os.environ.get("S3H_CONFIG", "/config"), os.environ.get("S3H_STATE", "/state")
SYSTEM_BUCKET, STORAGE_KEY = "s3h-system", "storage-id"
STATFS = os.environ.get("S3H_STATFS", "/statfs")    # empty folder INSIDE the dataset, mounted read-only: free space only (A2/S6)
EVENTS_MAX = 1_000_000
EVERY = int(os.environ.get("S3H_RELOCK_EVERY", "3600"))   # seconds between two lock checks
TEMP_RE = re.compile(r"(^|/)\.[0-9]+\.sgwtmp\.[0-9]+$")
ARG_RE, BUCKET_RE, KEY_RE = re.compile(r"^[a-z0-9-]{1,40}$"), re.compile(r"^[a-z0-9](?!.*--)[a-z0-9-]{1,38}[a-z0-9]$"), re.compile(r"^S3G[0-9A-F]{16}$")


class Deny(Exception): pass          # bad request: exit 2 (like s3guard deny)
class Fail(Exception): pass          # could not do it: exit 1 (like s3guard fail)


def now(): return int(time.time())
def utc(t=None): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t if t is not None else time.time()))


# Settings plus the S3 admin login, read fresh for every verb.
def conf():
    c = json.load(open(f"{CONF_DIR}/helper.json"))
    env = dict(l.split("=", 1) for l in open(f"{CONF_DIR}/root.env").read().split() if "=" in l)
    c["ak"], c["sk"] = env["ROOT_ACCESS_KEY"], env["ROOT_SECRET_KEY"]
    c.setdefault("max_buckets", 50); c.setdefault("max_keys_per_bucket", 20); c.setdefault("purge_enabled", False)
    return c


# Adds a line to the event log (one old log is kept). The lock keeps parallel verbs from mixing lines.
def event(msg):
    p = f"{STATE}/events.log"
    with open(f"{STATE}/.events.lock", "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        if os.path.exists(p) and os.path.getsize(p) > EVENTS_MAX: os.replace(p, p + ".1")
        with open(p, "a") as f: f.write(f"{utc()} {msg}\n")


def write_json(name, d):      # atomic
    t = f"{STATE}/{name}.new.{os.getpid()}"
    with open(t, "w") as f: json.dump(d, f); f.flush(); os.fsync(f.fileno())
    os.replace(t, f"{STATE}/{name}")


def read_json(name, default):
    try: return json.load(open(f"{STATE}/{name}"))
    except (OSError, ValueError): return default


# ------------------------------------------------------------------ S3 (SigV4, path style, root credentials)
# A small S3 client with the admin login. Plain HTTP: it only talks to Versity on the private container network.
class S3:
    def __init__(self, c):
        u = urllib.parse.urlsplit(c["versity"]); self.host, self.port, self.ak, self.sk = u.hostname, u.port or 80, c["ak"], c["sk"]

    def req(self, method, bucket="", key="", q=None, body=b"", timeout=60):
        path = "/" + bucket + ("/" + urllib.parse.quote(key, safe="/-_.~") if key else "")
        query = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}" for k, v in sorted((q or {}).items()))
        t = datetime.datetime.now(datetime.timezone.utc); amz = t.strftime("%Y%m%dT%H%M%SZ"); day = amz[:8]
        h = {"host": f"{self.host}:{self.port}", "x-amz-date": amz, "x-amz-content-sha256": hashlib.sha256(body).hexdigest()}
        if body: h["content-md5"] = __import__("base64").b64encode(hashlib.md5(body).digest()).decode()
        signed = ";".join(sorted(h)); scope = f"{day}/us-east-1/s3/aws4_request"
        canon = "\n".join([method, path, query, "".join(f"{k}:{h[k]}\n" for k in sorted(h)), signed, h["x-amz-content-sha256"]])
        sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()]); k = ("AWS4" + self.sk).encode()
        for part in (day, "us-east-1", "s3", "aws4_request"): k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        h["authorization"] = f"AWS4-HMAC-SHA256 Credential={self.ak}/{scope}, SignedHeaders={signed}, Signature={hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()}"
        c = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        try:
            c.request(method, path + ("?" + query if query else ""), body=body, headers=h); r = c.getresponse(); return r.status, r.read()
        finally: c.close()

    def versions(self, bucket):
        """complete version listing: [(key, version, is_marker, latest, lastmodified, size)] or Fail"""
        out, km, vm = [], "", ""
        for _ in range(200):
            q = {"versions": "", "max-keys": 1000}
            if km: q.update({"key-marker": km, "version-id-marker": vm})
            st, d = self.req("GET", bucket, q=q)
            if st != 200: raise Fail(f"listing {bucket} failed (HTTP {st})")
            x = d.decode()
            for t, b in re.findall(r"<(Version|DeleteMarker)>(.*?)</\1>", x, re.S):
                g = lambda n: html.unescape((re.search(f"<{n}>([^<]*)</{n}>", b) or [None, ""])[1])
                lm = calendar.timegm(time.strptime(g("LastModified")[:19], "%Y-%m-%dT%H:%M:%S"))
                out.append((g("Key"), g("VersionId"), t == "DeleteMarker", g("IsLatest") == "true", lm, int(g("Size") or 0)))
            tr = re.search(r"<IsTruncated>(true|false)</IsTruncated>", x)
            if not tr: raise Fail(f"listing {bucket}: no IsTruncated")
            if tr.group(1) == "false":
                seen, uniq = set(), []
                for v in out:
                    if (v[0], v[1]) not in seen: seen.add((v[0], v[1])); uniq.append(v)
                return uniq
            nk, nv = re.search(r"<NextKeyMarker>([^<]*)<", x), re.search(r"<NextVersionIdMarker>([^<]*)<", x)
            nkm, nvm = html.unescape(nk.group(1)) if nk else "", html.unescape(nv.group(1)) if nv else ""
            if not nk or (nkm, nvm) == (km, vm) or (out and nkm < km): raise Fail(f"listing {bucket}: no usable marker")
            km, vm = nkm, nvm
        raise Fail(f"listing {bucket}: too many pages (partial listing never used)")


def admin_user(c, op, ak, sk=None):
    """create-user / delete-user through Versity's admin API (no process ever sees the secret)"""
    a = S3({"versity": c["admin"], "ak": c["ak"], "sk": c["sk"]})
    if op == "create":
        body = (f"<Account><Access>{ak}</Access><Secret>{sk}</Secret><Role>user</Role><UserID>0</UserID><GroupID>0</GroupID>"
                f"<ProjectID>0</ProjectID></Account>").encode()
        st, d = a.req("PATCH", "create-user", body=body)
    else:
        st, d = a.req("PATCH", "delete-user", q={"access": ak})
    if st not in (200, 201, 204): raise Fail(f"admin {op}-user failed (HTTP {st})")


def user_exists(c, ak): return bool(re.search(rf"^{ak}\s", admin(c, "list-users"), re.M))


# Runs Versity's admin tool. The login goes in the environment, not on the command line, where others could read it.
def admin(c, *args, stdin=None):
    env = {"PATH": "/usr/bin:/bin", "ADMIN_ACCESS_KEY": c["ak"], "ADMIN_SECRET_KEY": c["sk"]}
    p = subprocess.run(["/usr/local/bin/versitygw", "admin", "--er", c["admin"], *args], env=env, capture_output=True, text=True, timeout=60)
    if p.returncode: raise Fail(f"admin {args[0]} failed: {(p.stderr or p.stdout).strip()[-160:]}")
    return p.stdout


# ------------------------------------------------------------------ registry (/state/registry.json, one verb at a time)
# Which bucket has which lock, and which key belongs to which bucket. Held under a lock, so verbs run one at a time. No secrets in it.
class Registry:
    def __enter__(self):
        self.lk = open(f"{STATE}/.lock", "a"); deadline = time.time() + 120
        while True:
            try: fcntl.flock(self.lk, fcntl.LOCK_EX | fcntl.LOCK_NB); break
            except OSError:
                if time.time() > deadline: raise Fail("busy (another verb runs)")
                time.sleep(0.2)
        p = f"{STATE}/registry.json"
        self.d = json.load(open(p)) if os.path.exists(p) else {"buckets": {}, "keys": {}}
        return self
    def save(self):
        p = f"{STATE}/registry.json"; t = f"{p}.new"
        with open(t, "w") as f: json.dump(self.d, f, indent=1); f.flush(); os.fsync(f.fileno())
        os.chmod(t, 0o600); os.replace(t, p)
    def __exit__(self, *a): self.lk.close()


# True only when Versity confirms the key is gone.
def remove_user(c, k):
    try: admin_user(c, "delete", k)
    except (Fail, OSError): pass
    return not user_exists(c, k)


# Removes keys whose time is over: the user in Versity, then its line in the bucket rules. A key that can't be removed now stays
# registered and is tried again. Called by the hourly loop below and by the manager's "housekeeping" verb.
# Proven: tests/test_manager.py test_the_helper_removes_expired_keys_by_itself
def expire_keys(c, s3, reg):
    t, K = now(), reg.d["keys"]
    for k, i in list(K.items()):
        if i["expires"] and i["expires"] <= t:
            if not remove_user(c, k): event(f"key {k} expired but could not be removed yet (retried next run)"); continue
            del K[k]; reg.save()
            try: policy_apply(c, s3, reg, i["bucket"])
            except Fail: pass
            event(f"key {k} expired and was removed (bucket {i['bucket']})")


def promote(reg):      # pending lifecycle changes whose waiting period is over
    ch = False
    for b in reg.d["buckets"].values():
        if b.get("pending") is not None and b.get("pending_at", 0) <= now(): b["lifecycle"], b["pending"], b["pending_at"] = b["pending"], None, 0; ch = True
    if ch: reg.save()


# Writes the bucket's access rules from the registry; no live keys = no rules. No key may delete a stored version, change a lock or
# change bucket settings.
def policy_apply(c, s3, reg, b):
    t = now(); live = [(k, v) for k, v in reg.d["keys"].items() if v["bucket"] == b and (v["expires"] == 0 or v["expires"] > t)]
    rw = [k for k, v in live if v["access"] == "rw"]; ro = [k for k, v in live if v["access"] == "ro"]
    if not live:
        st, _ = s3.req("DELETE", b, q={"policy": ""})
        if st not in (200, 204) and s3.req("GET", b, q={"policy": ""})[0] != 404: raise Fail(f"could not remove the policy of {b}")
        return
    arn = f"arn:aws:s3:::{b}"; P = lambda ks: {"AWS": ks}
    stmts = [{"Effect": "Allow", "Principal": P(rw + ro), "Action": ["s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketLocation", "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration"], "Resource": [arn]}]
    if rw:
        stmts += [{"Effect": "Allow", "Principal": P(rw), "Action": ["s3:ListBucketMultipartUploads"], "Resource": [arn]},
                  {"Effect": "Allow", "Principal": P(rw), "Action": ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:DeleteObject", "s3:GetObjectRetention", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"], "Resource": [arn + "/*"]}]
    if ro:
        stmts += [{"Effect": "Allow", "Principal": P(ro), "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"], "Resource": [arn + "/*"]}]
    st, d = s3.req("PUT", b, q={"policy": ""}, body=json.dumps({"Version": "2012-10-17", "Statement": stmts}).encode())
    if st not in (200, 204): raise Fail(f"setting the policy of {b} failed (HTTP {st})")


# ------------------------------------------------------------------ status, capacity, relock
def reachable(s3):
    try: return s3.req("GET", timeout=5)[0] == 200
    except (OSError, http.client.HTTPException): return False


# Stops changes on the wrong or an empty dataset: a known object with this install's id must be there (untested).
def storage_ok(c, s3):
    try: st, d = s3.req("GET", SYSTEM_BUCKET, STORAGE_KEY, timeout=10)
    except OSError: return "unreachable"
    return "mounted-verified" if st == 200 and d.decode().strip() == c["storage_id"] else "MOUNT-UNEXPECTED"


def storage_gate(c, s3, what):
    st = storage_ok(c, s3)
    if st != "mounted-verified":
        event(f"REFUSED {what}: storage is {st} (not the expected dataset)"); raise Fail(f"storage is {st} - nothing changed")


def lock_days(s3, b):
    """A1: the bucket's DefaultRetention days as Versity has it (the source of truth); None = unreadable or none"""
    st, d = s3.req("GET", b, q={"object-lock": ""})
    if st != 200: return None
    x = d.decode(); m = re.search(r"<Days>([0-9]+)</Days>", x)
    return int(m.group(1)) if m and "<Mode>COMPLIANCE</Mode>" in x else None


# Buckets as Versity has them, without the helper's own one.
def buckets_live(c):
    return [b for b in re.findall(r"^([a-z0-9][a-z0-9-]+[a-z0-9])\s", admin(c, "list-buckets"), re.M) if b != SYSTEM_BUCKET]


# Size and free space of the dataset. Fails when the folder is not mounted, so another disk is never measured by mistake.
def free_space():
    if not os.path.ismount(STATFS): raise OSError("not a mount")
    v = os.statvfs(STATFS); return v.f_blocks * v.f_frsize, v.f_bavail * v.f_frsize


def relock_scan(c, s3):
    """add COMPLIANCE (LastModified + lock days) where a version inside its lock period has no retention; never shorten; skip temp keys + markers"""
    res = {"at": now(), "found": 0, "fixed": 0, "failed": 0, "incomplete": 0, "buckets": 0, "bytes": {}, "mismatch": []}
    storage_gate(c, s3, "relock scan")
    reg = read_json("registry.json", {"buckets": {}})
    for b in buckets_live(c):
        res["buckets"] += 1
        try:
            days = lock_days(s3, b)
            if days is None: raise Fail("lock setting unreadable")
            L = s3.versions(b)
        except (Fail, OSError) as e: res["incomplete"] += 1; event(f"relock scan: {b} skipped ({e})"); continue
        r = reg["buckets"].get(b, {}).get("lock_days")
        if r != days: res["mismatch"].append(b); event(f"relock scan: {b} lock days: Versity {days}, helper registry {r} (Versity used)")
        res["bytes"][b] = sum(x[5] for x in L if not x[2])
        try: relock_bucket(s3, b, L, days, res)
        except Exception as e: res["incomplete"] += 1; event(f"relock scan: {b} interrupted ({type(e).__name__}: {str(e)[:100]})")
    write_json("relock.json", res)
    if res["found"] or res["failed"] or res["incomplete"]:
        event(f"relock scan: found {res['found']}, fixed {res['fixed']}, failed {res['failed']}, incomplete buckets {res['incomplete']}")
    return res


# Reads each new lock back; only a confirmed lock counts as fixed.
def relock_bucket(s3, b, L, days, res):
        for key, vid, marker, latest, lm, size in L:
            until = lm + days * 86400
            if marker or until <= now(): continue
            st, d = s3.req("GET", b, key, {"retention": "", "versionId": vid})
            if st == 200 and b"<Mode>" in d: continue
            if TEMP_RE.search(key) and st == 404 and b"NoSuchObjectLockConfiguration" not in d:
                res["temp_skipped"] = res.get("temp_skipped", 0) + 1; continue          # temp file of the engine
            if not (st == 404 and b"NoSuchObjectLockConfiguration" in d): res["failed"] += 1; continue
            res["found"] += 1
            body = (f'<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>COMPLIANCE</Mode><RetainUntilDate>{utc(until)}'
                    f'</RetainUntilDate></Retention>').encode()
            st2, _ = s3.req("PUT", b, key, {"retention": "", "versionId": vid}, body=body)
            st3, d3 = s3.req("GET", b, key, {"retention": "", "versionId": vid})
            if st2 in (200, 204) and st3 == 200 and b"COMPLIANCE" in d3 and utc(until)[:19].encode() in d3:
                res["fixed"] += 1; event(f"relock: {b} {key} {vid} lock set until {utc(until)}")
            else: res["failed"] += 1; event(f"relock FAILED: {b} {key} {vid} (HTTP {st2}/{st3})")


# The expiry round of the loop below, so a key also ends when the manager is down. Only on the right dataset. The registry lock is only taken
# when a key's time is over, so verbs never wait for a round with nothing to do.
def expire_round(c, s3):
    if not any(i["expires"] and i["expires"] <= now() for i in read_json("registry.json", {"keys": {}})["keys"].values()): return
    with Registry() as reg:
        storage_gate(c, s3, "key expiry")
        expire_keys(c, s3, reg)


# Background thread: scans and removes expired keys at start, when Versity comes back, and every hour. An expiry
# round is never closer than 10 minutes to the last one, also when Versity comes and goes or a key can't be removed.
# Proven: tests/test_manager.py test_expiry_runs_hourly_and_never_floods. If the loop ends, the container stops and restarts.
def relock_loop():
    was_up, last, last_exp = False, 0, 0
    try:
        c = conf(); s3 = S3(c)
        while True:
            up = reachable(s3)
            if up and (not was_up or now() - last >= EVERY):      # start, back after being unreachable (10 s poll), or hourly
                with open(f"{STATE}/.scan.lock", "a") as lk:       # its own lock: verbs and status are never blocked by a scan
                    fcntl.flock(lk, fcntl.LOCK_EX)
                    try: relock_scan(c, s3); last = now()
                    except Exception as e:
                        last = now() - EVERY + 600                             # any error: retry in 10 min, never a tight loop
                        try: event(f"relock scan error: {type(e).__name__}: {str(e)[:120]}")
                        except Exception: pass
                if now() - last_exp >= min(EVERY, 600):       # after the scan lock is free: it waits for a running verb instead
                    last_exp = now()
                    try: expire_round(c, s3)
                    except Exception as e:
                        try: event(f"key expiry error: {type(e).__name__}: {str(e)[:120]}")
                        except Exception: pass
            was_up = up; time.sleep(int(os.environ.get("S3H_POLL", "10")))
    finally:
        try: event("relock loop stopped - the container stops so Docker restarts it")
        finally: os._exit(3)


# ------------------------------------------------------------------ verbs
# The command comes from the SSH caller and is untrusted: short, plain characters, at most four words. Nothing here runs a shell with it.
def cmd_ok(cmd):
    if not cmd: raise Deny("no command (interactive login refused)")
    if len(cmd) > 80: raise Deny("command too long")
    if re.search(r"[^a-z0-9 -]", cmd): raise Deny("illegal characters")
    if len(cmd.split()) > 4: raise Deny("too many arguments")


def args_ok(args, n):
    if len(args) > n: raise Deny("too many arguments")
    for a in args:
        if not ARG_RE.match(a): raise Deny("bad argument")


def bucket_arg(b):
    if not BUCKET_RE.match(b) or b == SYSTEM_BUCKET or b.startswith("s3h-"): raise Deny("bad bucket name")
    return b


def num(v, lo, hi, what):
    if not (v.isascii() and v.isdigit()) or len(v) > 4 or not lo <= int(v) <= hi: raise Deny(f"{what} must be {lo}-{hi}")
    return int(v)


# Runs one verb and prints its reply. Status verbs answer even when S3 is down; the others need S3 up. Changes also need the right dataset.
def verb(cmd):
    words = cmd.split(); v, args = (words[0] if words else ""), words[1:]
    c = conf(); s3 = S3(c); say = lambda s: print(s, flush=True)
    if v == "ping": args_ok(args, 0); say(f"OK s3helper {VERSION}"); return
    if v == "status":
        args_ok(args, 0); up = reachable(s3); r = json.load(open(f"{STATE}/relock.json")) if os.path.exists(f"{STATE}/relock.json") else {}
        say(f"state={'running' if up else 'unreachable'} storage={storage_ok(c, s3) if up else 'not-mounted'} fault=none backend=helper "
            f"relock_last={r.get('at', 0)} relock_found={r.get('found', 0)} relock_fixed={r.get('fixed', 0)} relock_failed={r.get('failed', 0)} "
            f"relock_incomplete={r.get('incomplete', 0)} relock_mismatch={len(r.get('mismatch', []))} helper={VERSION}"); return
    if v == "capacity":
        args_ok(args, 0)
        try: tot, free = free_space()
        except OSError: raise Fail("the dataset free-space folder is not mounted")
        tot, used = tot // 1024, (tot - free) // 1024; pct = used * 100 // tot if tot else 100
        say(f"image_kb_total={tot} image_kb_used={used} cap_used_pct={pct} volume_free_pct={100 - pct} volume_reserve_ok={'yes' if 100 - pct >= int(c.get('reserve_pct', 10)) else 'no'} hard_cap=zfs-quota"); return
    if v == "events": args_ok(args, 0); p = f"{STATE}/events.log"; print("".join(open(p).readlines()[-50:]) if os.path.exists(p) else "", end=""); return
    if v == "relock-status": args_ok(args, 0); print(open(f"{STATE}/relock.json").read() if os.path.exists(f"{STATE}/relock.json") else "{}"); return
    if v in ("start", "stop", "create", "restart", "remove", "clear-fault", "recreate", "logs"):
        raise Deny(f"'{v}' is not available: S3 runs as an Unraid container stack; start or stop it in Unraid")
    if not reachable(s3): raise Fail("not running")
    with Registry() as reg:
        if v in ("bucket-create", "bucket-lifecycle", "bucket-delete", "key-create", "key-delete", "housekeeping"): storage_gate(c, s3, v)
        promote(reg); B, K = reg.d["buckets"], reg.d["keys"]
        if v == "bucket-info":
            args_ok(args, 0); r = json.load(open(f"{STATE}/relock.json")) if os.path.exists(f"{STATE}/relock.json") else {}; t = now()
            for b, i in sorted(B.items()):
                nk = sum(1 for k in K.values() if k["bucket"] == b and (k["expires"] == 0 or k["expires"] > t))
                st, d = s3.req("GET", b, q={"versions": "", "max-keys": 1})
                em = "unknown" if st != 200 else ("no" if (b"<Version>" in d or b"<DeleteMarker>" in d) else "yes")
                say(f"bucket={b} lock_mode=COMPLIANCE lock_days={i['lock_days']} lifecycle_days={i['lifecycle']} size_kb={r.get('bytes', {}).get(b, 0) // 1024} "
                    f"keys={nk} created={i['created']} pending_lifecycle_days={i['pending'] if i.get('pending') is not None else 'none'} pending_at={i.get('pending_at', 0)} empty={em}")
            return
        if v == "bucket-create":
            args_ok(args, 3)
            if len(args) < 2: raise Deny("bucket-create needs a name and lock days")
            b = bucket_arg(args[0]); ld = num(args[1], 1, 3650, "lock days"); lc = num(args[2] if len(args) > 2 else "0", 0, 3650, "lifecycle days")
            if lc and lc < ld: raise Deny(f"lifecycle must be 0 (keep forever) or at least the lock period ({ld} days)")
            if len(B) >= c["max_buckets"]: raise Fail(f"bucket limit reached ({c['max_buckets']})")
            if b in B: raise Fail("bucket create failed (name taken?)")
            admin(c, "create-bucket", "--bucket", b, "--owner", c["ak"], "--object-lock-enabled-for-bucket")
            B[b] = {"lock_days": ld, "lifecycle": lc, "created": now(), "pending": None, "pending_at": 0}; reg.save()
            x = (f'<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>'
                 f'<Mode>COMPLIANCE</Mode><Days>{ld}</Days></DefaultRetention></Rule></ObjectLockConfiguration>').encode()
            if s3.req("PUT", b, q={"object-lock": ""}, body=x)[0] not in (200, 204): raise Fail("bucket created but setting the lock failed - it has no keys; fix before adding one")
            event(f"bucket {b} created (lock {ld} d, keep old versions {lc} d)")
            say(f"OK bucket={b} lock_mode=COMPLIANCE lock_days={ld} lifecycle_days={lc}"); return
        if v == "bucket-lifecycle":
            args_ok(args, 2)
            if len(args) < 2: raise Deny("bucket-lifecycle needs a name and days")
            b = bucket_arg(args[0]); lc = num(args[1], 0, 3650, "lifecycle days")
            if b not in B: raise Fail("no such bucket")
            ld, cur = B[b]["lock_days"], B[b]["lifecycle"]
            if lc and lc < ld: raise Deny(f"lifecycle must be 0 (keep forever) or at least the lock period ({ld} days)")
            prot = lambda d: 999999 if d == 0 else d
            if prot(lc) >= prot(cur):
                B[b].update(lifecycle=lc, pending=None, pending_at=0); reg.save(); say(f"OK bucket={b} lifecycle_days={lc} effective=now"); return
            at = now() + ld * 86400; B[b].update(pending=lc, pending_at=at); reg.save()
            event(f"lifecycle of {b} will be LOWERED from {'forever' if cur == 0 else cur} to {lc} days on {utc(at)} (requested via the manager)")
            say(f"OK bucket={b} lifecycle_days={cur} pending_lifecycle_days={lc} effective_at={at}"); return
        if v == "bucket-delete":
            args_ok(args, 1); b = bucket_arg(args[0] if args else "")
            if b not in B: raise Fail("no such bucket")
            st, d = s3.req("GET", b, q={"versions": "", "max-keys": 1})
            if st != 200: raise Fail("could not list the bucket - nothing deleted")
            if b"<Version>" in d or b"<DeleteMarker>" in d: raise Fail("bucket is not empty - only empty buckets can be deleted (locked data must expire first)")
            st, d = s3.req("GET", b, q={"uploads": ""})
            if st != 200: raise Fail("could not check for unfinished uploads - nothing deleted")
            if b"<Upload>" in d: raise Fail("bucket has unfinished uploads - try again later")
            for k in [k for k, i in K.items() if i["bucket"] == b]:
                if not remove_user(c, k): raise Fail(f"could not delete key {k} - nothing else changed, retry")
                del K[k]
            reg.save(); s3.req("DELETE", b, q={"policy": ""})
            st, _ = s3.req("DELETE", b)
            if st not in (200, 204): raise Fail(f"the S3 engine refused to delete the bucket (HTTP {st}) - its keys were removed, the bucket stays")
            del B[b]; reg.save(); event(f"bucket {b} deleted (it was empty)"); say(f"OK deleted bucket={b}"); return
        if v == "key-create":
            args_ok(args, 3)
            if len(args) < 2: raise Deny("key-create needs a bucket and access")
            b = bucket_arg(args[0])
            if args[1] not in ("rw", "ro"): raise Deny("access must be rw or ro")
            ex = num(args[2] if len(args) > 2 else "0", 0, 3650, "expiry days")
            if b not in B: raise Fail("no such bucket")
            if lock_days(s3, b) != B[b]["lock_days"]: raise Fail("the bucket's lock setting is missing or differs from the registry - no key created")
            if sum(1 for i in K.values() if i["bucket"] == b) >= c["max_keys_per_bucket"]: raise Fail("key limit for this bucket reached")
            ak, sk = "S3G" + secrets.token_hex(8).upper(), secrets.token_hex(20); exp = now() + ex * 86400 if ex else 0
            admin_user(c, "create", ak, sk)
            K[ak] = {"bucket": b, "access": args[1], "created": now(), "expires": exp}; reg.save()
            try: policy_apply(c, s3, reg, b)
            except Fail:
                remove_user(c, ak); del K[ak]; reg.save()
                try: policy_apply(c, s3, reg, b)
                except Fail: pass
                raise Fail("setting the bucket policy failed - key removed again")
            event(f"key {ak} created for {b} ({args[1]}, expires {exp})")      # the secret is never logged or stored
            say(f"OK key_id={ak} secret={sk} bucket={b} access={args[1]} expires={exp} endpoint={c['endpoint_public']}"); return
        if v == "key-list":
            args_ok(args, 0); t = now()
            for k, i in sorted(K.items()):
                say(f"key_id={k} bucket={i['bucket']} access={i['access']} created={i['created']} expires={i['expires']} state={'expired' if i['expires'] and i['expires'] <= t else 'active'}")
            for k in re.findall(r"^(S3G[0-9A-F]{16})\s+user\b", admin(c, "list-users"), re.M):
                if k not in K: say(f"key_id={k} bucket=unknown access=unknown created=0 expires=0 state=unregistered")
            return
        if v == "key-delete":
            args_ok(args, 1); k = (args[0] if args else "").upper()
            if not KEY_RE.match(k): raise Deny("bad key id")
            b = K.get(k, {}).get("bucket")
            if not remove_user(c, k): raise Fail("delete-user failed - the key stays registered, retry")
            if k in K: del K[k]; reg.save()
            if b: policy_apply(c, s3, reg, b)
            event(f"key {k} deleted ({b or 'unregistered'})"); say(f"OK deleted key_id={k}"); return
        if v == "housekeeping":
            args_ok(args, 1)
            if args and args[0] != "keys": raise Deny("housekeeping takes no argument or 'keys'")
            expire_keys(c, s3, reg)
            if args: say("OK housekeeping keys"); return
            if not c["purge_enabled"]:
                event("housekeeping (full): expired keys checked; lifecycle purge is disabled (purge_enabled=false)")
                say("lifecycle purge-disabled (helper.json purge_enabled=false)"); say("OK housekeeping"); return
            event("housekeeping (full): expired keys checked; lifecycle purge runs")
            for b, i in B.items():
                if i["lifecycle"] > 0: say(f"lifecycle bucket={b} days={i['lifecycle']} {purge(s3, b, i['lifecycle'])}")
            say("OK housekeeping"); return
    raise Deny("unknown verb")


# Runs only when purge_enabled is set in helper.json. A locked version is refused by Versity and only counted.
def purge(s3, b, days):
    """s3guard purge_bucket: noncurrent versions noncurrent for more than `days` (successor older than days), and lone old delete markers"""
    try: L = s3.versions(b)
    except Fail: return "list-failed"
    L = sorted(L, key=lambda x: (x[0], -x[4])); cnt = {}
    for x in L: cnt[x[0]] = cnt.get(x[0], 0) + 1
    cand, lim, t = [], days * 86400, now()
    for i, x in enumerate(L):
        if TEMP_RE.search(x[0]): continue
        if not x[1] or x[1] == "null": continue      # 0.1.4: never DELETE without a real version id (would add a marker to a live object)
        if i > 0 and L[i - 1][0] == x[0]:
            if not x[3] and t - L[i - 1][4] > lim: cand.append(x)
        elif x[2] and x[3] and cnt[x[0]] == 1 and t - x[4] > lim: cand.append(x)
    r, t0 = {}, time.time()
    for x in cand[:500]:
        if time.time() - t0 > 60: r["deferred"] = r.get("deferred", 0) + 1; continue
        st, _ = s3.req("DELETE", b, x[0], {"versionId": x[1]}); k = "ok" if st in (200, 204) else "locked" if st == 403 else "bad"
        r[k] = r.get(k, 0) + 1
    if r.get("ok"): event(f"lifecycle {b}: " + " ".join(f"{k}={v}" for k, v in r.items()))
    return " ".join(f"{k}={v}" for k, v in sorted(r.items())) or "nothing-to-purge"


def run():
    """container entry: host key, sshd (unprivileged), relock loop; if either stops, the container stops (Docker restarts it)"""
    os.umask(0o077)
    hk = f"{STATE}/ssh_host_ed25519_key"
    if not os.path.exists(hk): subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hk], check=True)
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", f"{CONF_DIR}/sshd_config"])
    threading.Thread(target=relock_loop, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *a: (p.terminate(), sys.exit(0)))
    sys.exit(p.wait())


def local_init():
    """first install only: the storage-id object in the system bucket (refuses if it exists with another id)"""
    c = conf(); s3 = S3(c)
    st, d = s3.req("GET", SYSTEM_BUCKET, STORAGE_KEY)
    if st == 200:
        if d.decode().strip() == c["storage_id"]: print("storage-id already in place"); return
        raise Fail("another storage-id is in place: this is not the expected dataset")
    if buckets_live(c): raise Fail("this dataset already has buckets but no storage-id: refusing (init is for a fresh, empty dataset only)")
    if s3.req("PUT", SYSTEM_BUCKET)[0] not in (200, 409): raise Fail("could not create the system bucket")
    if s3.req("PUT", SYSTEM_BUCKET, STORAGE_KEY, body=c["storage_id"].encode())[0] != 200: raise Fail("could not write the storage-id")
    event("storage-id written (first install)"); print("storage-id written")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--run"]: run()
        elif sys.argv[1:] == ["--local", "init"]: local_init()
        else:
            cmd = os.environ.get("SSH_ORIGINAL_COMMAND", "")
            cmd_ok(cmd); verb(cmd)
    except Deny as e: print(f"ERROR denied: {e}", file=sys.stderr); sys.exit(2)
    except Fail as e: print(f"ERROR: {e}", file=sys.stderr); sys.exit(1)
    except Exception as e: print(f"ERROR: internal ({type(e).__name__})", file=sys.stderr); sys.exit(1)

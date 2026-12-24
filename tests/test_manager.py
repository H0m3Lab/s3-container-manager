"""Tests of the manager and the Unraid helper with no NAS: SSH and S3 are replaced by fakes, so nothing real is reached.
Run (Linux; the s3guard tests need root, bash and flock): docker run --rm -v "$PWD":/src:ro -w /src python:3.12-slim python -B -m unittest -v tests.test_manager"""
import http.client, importlib.util, json, os, shutil, subprocess, sys, tempfile, threading, time, unittest, urllib.parse
from http.server import ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp()
with open(f"{TMP}/manager.json", "w") as f:
    json.dump({"db": f"{TMP}/manager.db", "auth": {"session_idle_minutes": 30},
               "services": [{"id": "nas", "name": "NAS", "backend": "helper", "host": "192.0.2.1", "user": "x", "key": "/x", "known_hosts": "/x"}]}, f)
os.environ.update(S3MGR_CONFIG=f"{TMP}/manager.json", S3H_STATE=TMP, S3H_CONFIG=TMP)
sys.path.insert(0, f"{ROOT}/manager")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, f"{ROOT}/{path}")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


M, S3H = load("manager", "manager/manager.py"), load("s3helper", "unraid/s3helper.py")
PW = "correct horse battery"


class Manager(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        M.init_db(); M.init_auth_db(); M.SECRET = M.load_secret(); M.DUMMY_HASH = M.pw_hash("x")
        with M.db() as c: c.execute("INSERT INTO user VALUES ('admin', ?, 0)", (M.pw_hash(PW),))
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), M.H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls): cls.srv.shutdown(); cls.srv.server_close()

    def setUp(self):
        with M.db() as c: c.execute("DELETE FROM login_fail"); c.execute("DELETE FROM session")
        self.tok = M.session_new("admin", "127.0.0.1")

    def call(self, method, path, form=None, tok=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=20)
        body = urllib.parse.urlencode(dict(form, csrf=M.csrf_for("local", M.sha(self.tok)))) if form is not None else None
        c.request(method, path, body, {"Cookie": f"{M.COOKIE}={tok or self.tok}", **(headers or {})})
        r = c.getresponse(); d = r.read().decode(); c.close(); return r, d

    def seen(self):
        with M.db() as c: r = c.execute("SELECT seen FROM session").fetchone()
        return r and r["seen"]

    def test_the_page_refreshing_itself_does_not_keep_you_signed_in(self):
        r, _ = self.call("GET", "/")
        again = r.getheader("Refresh").partition("url=")[2] or "/"
        old = time.time() - 1000
        with M.db() as c: c.execute("UPDATE session SET seen=?", (old,))
        self.assertEqual(self.call("GET", again)[0].status, 200)
        self.assertEqual(self.seen(), old)                                 # a refresh is not use
        self.assertEqual(self.call("GET", "/api/status")[0].status, 200)
        self.assertGreater(self.seen(), old + 900)                         # anything else is
        with M.db() as c: c.execute("UPDATE session SET seen=?", (time.time() - M.IDLE - 1,))
        self.assertEqual(self.call("GET", again)[0].getheader("Location"), "/login")

    def test_a_key_creation_without_an_answer_says_a_key_may_exist(self):
        with mock.patch.object(M, "ssh", lambda svc, verb, *a, **k: (124, "timeout after 120s") if verb == "key-create" else (0, "")):
            _, d = self.call("POST", "/keys/create", {"svc": "nas", "bucket": "test-bucket", "access": "ro", "expiry": "0", "password": PW})
        self.assertIn("may have been created", d)
        self.assertIn("delete it", d)

    def test_odd_digits_are_a_bad_value_not_a_crash(self):
        with mock.patch.object(M, "ssh", lambda *a, **k: (0, "")):
            r, d = self.call("POST", "/buckets/create", {"svc": "nas", "bucket": "test-bucket", "lock": "\u00b2", "life": "0"})
        self.assertEqual(r.status, 200)
        self.assertIn("Check the bucket name", d)

    def test_a_verb_that_is_not_listed_is_never_sent(self):
        with mock.patch.object(M.subprocess, "run") as run:
            for verb, args in (("reboot", ()), ("bucket-info", ("a;b",)), ("bucket-info", ("a\n",))):
                with self.assertRaises(ValueError): M.ssh(M.CONF["services"][0], verb, args=args)
        run.assert_not_called()

    def test_health_answers_without_signing_in_and_says_nothing_more(self):
        r, d = self.call("GET", "/health", tok="wrong")
        self.assertEqual((r.status, d), (200, "ok"))
        # an install where sign-in goes through a proxy, or whose networks leave out the container itself, is healthy too
        for change in ({"MODE": "proxy"}, {"ALLOW": []}):
            with mock.patch.multiple(M, **change):
                self.assertEqual(self.call("GET", "/health")[0].status, 200)
                self.assertEqual(self.call("GET", "/")[0].status, 403)


    def test_strangers_cannot_empty_the_activity_log(self):
        M.event("nas", "info", "KEEP-THIS created application key")
        M.WARNED.clear()
        with M.db() as c: c.executemany("INSERT INTO login_fail VALUES (?,?,?)", [(time.time(), "192.0.2.9", "x")] * M.FAIL_IP)
        for i in range(40): self.assertEqual(M.login(f"name{i}", "x", "192.0.2.9")[1], 429)
        with M.db() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM event WHERE msg LIKE 'sign-in blocked%'").fetchone()[0], 1)
            c.executemany("INSERT INTO event VALUES (?,'manager','warn','noise')", [(time.time() + i,) for i in range(2500)])
        M.event("manager", "warn", "one more")
        with M.db() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM event WHERE service='manager'").fetchone()[0], 1000)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM event WHERE msg LIKE 'KEEP-THIS%'").fetchone()[0], 1)
            c.execute("DELETE FROM event")
        M.WARNED.update({f"net|{i}": 0 for i in range(1500)}); M.warn_once("net|new", "x")   # old warnings are forgotten
        self.assertEqual(sorted(M.WARNED), ["lock|192.0.2.9", "net|new"])

    def test_forms_from_another_site_are_refused(self):
        me, form = f"127.0.0.1:{self.srv.server_port}", {"svc": "nas", "bucket": "test-bucket", "days": "5"}
        def send(path="/buckets/lifecycle", f=form, **h): return self.call("POST", path, dict(f), headers={k.replace("_", "-"): v for k, v in h.items()})[0].status
        with mock.patch.object(M, "ssh", lambda *a, **k: (0, "")):
            for good in ({}, {"Origin": "null"}, {"Origin": f"http://{me}"}, {"Origin": f"https://{me}", "X_Forwarded_Proto": "https"}):
                self.assertEqual(send(**good), 200, good)
            with mock.patch.object(M, "COOKIE_SECURE", True): self.assertEqual(send(Origin=f"https://{me}"), 200)
            for bad in ({"Origin": "http://evil.example"}, {"Origin": f"https://{me}"}, {"Origin": f"http://{me}", "X_Forwarded_Proto": "https"}, {"Origin": "http://[bad"},
                        {"Origin": f"http://{me}.evil.example"}):
                self.assertEqual(send(**bad), 403, bad)
                self.assertEqual(send("/login", {"user": "admin", "password": PW}, **bad), 403, bad)
            self.assertEqual(send("/login", {"user": "admin", "password": PW}, Origin=f"http://{me}"), 303)
            self.assertEqual(self.call("POST", "/buckets/lifecycle", form, tok=M.session_new("admin", "x"))[0].status, 403)   # another session's form token

    def test_the_docker_gateway_is_no_sign_in_proxy(self):
        route = f"{TMP}/route"
        with open(route, "w") as f: f.write("Iface\tDestination\tGateway\tFlags\neth0\t0000FEA9\t00000000\t0001\neth0\t00000000\t01001CAC\t0003\n")
        gw = M.default_gateway(route)
        self.assertEqual((str(gw), M.default_gateway("/no/such/file")), ("172.28.0.1", None))
        def errors(ip, mode="both", **auth):
            with mock.patch.multiple(M, MODE=mode, TRUSTED=[M.ipaddress.ip_network(ip)], P_USERS={"boss"}, AUTH=auth, default_gateway=lambda: gw): return M.config_errors()
        self.assertIn("Docker gateway", " ".join(errors("172.28.0.1/32")))
        self.assertIn("Docker gateway", " ".join(errors("172.28.0.1/32", "proxy")))
        for ok in (errors("172.28.0.5/32"), errors("172.28.0.1/32", "local"), errors("172.28.0.1/32", allow_gateway_as_proxy=True)): self.assertEqual(ok, [])

    def test_no_answer_about_a_bucket_says_it_may_have_been_done(self):
        for rc, words in ((124, "may have been done"), (255, "probably nothing was done")):
            with mock.patch.object(M, "ssh", lambda svc, verb, *a, **k: (rc, "Permission denied secret=abc") if verb.startswith("bucket-") and verb != "bucket-info" else (0, "")):
                for path, form in (("/buckets/create", {"lock": "1", "life": "1"}), ("/buckets/delete", {"confirm_name": "test-bucket", "password": PW})):
                    d = self.call("POST", path, {"svc": "nas", "bucket": "test-bucket", **form})[1]
                    self.assertIn(words, d); self.assertNotIn("secret=abc", d)


    def full_runs(self, backend, status):
        """One round of the real loop, two days after the manager started. Returns the housekeeping arguments sent."""
        class Stop(BaseException): pass
        sent, svc = [], {"id": "nas", "backend": backend}
        with mock.patch.multiple(M, reconcile=lambda s: None, get=lambda i: {"last_status": json.dumps({"state": "running", **status})}, STARTED=time.time() - 2 * 86400, LAST_HK={}, LAST_KEYS={},
                                 ssh=lambda s, verb, t=0, args=(): sent.append(args) or (0, "")), \
                mock.patch.dict(M.CONF, services=[svc]), mock.patch.object(M.time, "sleep", side_effect=Stop), self.assertRaises(Stop): M.loop()
        return sent

    def test_the_daily_clean_up_only_goes_to_a_nas_with_an_off_switch(self):
        self.assertEqual(self.full_runs("s3guard", {}), [("keys",)])                  # s3guard before 0.7: never a full run
        self.assertEqual(self.full_runs("s3guard", {"purge": "off"}), [()])
        self.assertEqual(self.full_runs("helper", {}), [()])


class FakeS3:
    """Answers per (method, query name); keeps every call."""
    def __init__(self, answers): self.a, self.calls = answers, []
    def __call__(self, conf): return self
    def req(self, method, bucket="", key="", q=None, **k):
        name = next(iter(q), "") if q else ""
        self.calls.append((method, name)); return self.a.get((method, name), (200, b""))


class Helper(unittest.TestCase):
    def delete(self, uploads):
        with open(f"{TMP}/registry.json", "w") as f:
            json.dump({"buckets": {"test-bucket": {"lock_days": 1, "lifecycle": 0, "created": 0, "pending": None, "pending_at": 0}},
                       "keys": {"S3G0000000000000000": {"bucket": "test-bucket", "access": "ro", "created": 0, "expires": 0}}}, f)
        s3, gone = FakeS3({("GET", "uploads"): uploads, ("DELETE", ""): (204, b"")}), []
        with mock.patch.multiple(S3H, conf=lambda: {}, S3=s3, reachable=lambda s: True, storage_gate=lambda *a: None,
                                 remove_user=lambda c, k: gone.append(k) or True):
            try: S3H.verb("bucket-delete test-bucket"); err = ""
            except S3H.Fail as e: err = str(e)
        return err, gone, s3.calls

    def test_a_bucket_stays_when_the_unfinished_uploads_cannot_be_checked(self):
        err, gone, calls = self.delete((500, b""))
        self.assertIn("nothing deleted", err)
        self.assertEqual(gone, [])
        self.assertNotIn(("DELETE", ""), calls)

    def test_an_empty_bucket_is_deleted(self):
        err, gone, calls = self.delete((200, b"<ListMultipartUploadsResult/>"))
        self.assertEqual((err, len(gone)), ("", 1))
        self.assertIn(("DELETE", ""), calls)

    def test_a_bucket_with_an_unfinished_upload_stays(self):
        self.assertIn("unfinished uploads", self.delete((200, b"<Upload></Upload>"))[0])


class Expiry(unittest.TestCase):
    def setUp(self):
        self.reg = {"buckets": {"b": {"lock_days": 1, "lifecycle": 0, "created": 0}},
                    "keys": {"S3G0000000000000001": {"bucket": "b", "access": "rw", "created": 0, "expires": 5},
                             "S3G0000000000000002": {"bucket": "b", "access": "rw", "created": 0, "expires": 0}}}
        with open(f"{TMP}/registry.json", "w") as f: json.dump(self.reg, f)

    def keys(self): return sorted(json.load(open(f"{TMP}/registry.json"))["keys"])

    def test_the_helper_removes_expired_keys_by_itself(self):
        class Stop(BaseException): pass
        gone, rules = [], []
        with mock.patch.multiple(S3H, conf=lambda: {}, S3=lambda c: None, reachable=lambda s: True, relock_scan=lambda *a: None, storage_gate=lambda *a: None,
                                 remove_user=lambda c, k: gone.append(k) or True, policy_apply=lambda c, s, r, b: rules.append(b)), \
                mock.patch.object(S3H.time, "sleep", side_effect=Stop), mock.patch.object(S3H.os, "_exit"), self.assertRaises(Stop):
            S3H.relock_loop()
        self.assertEqual((gone, rules, self.keys()), (["S3G0000000000000001"], ["b"], ["S3G0000000000000002"]))

    def rounds(self, seconds, up=lambda t: True, gate=lambda *a: None):
        """Runs the real loop with a clock that jumps 10 s per poll. Returns when Versity was asked to remove a key, lines in the event log, times the lock was taken."""
        class Stop(BaseException): pass
        start, asked, locks, real = 2_000_000_000, [], [], S3H.Registry
        t = [start]
        def sleep(n):
            t[0] += n
            if t[0] >= start + seconds: raise Stop
        class Reg(real):
            def __enter__(self): locks.append(t[0] - start); return super().__enter__()
        if os.path.exists(f"{TMP}/events.log"): os.remove(f"{TMP}/events.log")
        with mock.patch.multiple(S3H, conf=lambda: {}, S3=lambda c: None, reachable=lambda s: up(t[0] - start), relock_scan=lambda *a: None, storage_gate=gate, now=lambda: t[0], Registry=Reg,
                                 remove_user=lambda c, k: asked.append(t[0] - start) and False), \
                mock.patch.object(S3H.time, "sleep", sleep), mock.patch.object(S3H.os, "_exit"), self.assertRaises(Stop): S3H.relock_loop()
        return asked, [l for l in open(f"{TMP}/events.log") if "expir" in l], locks

    def test_expiry_runs_hourly_and_never_floods(self):
        asked, lines, _ = self.rounds(3 * 3600)                               # a key that can never be removed, 1080 polls
        self.assertEqual((asked, len(lines)), ([0, 3600, 7200], 3))
        asked, lines, _ = self.rounds(3600, up=lambda t: t // 10 % 2 == 0)     # Versity comes and goes every 10 s
        self.assertLessEqual(len(asked), 6); self.assertLessEqual(len(lines), 6)
        asked, lines, _ = self.rounds(3 * 3600, gate=mock.Mock(side_effect=S3H.Fail("wrong dataset")))
        self.assertEqual((asked, len(lines)), ([], 3))
        self.reg["keys"].pop("S3G0000000000000001")
        with open(f"{TMP}/registry.json", "w") as f: json.dump(self.reg, f)
        self.assertEqual(self.rounds(3 * 3600), ([], [], []), "nothing expired: the lock is never taken")

    def test_nothing_is_removed_on_the_wrong_dataset_or_when_it_fails(self):
        with mock.patch.multiple(S3H, storage_gate=mock.Mock(side_effect=S3H.Fail("wrong")), remove_user=mock.Mock()) as _:
            with self.assertRaises(S3H.Fail): S3H.expire_round({}, None)
            S3H.remove_user.assert_not_called()
        with mock.patch.multiple(S3H, storage_gate=lambda *a: None, remove_user=lambda c, k: False): S3H.expire_round({}, None)
        self.assertEqual(len(self.keys()), 2)


DAY = 86400
def iso(t): return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(t))


@unittest.skipUnless(os.geteuid() == 0 and os.path.exists("/bin/bash") and shutil.which("flock"), "needs root, bash and flock (python:3.12-slim)")
class S3guard(unittest.TestCase):
    """Runs the real s3guard.sh with a fake docker and a fake S3 signer (METHOD bucket key query in $2 to $5)."""
    D = "/root/s3guard-test"

    def setUp(self):
        d = self.D; shutil.rmtree(d, ignore_errors=True); os.makedirs(f"{d}/mnt/s3guard-meta", 0o700); os.chmod(f"{d}/mnt/s3guard-meta", 0o700)
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(f"{ROOT}/s3guard/s3guard.sh", d); os.chmod(f"{d}/s3guard.sh", 0o700)   # it refuses to run when others may write to it
        self.put("s3img.inc.sh", open(f"{ROOT}/s3guard/s3img.inc.sh").read()); self.put("s3sentinel.sh", ""); self.put("users", ""); self.put("calls", ""); self.put("listing", "")
        # inspect -> true (running); list-users -> two header lines + the users file; delete-user works unless "stuck" exists; the rest is only noted
        self.put("docker", f"""#!/bin/sh
case "$*" in *list-users*) [ -e {d}/nolist ] && exit 1; printf 'Account Role\\n---- ----\\n'; cat {d}/users;;
 *delete-user*) for k; do :; done; [ -e {d}/stuck ] || {{ grep -v "^$k " {d}/users > {d}/u; mv {d}/u {d}/users; }};;
 *" rm -f "*) echo "RM $*" >> {d}/calls;; *) echo true;; esac
""")
        self.put("root.env", "ROOT_ACCESS_KEY=a\nROOT_SECRET_KEY=b\n", 0o600); self.put("mnt/s3guard-meta/buckets.tsv", "test-bucket\t1\t0\t0\n")
        self.put("mnt/s3guard-meta/keys.tsv", ""); self.put("mnt/s3guard-meta/.migrated", ""); self.conf(); self.signer()

    def put(self, name, text, mode=0o700):
        with open(f"{self.D}/{name}", "w") as f: f.write(text)
        os.chmod(f"{self.D}/{name}", mode)

    def read(self, name): return open(f"{self.D}/{name}").read()

    def conf(self, **more):
        d = self.D
        self.put("s3guard.conf", "".join(f"{k}={v}\n" for k, v in {**dict(DOCKER=f"{d}/docker", IMAGE="x@sha256:" + "a" * 64, NAME="n", VOLUME="/", STORE_DIR=d, IMG="x", MNT=f"{d}/mnt", IMG_BYTES=1, IMG_INO=1,
            STORE_INO=1, FS_UUID="u", LOSETUP="x", E2STATE="x", FALLOC="x", RUN_UID=1, S3_PORT=1, BIND_IP="127.0.0.1", MEM="1g", CPUS=1, NPROC=1, RESERVE_PCT=1, SECRETS=f"{d}/root.env", RETENTION_DAYS=1), **more}.items()), 0o600)

    def signer(self, uploads="echo 200", lock="<Mode>COMPLIANCE</Mode><Days>30</Days>"):
        d = self.D
        self.put("s3sig.sh", f"""echo "$2 $4 $5" >> {d}/calls
v="{d}/lock-$(echo "$4 $5" | sed 's/.*versionId=//' | tr '/ =' ___)"
case "$2 $5" in "GET uploads=") {uploads};; "GET object-lock=") echo 200; echo '{lock}';; "GET "*versions=) echo 200; cat {d}/listing;;
 "PUT retention="*) cat > "$v"; echo 200;;
 "GET retention="*) [ -s "$v" ] && {{ echo 200; cat "$v"; exit 0; }}; echo 404; echo '<Code>NoSuchObjectLockConfiguration</Code>'; exit 1;;
 DELETE*) echo 204;; *) echo 200;; esac
""")

    def versions(self, *rows):      # (kind, key, version id, age in seconds, is latest)
        now = time.time()
        self.put("listing", "<R><IsTruncated>false</IsTruncated>" + "".join(f"<{k}><Key>{key}</Key><VersionId>{v}</VersionId><IsLatest>{str(la).lower()}</IsLatest><LastModified>{iso(now - age)}</LastModified></{k}>"
                                                                            for k, key, v, age, la in rows) + "</R>")

    def run_verb(self, verb):
        self.put("calls", "")
        p = subprocess.run(["/bin/sh", f"{self.D}/s3guard.sh"], env={"SSH_ORIGINAL_COMMAND": verb, "PATH": os.environ["PATH"]}, capture_output=True, text=True)
        return p.stdout + p.stderr, self.read("calls").splitlines()

    def test_a_bucket_stays_when_the_unfinished_uploads_cannot_be_checked(self):
        self.signer("echo 500; exit 1"); out, calls = self.run_verb("bucket-delete test-bucket")
        self.assertIn("could not check", out); self.assertNotIn("DELETE", "".join(calls))

    def test_an_empty_bucket_is_still_deleted(self):
        out, calls = self.run_verb("bucket-delete test-bucket")
        self.assertIn("OK deleted", out); self.assertIn("DELETE", "".join(calls))

    OLD = (("Version", "a", "new", 40 * DAY, True), ("Version", "a", "old", 50 * DAY, False),       # replaced 40 days ago: goes
           ("Version", "b", "new", 5 * DAY, True), ("Version", "b", "old", 50 * DAY, False),        # replaced 5 days ago: stays
           ("Version", "c", "only", 90 * DAY, True), ("DeleteMarker", "d", "mark", 40 * DAY, True),  # live stays, lone old marker goes
           ("Version", "e", "new", 40 * DAY, True), ("Version", "e", "null", 50 * DAY, False), ("Version", "f", "new", 40 * DAY, True), ("Version", "f", "", 50 * DAY, False))

    def test_the_clean_up_is_off_unless_installed_with_it(self):
        self.put("mnt/s3guard-meta/buckets.tsv", "test-bucket\t30\t30\t0\n"); self.versions(*self.OLD)
        for more in ({}, {"PURGE_ENABLED": 0}):
            self.conf(**more); out, calls = self.run_verb("housekeeping")
            self.assertIn("purge-disabled", out); self.assertEqual(calls, [])
        self.conf(PURGE_ENABLED=1); out, calls = self.run_verb("housekeeping")
        self.assertIn("ok=2", out)
        self.assertEqual(sorted(c for c in calls if c.startswith("DELETE")), ["DELETE a versionId=old", "DELETE d versionId=mark"])
        self.conf(PURGE_ENABLED=2); self.assertIn("must be 0 or 1", self.run_verb("ping")[0])

    def test_half_a_listing_deletes_nothing(self):
        self.put("mnt/s3guard-meta/buckets.tsv", "test-bucket\t30\t30\t0\n"); self.conf(PURGE_ENABLED=1); self.versions(*self.OLD)
        whole = self.read("listing")
        for bad in (whole.replace("false</IsTruncated>", "true</IsTruncated>"), whole.replace("<IsTruncated>false</IsTruncated>", ""), ""):
            self.put("listing", bad); self.assertNotIn("DELETE", "".join(self.run_verb("housekeeping")[1]))

    def test_a_missing_lock_is_set_and_only_new_versions_are_asked_again(self):
        self.put("mnt/s3guard-meta/buckets.tsv", "test-bucket\t30\t0\t0\n")
        self.versions(("Version", "k", "v2", 2 * DAY, True), ("Version", "k", "v1", 3 * DAY, False), ("Version", "z", "gone", 31 * DAY, True), ("DeleteMarker", "m", "mk", DAY, True))
        out, calls = self.run_verb("housekeeping self")
        self.assertIn("checked=2 relocked=2 failed=0", out)
        until = time.strptime(self.read("lock-v1").split("<RetainUntilDate>")[1][:19], "%Y-%m-%dT%H:%M:%S")
        self.assertAlmostEqual(time.mktime(until) - time.timezone, time.time() + 27 * DAY, delta=60)       # LastModified + 30 days
        self.assertNotIn("gone", "".join(calls)); self.assertNotIn("mk", "".join(calls))
        self.assertIn("checked=0", self.run_verb("housekeeping self")[0])
        # a new write replaces k while its old version loses the lock again
        os.remove(f"{self.D}/lock-v2"); self.versions(("Version", "k", "v3", 60, True), ("Version", "k", "v2", 2 * DAY, False), ("Version", "k", "v1", 3 * DAY, False))
        self.assertIn("checked=2 relocked=2", self.run_verb("housekeeping self")[0])

    def test_a_lock_that_cannot_be_set_is_tried_again(self):
        self.put("mnt/s3guard-meta/buckets.tsv", "test-bucket\t30\t0\t0\n"); self.versions(("Version", "k", "v1", 3 * DAY, True))
        good = self.read("s3sig.sh"); self.put("s3sig.sh", good.replace('cat > "$v"; echo 200', "echo 500; exit 1"))
        self.assertIn("relocked=0 failed=1", self.run_verb("housekeeping self")[0])
        self.put("s3sig.sh", good); self.assertIn("relocked=1 failed=0", self.run_verb("housekeeping self")[0])
        self.assertEqual(self.read("mnt/s3guard-meta/relock.failed"), "")

    def test_names_with_odd_characters_are_understood_and_encoded(self):
        self.put("mnt/s3guard-meta/buckets.tsv", "test-bucket\t30\t0\t0\n"); self.versions(("Version", "a b&amp;amp;c&lt;d&gt;%\u00e9&#39;&#34;*$(x)", "v1", DAY, True))
        self.assertIn("GET a b&amp;c<d>%\u00e9'\"*$(x) retention=&versionId=v1", self.run_verb("housekeeping self")[1])
        enc = lambda t: subprocess.run(["bash", f"{ROOT}/s3guard/s3sig.sh", "enc", t], capture_output=True).stdout.decode()
        for t in ("plain/a.b-c_d~e", "a b&c<d>%\u00e9'\"*$(x)?#+\\", "\u20ac\U0001f600"): self.assertEqual(enc(t), urllib.parse.quote(t, safe="-_.~"))
        bad = subprocess.run(["bash", f"{ROOT}/s3guard/s3sig.sh", "127.0.0.1:1", "GET", "test-bucket", "a\r\nX: y", "", ""], capture_output=True, text=True, env={**os.environ, "S3SIG_AK": "a", "S3SIG_SK": "b"})
        self.assertIn("bad object key", bad.stderr)

    def test_the_lock_check_never_removes_anything_and_skips_entries_without_an_id(self):
        self.put("mnt/s3guard-meta/buckets.tsv", "test-bucket\t30\t0\t0\n")
        self.versions(("Version", "p/.12.sgwtmp.34", "null", 2 * DAY, True), ("Version", "x", "", 2 * DAY, True))
        out, calls = self.run_verb("housekeeping self")
        self.assertIn("checked=0", out); self.assertNotIn("RM", "".join(calls)); self.assertNotIn("DELETE", "".join(calls))

    def test_the_lock_check_takes_turns_and_a_wrong_clock_does_not_stop_it(self):
        self.put("mnt/s3guard-meta/buckets.tsv", "a-1\t30\t0\t0\nb-2\t30\t0\t0\nc-3\t30\t0\t0\n"); self.versions(("Version", "k", "v1", 3 * DAY, True))
        self.put("relock.next", "a-1\n"); self.put("mnt/s3guard-meta/relock.tsv", f"b-2\t{int(time.time()) + 900 * DAY}\n")
        out, _ = self.run_verb("housekeeping self")
        self.assertEqual([l.split()[1] for l in out.splitlines() if l.startswith("relock")], ["bucket=b-2", "bucket=c-3", "bucket=a-1"])
        self.assertIn("bucket=b-2 checked=1", out); self.assertIn("lockcheck_failed=0 lockcheck_left=0 lockcheck_waiting=0 lockcheck_skipped=0", self.read("relock.last"))
        self.assertFalse(os.path.exists(f"{self.D}/hk.pid"))
        # no lock wanted = nothing to check; a lock that can't be read = skipped, and that is reported
        self.put("mnt/s3guard-meta/buckets.tsv", "a-1\t0\t0\t0\nb-2\t30\t0\t0\n"); self.signer(lock="")
        out, _ = self.run_verb("housekeeping self")
        self.assertIn("bucket=a-1 no-lock", out); self.assertIn("lockcheck_skipped=1", self.read("relock.last"))

    def test_a_slow_listing_does_not_use_up_the_time_for_the_checks(self):
        src = open(f"{self.D}/s3guard.sh").read(); self.assertIn('relock_bucket "$b" 25', src)
        self.put("s3guard.sh", src.replace('relock_bucket "$b" 25', 'relock_bucket "$b" 2'))
        self.put("mnt/s3guard-meta/buckets.tsv", "test-bucket\t30\t0\t0\n"); self.versions(("Version", "k", "v1", 3 * DAY, True))
        good = self.read("s3sig.sh"); self.put("s3sig.sh", good.replace("\n", "\ncase $5 in *versions=*) sleep 3;; esac\n", 1))
        self.assertIn("checked=1 relocked=1 failed=0 left=0", self.run_verb("housekeeping self")[0])

    def test_big_numbers_are_never_compared_with_the_32_bit_test_of_the_nas(self):
        # the shell here counts in 64 bits, so this checks the logic and looks for the old pattern; the NAS itself was the proof
        for f in ("install.sh", "s3guard.sh", "s3img.inc.sh", "s3sentinel.sh", "uninstall.sh"):
            for line in open(f"{ROOT}/s3guard/{f}"):
                self.assertNotRegex(line, r'\[ [^]]*(IMG_BYTES|_KB|\$lim|\$used|"\$e" -le)[^]]* -(ge|gt|le|lt) |\[ [^]]* -(ge|gt|le|lt) [^]]*(IMG_BYTES|_KB|\$lim)', f)
        for a, b, want in (("19975759128", "2917034220", 0), ("2917034220", "19975759128", 1), ("5", "5", 0), ("", "5", 1), ("5", "", 1), ("x", "1", 1), ("08", "1", 1), ("9", "08", 1), ("0", "0", 0)):
            r = subprocess.run(["sh", "-c", f'. {ROOT}/s3guard/s3img.inc.sh; ge "$1" "$2"', "t", a, b]); self.assertEqual(r.returncode, want, (a, b))

    def test_a_bucket_written_to_during_its_delete_stays(self):
        good = self.read("s3sig.sh"); self.put("s3sig.sh", good.replace("\n", f"\ncase \"$2 $5\" in \"GET max-keys=1&versions=\") if [ -e {self.D}/seen ]; then echo 200; echo '<Version>'; exit 0; fi; touch {self.D}/seen;; esac\n", 1))
        out, calls = self.run_verb("bucket-delete test-bucket")
        self.assertIn("not empty", out); self.assertFalse([c for c in calls if c.startswith("DELETE") and "policy" not in c])

    def test_a_hanging_clean_up_is_ended_with_everything_it_started(self):
        self.put("s3sig.sh", f"echo $$ >> {self.D}/hung\nsleep 300 & wait\n")
        p = subprocess.Popen(["/bin/sh", f"{self.D}/s3guard.sh"], env={"SSH_ORIGINAL_COMMAND": "housekeeping self", "PATH": os.environ["PATH"]}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if os.path.exists(f"{self.D}/hung"): break
            time.sleep(0.1)
        src = open(f"{ROOT}/s3guard/s3sentinel.sh").read(); a = src.index("killtree() {"); b = src.index("# stop S3 because of memory.")
        t = time.time(); r = subprocess.run(["/bin/sh", "-c", f"SELF_DIR={self.D}; ev() {{ echo \"$*\"; }}\n{src[a:b]}\nhk_stop; exec 8>{self.D}/.lock; flock -w 5 8 && echo free"], capture_output=True, text=True)
        self.assertIn("interrupted", r.stdout); self.assertIn("free", r.stdout); self.assertLess(time.time() - t, 4); self.assertEqual(p.wait(5), -9)

    def test_an_expired_key_stays_registered_until_it_is_really_gone(self):
        K = "S3G0000000000000001"; line = f"{K}\ttest-bucket\trw\t0\t5\n"
        for block in ("stuck", "nolist", None):
            self.put("users", f"{K} user\n"); self.put("mnt/s3guard-meta/keys.tsv", line)
            if block: self.put(block, "")
            self.run_verb("housekeeping keys")
            self.assertEqual(self.read("mnt/s3guard-meta/keys.tsv"), line if block else "", block)
            if block:
                self.assertIn("could not delete a key", self.run_verb("bucket-delete test-bucket")[0]); os.remove(f"{self.D}/{block}")

    def test_no_key_for_a_bucket_without_its_lock(self):
        self.signer(lock=""); self.assertIn("no key created", self.run_verb("key-create test-bucket rw")[0])
        self.signer(lock="<Mode>COMPLIANCE</Mode><Days>1</Days>"); self.assertIn("OK key_id=", self.run_verb("key-create test-bucket rw")[0])


if __name__ == "__main__": unittest.main()

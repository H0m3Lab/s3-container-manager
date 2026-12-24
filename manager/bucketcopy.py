#!/usr/bin/env python3
"""Bucket copy (0.9): an independent copy of the CURRENT content of a bucket, made with a read-only key.

What it is: content only, for restic repositories. Old versions, lock dates, keys and bucket settings are NOT copied.
How: two complete ListObjectVersions listings must be identical, then every current object is downloaded BY VERSION ID,
checked (version, size, MD5 ETag when there is one) and stored under its SHA-256. The manifest is published last.
Nothing published is ever deleted (v1); a size cap and a free-space reserve stop a run instead.

This file can only READ from S3: the client below has GET and nothing else. No SSH, no manager lock, no database.
It also works alone, without the manager or S3 (Python 3 standard library only):
  python3 bucketcopy.py list   STORE                 published copies in <copies>/<service>/<bucket>
  python3 bucketcopy.py verify MANIFEST              re-read and check every file of one copy
  python3 bucketcopy.py export MANIFEST NEW_FOLDER   checked plain files (= a local restic repository)

Called by manager.py (run_child, settings, config_errors, write_key). Untrusted: every answer from S3 and every file name in it.
No tests are kept in this repo, so the checks below are (untested) here.
"""
import datetime, errno, fcntl, hashlib, hmac, http.client, json, os, re, resource, secrets, signal, stat, subprocess, sys, time
import urllib.parse
import xml.etree.ElementTree as ET

FORMAT = 1
MARKER = ".s3mgr-copies"                 # must exist in the copy folder: proves the right disk is mounted
MAX_PAGE_BYTES = 4 << 20                 # one listing page (at most 1000 entries)
MAX_ENTRIES = 15_000                     # versions + markers in one bucket; measured peak: 10,000 files 55 MB, 20,000 about 80 MB
MAX_KEY_BYTES = 1024                     # S3 limit
KEYID_RE = re.compile(r"S3G[0-9A-F]{16}")
SECRET_RE = re.compile(r"[A-Za-z0-9/+=_-]{16,128}")
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
BUCKET_RE = re.compile(r"[a-z0-9](?!.*--)[a-z0-9-]{1,38}[a-z0-9]")
SHA_RE = re.compile(r"[0-9a-f]{64}")


class CopyError(Exception):
    """this run fails; the last good copy stays as it is"""


class TryAgain(Exception):
    """this try is worthless (changing bucket, HTTP 5xx, network, malformed answer): start again until the deadline"""


class OutOfTime(TryAgain):
    """the deadline passed during a listing (never hides the real reason of earlier tries)"""


# ------------------------------------------------------------------ read-only S3 client
# Signs its own requests (AWS SigV4). There is no write or delete method, so this file cannot change a bucket.
class ReadOnlyS3:
    def __init__(self, endpoint, bucket, key_id, secret, timeout=60):
        u = urllib.parse.urlsplit(endpoint)
        self.https, self.host, self.port = u.scheme == "https", u.hostname, u.port or (443 if u.scheme == "https" else 80)
        self.bucket, self._id, self._secret, self.timeout = bucket, key_id, secret, timeout

    def __repr__(self):
        return f"<ReadOnlyS3 {self.bucket}>"          # never the secret

    def get(self, key="", query=None):
        """-> (connection, response). The caller reads the body and closes the connection."""
        path = "/" + self.bucket + ("/" + urllib.parse.quote(key, safe="/-_.~") if key else "")
        qs = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}"
                      for k, v in sorted((query or {}).items()))
        now = datetime.datetime.now(datetime.timezone.utc)
        amz, day, empty = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d"), hashlib.sha256(b"").hexdigest()
        h = {"host": f"{self.host}:{self.port}", "x-amz-content-sha256": empty, "x-amz-date": amz}
        signed = ";".join(sorted(h))
        canon = "\n".join(["GET", path, qs, "".join(f"{k}:{h[k]}\n" for k in sorted(h)), signed, empty])
        scope = f"{day}/us-east-1/s3/aws4_request"
        text = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
        k = ("AWS4" + self._secret).encode()
        for part in (day, "us-east-1", "s3", "aws4_request"):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        sig = hmac.new(k, text.encode(), hashlib.sha256).hexdigest()
        h["authorization"] = f"AWS4-HMAC-SHA256 Credential={self._id}/{scope}, SignedHeaders={signed}, Signature={sig}"
        h["accept-encoding"] = "identity"
        c = (http.client.HTTPSConnection if self.https else http.client.HTTPConnection)(self.host, self.port, timeout=self.timeout)
        try:
            c.request("GET", path + ("?" + qs if qs else ""), headers=h)
            return c, c.getresponse()               # http.client never follows redirects
        except BaseException:
            c.close()
            raise


def http_problem(status, what):
    """any status except 200 -> the right exception"""
    if status >= 500 or status == 429:
        return TryAgain(f"{what}: HTTP {status}")
    if status in (401, 403):
        return CopyError(f"{what}: access denied (HTTP {status}) - was the read-only key deleted or has it expired?")
    return CopyError(f"{what}: HTTP {status}")


# ------------------------------------------------------------------ strict listing
def _local(tag):
    return tag.rsplit("}", 1)[-1]


def parse_page(data, bucket):
    """one ListObjectVersions page -> (entries, truncated, next key, next version). Anything unclear = TryAgain."""
    try:
        text = data.decode("utf-8")                # strict; a text input also makes the parser ignore declared encodings
    except UnicodeDecodeError:
        raise TryAgain("listing: not UTF-8")
    if "\0" in text or "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise TryAgain("listing: unexpected XML declaration")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise TryAgain("listing: not valid XML")
    if _local(root.tag) != "ListVersionsResult":
        raise TryAgain("listing: not a version listing")
    top, entries = {}, []
    for el in root:
        n = _local(el.tag)
        if n in ("Version", "DeleteMarker"):
            v = {}
            for x in el:
                if _local(x.tag) in v:
                    raise TryAgain("listing: repeated field in an entry")
                v[_local(x.tag)] = x.text or ""
            size = v.get("Size", "")
            if not v.get("Key") or v.get("VersionId", "") in ("", "null") or v.get("IsLatest") not in ("true", "false") \
               or (n == "Version" and not (size.isascii() and size.isdigit() and v.get("ETag"))):
                raise TryAgain("listing: incomplete entry")
            if len(v["Key"].encode("utf-8", "replace")) > MAX_KEY_BYTES or len(v["VersionId"]) > 256 or len(v.get("ETag", "")) > 256:
                raise TryAgain("listing: an entry is too long")
            entries.append((v["Key"], v["VersionId"], n, v["IsLatest"] == "true",
                            int(size) if n == "Version" else 0, v.get("ETag", "").strip('"')))
        elif n == "CommonPrefixes":
            raise TryAgain("listing: grouped entries")
        elif n in top:
            raise TryAgain(f"listing: repeated {n}")
        else:
            top[n] = el.text or ""
    if top.get("Name") != bucket:
        raise TryAgain("listing: wrong or missing bucket name")
    if top.get("EncodingType"):
        raise TryAgain("listing: encoded names")
    if top.get("IsTruncated") not in ("true", "false"):      # missing must never mean "complete"
        raise TryAgain("listing: completeness flag missing")
    more = top["IsTruncated"] == "true"
    nk, nv = top.get("NextKeyMarker", ""), top.get("NextVersionIdMarker", "")
    if more and (not nk or not entries):
        raise TryAgain("listing: truncated page without entries or a next marker")
    return entries, more, nk, nv


def read_body(r, limit, deadline):
    """at most limit+1 bytes. read1 returns after ONE network read, so a slow trickle cannot hide from the deadline"""
    out, n = [], 0
    while n <= limit:
        if deadline and time.monotonic() > deadline:
            raise OutOfTime("the listing took too long")
        b = r.read1(min(1 << 16, limit + 1 - n))
        if not b:
            break
        out.append(b)
        n += len(b)
    return b"".join(out)


def list_all(s3, page=1000, deadline=None):
    """complete listing, sorted: (key, version id, type, latest, size, etag); exactly one latest entry per key"""
    out, markers, km, vm = [], set(), "", ""
    while True:
        if deadline and time.monotonic() > deadline:
            raise OutOfTime("the listing took too long")
        q = {"versions": "", "max-keys": page}
        if km:
            q["key-marker"] = km
        if vm:
            q["version-id-marker"] = vm
        try:
            c, r = s3.get("", q)
            try:
                if r.status != 200:
                    raise http_problem(r.status, "listing")
                data = read_body(r, MAX_PAGE_BYTES, deadline)
                want = r.getheader("Content-Length")      # a cut-off body is not reported by itself
            finally:
                c.close()
        except (OSError, http.client.HTTPException) as e:
            raise TryAgain(f"listing: network error ({type(e).__name__})")
        if len(data) > MAX_PAGE_BYTES:
            raise CopyError("listing: page too large")
        if want is not None and want.strip() != str(len(data)):
            raise TryAgain("listing: incomplete answer")
        entries, more, nk, nv = parse_page(data, s3.bucket)
        out += entries
        if len(out) > MAX_ENTRIES:
            raise CopyError(f"too many versions in this bucket (the limit is {MAX_ENTRIES} versions and delete markers)")
        if not more:
            break
        if (nk, nv) in markers:
            raise TryAgain("listing: the paging loops")
        markers.add((nk, nv))
        km, vm = nk, nv
    out.sort()
    i = 0
    while i < len(out):                            # entries of one key are now neighbours
        j, n = i, 0
        while j < len(out) and out[j][0] == out[i][0]:
            n += out[j][3]
            if j > i and out[j][1] == out[j - 1][1]:
                raise TryAgain("listing: the same version twice")
            j += 1
        if n != 1:
            raise TryAgain("listing: a file has no latest version, or more than one")
        i = j
    return out


# ------------------------------------------------------------------ names
# File names come from S3 and are untrusted: "..", control characters or a leading slash could write outside the folder (untested).
def check_names(keys):
    """every name must be storable as a plain file below one folder; no name may be both a file and a folder"""
    names = set(keys)
    if len(names) != len(keys):
        raise CopyError("the same file name twice")
    for k in names:
        parts = k.split("/")
        if "\\" in k or any(ord(ch) < 32 or ord(ch) == 127 for ch in k) or \
           any(p in ("", ".", "..") or len(p.encode("utf-8", "replace")) > 255 for p in parts):
            raise CopyError(f"unsafe file name: {k[:60]!r}")
        if any("/".join(parts[:i]) in names for i in range(1, len(parts))):
            raise CopyError(f"a name is both a file and a folder: {k[:60]!r}")


# ------------------------------------------------------------------ files
def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# Stops a planted link from sending the copy to another folder (untested).
def make_dir(root, *parts):
    """create root/part/part...; each part must be a real folder (never a link); new entries are made durable"""
    path = root
    for p in parts:
        parent, path = path, os.path.join(path, p)
        try:
            os.mkdir(path, 0o700)
            fsync_dir(parent)
        except FileExistsError:
            pass
        if not stat.S_ISDIR(os.lstat(path).st_mode):
            raise CopyError("something in the copy folder is not a real folder (a link?)")
    return path


def file_sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                return h.hexdigest()
            h.update(b)


# The checksum must be 64 hex digits, so a damaged list can never point to another file.
def blob_path(store, digest):
    if not SHA_RE.fullmatch(digest):
        raise CopyError("bad checksum in the copy list")
    return os.path.join(store, "blobs", digest[:2], digest)


# Everything stored in the copy folder, for the size cap.
def used_bytes(root):
    total = 0
    for base, dirs, files in os.walk(root, onerror=_walk_error):
        if base == root and "lost+found" in dirs:
            dirs.remove("lost+found")                 # every ext4 disk has one; only root can read it
        for f in files:
            try:
                total += os.lstat(os.path.join(base, f)).st_size
            except FileNotFoundError:
                pass
    return total


def _walk_error(e):
    raise e


def orphan_bytes(store, referenced):
    """size of stored files that no readable copy uses (left by a failed run; they are reused, never counted twice)"""
    total, d = 0, os.path.join(store, "blobs")
    for base, _, files in os.walk(d, onerror=_walk_error):
        total += sum(os.lstat(os.path.join(base, f)).st_size for f in files if f not in referenced)
    return total


def objects_digest(objs):
    return hashlib.sha256(json.dumps(objs, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def manifests(store):
    d = os.path.join(store, "manifests")
    return sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith(".json")) if os.path.isdir(d) else []


# Reads one copy list and refuses it when its own checksum, count, names or sizes are wrong.
def load_manifest(path):
    try:
        with open(path, encoding="utf-8") as f:
            m = json.load(f)
        if m["format"] != FORMAT or m["objects_sha256"] != objects_digest(m["objects"]) or m["count"] != len(m["objects"]):
            raise ValueError
        check_names([o["key"] for o in m["objects"]])
        for o in m["objects"]:
            blob_path("", o["sha256"])
            if not isinstance(o["size"], int) or o["size"] < 0:
                raise ValueError
        return m
    except (ValueError, KeyError, TypeError, AttributeError, CopyError):
        raise CopyError(f"damaged copy list: {os.path.basename(path)}") from None


# ------------------------------------------------------------------ key file
# Refuses a key file that others could read or that is a link.
def read_key(path):
    """{"key_id": ..., "secret": ...} in a private regular file; error texts never contain its content"""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise CopyError(f"cannot open the key file ({errno.errorcode.get(e.errno, 'error')})")
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_size > 4096:
            raise CopyError("the key file must be a small regular file, owned by the manager's user, mode 0600")
        data = f.read(4097)
    try:
        k = json.loads(data)
        kid, sec = k["key_id"], k["secret"]
        good = bool(KEYID_RE.fullmatch(kid) and SECRET_RE.fullmatch(sec))
    except (ValueError, KeyError, TypeError):
        good = False
    if not good:
        raise CopyError("the key file is not valid") from None
    return kid, sec


def write_key(path, key_id, secret):
    """atomic 0600 write"""
    if not KEYID_RE.fullmatch(key_id) or not SECRET_RE.fullmatch(secret):
        raise CopyError("not a valid key ID or secret - nothing was saved")
    tmp = f"{path}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({"key_id": key_id, "secret": secret}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    fsync_dir(os.path.dirname(path))


# ------------------------------------------------------------------ configuration
def settings(cfg):
    g = lambda k, d: float(cfg.get(k, d))
    return dict(dir=cfg["dir"], cap=int(g("max_gib", 0) * 2**30), reserve=int(g("min_free_gib", 5) * 2**30),
                every=g("hours", 24) * 3600, retry=g("retry_minutes", 60) * 60, listing=g("listing_minutes", 10) * 60,
                run=g("max_run_minutes", 240) * 60, page=int(cfg.get("page_size", 1000)),
                mem=int(g("memory_mib", 80) * 2**20), delay=g("start_delay_seconds", 300))


def config_errors(cfg, service_ids, data_dir):
    """the optional "copy" section of manager.json -> list of problems"""
    if cfg is None:
        return []
    e = []
    try:
        s = settings(cfg)
        jobs = [(j["service"], j["bucket"], j["endpoint"], j["key_file"]) for j in cfg["buckets"]]
        if any(v != v or abs(v) == float("inf") for v in s.values() if isinstance(v, float)):
            raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return ["copy: needs dir, max_gib and buckets (each with service, bucket, endpoint and key_file); numbers must be numbers"]
    if s["cap"] <= 0:
        e.append("copy.max_gib must be set and above 0 (the size cap)")
    if s["reserve"] < 0 or not 1 <= s["page"] <= 1000 or min(s["every"], s["retry"], s["listing"], s["run"]) < 1 \
            or s["mem"] < 48 << 20 or s["delay"] < 0:
        e.append("copy: a number is out of range")
    root, data = os.path.realpath(str(s["dir"])), os.path.realpath(data_dir)
    if not os.path.isabs(str(s["dir"])):
        e.append("copy.dir must be an absolute path")
    if root == "/" or os.path.commonpath([root, data]) in (root, data):
        e.append("copy.dir must be separate from the manager's data folder")
    if not jobs:
        e.append("copy.buckets is empty")
    if len({j[:2] for j in jobs}) != len(jobs):
        e.append("copy.buckets lists a bucket twice")
    if len({os.path.realpath(str(j[3])) for j in jobs}) != len(jobs):
        e.append("copy: each bucket needs its own key_file")
    for sid, b, ep, kf in jobs:
        if sid not in service_ids or not NAME_RE.fullmatch(str(sid)):
            e.append(f"copy: unknown service {str(sid)[:40]!r}")
        if not BUCKET_RE.fullmatch(str(b)):
            e.append(f"copy: bad bucket name {str(b)[:40]!r}")
        try:
            u = urllib.parse.urlsplit(str(ep))
            good = u.scheme in ("http", "https") and u.hostname and not (u.username or u.password or u.query or u.fragment) \
                and u.path in ("", "/") and (u.port is None or u.port > 0)
        except ValueError:
            good = False
        if not good:
            e.append("copy: endpoint must look like http://address:9000")
        kp = os.path.realpath(str(kf))
        if not os.path.isabs(str(kf)) or os.path.commonpath([kp, data]) == data or os.path.commonpath([kp, root]) == root:
            e.append("copy: key_file must be an absolute path outside the manager's data folder and the copy folder")
    return e


# --- One copy run ---
# Folder of one bucket: blobs/ (files by checksum), manifests/ (one list per copy), tmp/.
def store_of(root, service, bucket):
    return os.path.join(root, service, bucket)


def run_copy(job, s, stop=lambda: False):
    """copy one bucket -> result dict, or CopyError. Any failure leaves every published copy untouched."""
    root = s["dir"]
    if not os.path.isfile(os.path.join(root, MARKER)):
        raise CopyError("the copy folder has no marker file - is the right disk mounted? (first setup: copy-init)")
    with open(os.path.join(root, MARKER), "rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise CopyError("another copy run is in progress")
        try:
            return _run(job, s, root, stop)
        except OSError as e:
            if e.errno in (errno.ENOSPC, errno.EDQUOT):
                raise CopyError("the copy disk is full") from None
            raise CopyError(f"disk or file error ({errno.errorcode.get(e.errno, type(e).__name__)})") from None


# The steps are numbered below. Nothing counts as a copy until its manifest is published in step 5.
def _run(job, s, root, stop):
    t0, begun = time.monotonic(), time.time()
    key_id, secret = read_key(job["key_file"])
    s3 = ReadOnlyS3(job["endpoint"], job["bucket"], key_id, secret)
    store = make_dir(root, job["service"], job["bucket"])
    for d in ("blobs", "manifests", "tmp"):
        tmpdir = make_dir(store, d)                   # the last one is tmp
    for f in os.listdir(tmpdir):                      # leftovers of an interrupted run (never part of a copy)
        os.unlink(os.path.join(tmpdir, f))

    # 1. two complete, identical listings
    deadline, tries, why = t0 + min(s["listing"], s["run"]), 0, ""
    while True:
        tries += 1
        if stop():
            raise CopyError("stopped")
        try:
            a = list_all(s3, s["page"], deadline)
            mid = time.time()
            if a == list_all(s3, s["page"], deadline):
                break
            why = "the bucket kept changing"
        except TryAgain as e:
            if not (why and isinstance(e, OutOfTime)):
                why = str(e)
        if time.monotonic() >= deadline:
            raise CopyError(f"no reliable listing after {tries} tries (last: {why})")
        time.sleep(min(2.0, 0.2 * tries))
    cur = [e for e in a if e[2] == "Version" and e[3]]
    if not cur:
        raise CopyError("the bucket lists no files - an empty copy is never published")
    check_names([e[0] for e in cur])

    # 2. space: fail early, before anything is downloaded
    prev, prev_n, warning, referenced = {}, None, "", set()
    for p in reversed(manifests(store)):
        try:
            m = load_manifest(p)
        except CopyError as e:
            warning = warning or str(e)
            continue
        if prev_n is None:
            prev, prev_n = {(o["key"], o["version"]): o["sha256"] for o in m["objects"]}, m["count"]
        referenced.update(sys.intern(o["sha256"]) for o in m["objects"])
    m = None
    used = used_bytes(root)
    early = used - orphan_bytes(store, referenced)    # leftovers may be reused; the exact check comes with each new file
    new = sum(e[4] for e in cur if not os.path.exists(blob_path(store, prev[(e[0], e[1])]) if (e[0], e[1]) in prev else ""))
    if early + new > s["cap"]:
        raise CopyError(f"size cap reached: {early >> 20} MiB stored + up to {new >> 20} MiB new is more than {s['cap'] >> 20} MiB")
    end = t0 + s["run"]

    # 3. download every current object by version id
    objs, touched = [], set()
    for key, vid, _, _, size, etag in cur:
        digest, tmp = _fetch(s3, key, vid, size, etag, tmpdir, s["reserve"], end, stop)
        try:
            dst = blob_path(store, digest)
            exists = os.path.lexists(dst)
            try:
                intact = exists and file_sha(dst) == digest
            except OSError:
                intact = False
            if intact:
                os.unlink(tmp)                        # stored file re-read and proved good: keep it (small snapshots)
            else:
                grow = size - (os.lstat(dst).st_size if exists else 0)
                if used + grow > s["cap"] and grow > 0:
                    raise CopyError("size cap reached")
                used += grow
                make_dir(store, "blobs", digest[:2])
                os.replace(tmp, dst)                  # new, or a damaged stored file is replaced by the fresh download
            touched.add(os.path.dirname(dst))
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        objs.append({"key": key, "version": vid, "size": size, "etag": etag, "sha256": digest})

    # 4. first make every used folder durable (also for reused files: a crash may have come before their sync) ...
    for d in sorted(touched):
        fsync_dir(d)
    fsync_dir(os.path.join(store, "blobs"))

    # 5. ... then publish the manifest, last
    total = sum(o["size"] for o in objs)
    body = json.dumps({"format": FORMAT, "service": job["service"], "bucket": job["bucket"], "started": begun,
                       "state_at": mid, "finished": time.time(), "tries": tries, "count": len(objs), "bytes": total,
                       "objects_sha256": objects_digest(objs), "objects": objs}).encode()
    if used + len(body) > s["cap"]:
        raise CopyError("size cap reached")
    _room(tmpdir, len(body), s["reserve"])
    name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(mid)) + f"-{time.time_ns()}.json"
    tmp, final = os.path.join(tmpdir, name), os.path.join(store, "manifests", name)
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        load_manifest(tmp)
        os.rename(tmp, final)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    fsync_dir(os.path.dirname(final))
    if prev_n and len(objs) * 2 < prev_n:
        warning = f"this copy has {len(objs)} files, the one before had {prev_n}"
    return dict(manifest=name, objects=len(objs), bytes=total, tries=tries, seconds=time.monotonic() - t0,
                state_at=mid, stored=used + len(body), warning=warning)


# Keeps the reserve free on the disk; stops the run instead of filling it.
def _room(path, need, reserve):
    v = os.statvfs(path)
    if v.f_bavail * v.f_frsize - need < reserve:
        raise CopyError("not enough free space on the copy disk (the reserve is kept free)")


def _fetch(s3, key, vid, size, etag, tmpdir, reserve, end, stop):
    """download one version into a new temp file and check it -> (sha256, temp path)"""
    for attempt in range(1, 4):
        tmp = os.path.join(tmpdir, secrets.token_hex(12))
        try:
            if stop():
                raise CopyError("stopped")
            if time.monotonic() > end:
                raise CopyError("time limit for the whole run reached")
            _room(tmpdir, size, reserve)
            return _download(s3, key, vid, size, etag, tmp, end, stop), tmp
        except TryAgain as e:
            _drop(tmp)
            if attempt == 3:
                raise CopyError(f"download failed 3 times: {e} ({key[:60]!r})")
            time.sleep(attempt)
        except BaseException:
            _drop(tmp)
            raise


def _drop(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _download(s3, key, vid, size, etag, tmp, end, stop):
    sha, md5, n = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        try:
            c, r = s3.get(key, {"versionId": vid})
        except (OSError, http.client.HTTPException) as e:
            raise TryAgain(f"network error ({type(e).__name__})")
        try:
            if r.status != 200:
                raise http_problem(r.status, "download")
            if r.getheader("x-amz-version-id") != vid:
                raise CopyError(f"S3 did not return the version that was asked for ({key[:60]!r})")
            while True:
                try:
                    b = r.read1(1 << 20)              # one network read at a time: the checks below always run
                except (OSError, http.client.HTTPException) as e:
                    raise TryAgain(f"network error ({type(e).__name__})")
                if not b:
                    break
                n += len(b)
                if n > size:
                    raise CopyError(f"a file is larger than listed ({key[:60]!r})")
                if stop():
                    raise CopyError("stopped")
                if time.monotonic() > end:
                    raise CopyError("time limit for the whole run reached")
                f.write(b)                            # disk errors (OSError) are NOT network errors: they end the run
                sha.update(b)
                md5.update(b)
        finally:
            c.close()
        if n != size:
            raise TryAgain(f"incomplete download ({n} of {size} bytes)")
        if re.fullmatch(r"[0-9a-fA-F]{32}", etag) and md5.hexdigest() != etag.lower():
            raise CopyError(f"content does not match its S3 checksum - is the file on the NAS damaged? ({key[:60]!r})")
        f.flush()
        os.fsync(f.fileno())
    return sha.hexdigest()


# ------------------------------------------------------------------ own process: a hostile or stuck S3 can't hurt the manager
def run_child(job, s, grace=30):
    """run_copy in a child process with a hard time limit, a memory limit and the first place in the OOM killer's queue.
    No secret is passed: the child reads the key file itself."""
    req = json.dumps({"job": {k: job[k] for k in ("service", "bucket", "endpoint", "key_file")}, "s": s, "grace": grace}).encode()
    try:
        p = subprocess.run([sys.executable, "-I", "-B", os.path.abspath(__file__), "run-job"], input=req, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=s["run"] + grace, env={}, cwd="/")
    except subprocess.TimeoutExpired:                 # subprocess.run has already killed it
        raise CopyError("the run took too long and was stopped") from None
    try:
        r = json.loads(p.stdout)
        if "ok" in r:
            return r["ok"]
        msg = str(r["error"])
    except (ValueError, KeyError, TypeError):
        msg = f"the copy process ended unexpectedly (code {p.returncode})"
    raise CopyError(msg)


# The child side of run_child: limits itself first, then runs the copy and prints one JSON answer.
def _child():
    req = json.loads(sys.stdin.buffer.read(65536))
    s = req["s"]
    signal.alarm(int(s["run"] + req["grace"]) + 10)   # even if the manager is gone
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (s["mem"], s["mem"]))
    try:
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write("1000")                           # if memory runs out anyway, this process goes first, not the manager
    except OSError:
        pass
    try:
        out = {"ok": run_copy(req["job"], s)}
    except CopyError as e:
        out = {"error": str(e)[:500]}
    except MemoryError:
        out = {"error": "the memory limit for copies was reached"}
    except Exception as e:
        out = {"error": f"internal error ({type(e).__name__})"}
    sys.stdout.write(json.dumps(out))


# ------------------------------------------------------------------ verify + export (need neither S3 nor the manager)
def store_of_manifest(path):
    return os.path.dirname(os.path.dirname(os.path.abspath(path)))


def verify(path):
    """re-read every file of one copy -> list of problems"""
    m, store, bad = load_manifest(path), store_of_manifest(path), []
    for o in m["objects"]:
        p = blob_path(store, o["sha256"])
        try:
            if os.path.getsize(p) != o["size"] or file_sha(p) != o["sha256"]:
                bad.append("damaged: " + o["key"])
        except OSError:
            bad.append("missing or unreadable: " + o["key"])
    return bad


def export(path, dest):
    """write one copy as plain files into a NEW folder; every byte is checked. An unfinished export keeps the name *.partial"""
    m, store, dest = load_manifest(path), store_of_manifest(path), os.path.abspath(dest)
    part = dest + ".partial"
    if os.path.lexists(dest) or os.path.lexists(part):
        raise CopyError(f"{dest} (or {os.path.basename(part)}) exists already - nothing was written")
    os.mkdir(part, 0o700)
    for o in m["objects"]:
        out = os.path.join(part, *o["key"].split("/"))
        os.makedirs(os.path.dirname(out), mode=0o700, exist_ok=True)
        h, n = hashlib.sha256(), 0
        try:
            src = open(blob_path(store, o["sha256"]), "rb")
        except OSError:
            raise CopyError(f"missing or unreadable: {o['key'][:60]!r}")
        with src, open(out, "xb") as dst:
            while True:
                b = src.read(1 << 20)
                if not b:
                    break
                h.update(b)
                n += len(b)
                dst.write(b)
            dst.flush()
            os.fsync(dst.fileno())
        if n != o["size"] or h.hexdigest() != o["sha256"]:
            raise CopyError(f"damaged file in the copy: {o['key'][:60]!r}")
    for base, _, _ in os.walk(part, topdown=False):
        fsync_dir(base)
    os.rename(part, dest)
    fsync_dir(os.path.dirname(dest))
    return m


# Command line: list, verify and export (see the top of this file), plus the internal run-job.
def main(argv):
    os.umask(0o077)
    if argv == ["run-job"]:                           # internal: started by run_child
        _child()
        return 0
    try:
        if len(argv) == 2 and argv[0] == "list":
            for p in manifests(argv[1]):
                try:
                    m = load_manifest(p)
                    print(f"{p}  {m['count']} files  {m['bytes'] / 2**20:.1f} MiB  bucket state at "
                          + time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(m["state_at"])))
                except CopyError as e:
                    print(f"{p}  DAMAGED ({e})")
        elif len(argv) == 2 and argv[0] == "verify":
            bad = verify(argv[1])
            print("\n".join(bad) if bad else "OK: every file of this copy was read and is intact")
            return 1 if bad else 0
        elif len(argv) == 3 and argv[0] == "export":
            m = export(argv[1], argv[2])
            print(f"exported {m['count']} files to {argv[2]} - every file checked")
        else:
            print(__doc__)
            return 2
    except (CopyError, OSError) as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

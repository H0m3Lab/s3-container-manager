#!/bin/sh
# s3guard - the ONLY command the S3 Container Manager's SSH key may run on the NAS (authorized_keys:
#   restrict,command="/bin/sh <dir>/s3guard.sh" ssh-ed25519 ...).
# Version 0.7.0. Storage: ONE dedicated disk image, mounted ONLY by this wrapper:
# every start path verifies the exact image is mounted at the exact mount point first (s3img.inc.sh); stop unmounts.
# The S3 container has restart=no: after a NAS reboot the MANAGER brings it back (desired state lives in the manager).
# Rules: fixed verbs only; at most three arguments, each matched against a strict pattern; every Docker setting
# (image digest, mounts, user, limits, ports) comes from the root-owned s3guard.conf, never from the caller.
# No verb deletes objects or the data directory; bucket-delete removes only a COMPLETELY EMPTY bucket (no version, no
# delete marker - so never data). Only the lifecycle rule (housekeeping) removes NONCURRENT
# versions the owner configured to expire; locked versions are refused by the engine. Root S3 credentials never leave
# the NAS. 0.6: application keys are created per bucket and their secret is returned ONCE to the manager.
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
unset DOCKER_HOST DOCKER_CONFIG DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH LD_PRELOAD LD_LIBRARY_PATH ENV BASH_ENV CDPATH IFS
IFS=$(printf ' 	
x'); IFS=${IFS%x}
SELF_DIR=$(cd "$(dirname "$0")" && pwd -P)
CONF="$SELF_DIR/s3guard.conf"
LOG_TAG=s3guard

say()  { printf '%s\n' "$*"; }
log()  { logger -t "$LOG_TAG" "$*" 2>/dev/null || true; }
deny() { log "DENY: $1"; say "ERROR denied: $1" >&2; exit 2; }
fail() { log "FAIL: $1"; say "ERROR: $1" >&2; exit 1; }

# --- 1. trust check: wrapper, config, secrets and every parent dir must be root-owned, not group/other-writable ---
owner_ok() { # path -> 0 if owned by uid 0 and not writable by group/other
  set -- $(ls -ldn "$1" 2>/dev/null) ; [ -n "$1" ] || return 1
  [ "$3" = 0 ] || return 1
  case "$1" in ?????w*|????????w*) return 1;; esac   # group-w or other-w (pos 6/9; '*' also covers ACL '+' or '.' suffix)
  return 0
}
trust_chain() {
  p=$1
  while :; do
    owner_ok "$p" || { [ "$p" = "$TRUST_EXCEPT" ] && [ -d "$p" ] && [ ! -L "$p" ] || return 1; }
    [ "$p" = / ] && return 0
    p=$(dirname "$p")
  done
}
[ -f "$CONF" ] || fail "missing config"
# This file, its config and the secrets run from a ROOT-ONLY runtime copy on the root filesystem made by the boot
# hook (never from the world-writable data volume): no exception allowed for them.
TRUST_EXCEPT=/nonexistent
trust_chain "$SELF_DIR/s3guard.sh" || deny "untrusted wrapper path permissions"
trust_chain "$CONF" || deny "untrusted config permissions"
. "$CONF"
trust_chain "$SECRETS" || deny "untrusted secrets permissions"
trust_chain "$SELF_DIR/s3img.inc.sh" || deny "untrusted image layer permissions"
trust_chain "$SELF_DIR/s3sentinel.sh" || deny "untrusted sentinel permissions"
. "$SELF_DIR/s3img.inc.sh"
# The docker CLI is a copy in the same root-only runtime dir (from the boot image), so no exception is needed for it either.
for v in DOCKER IMAGE NAME VOLUME STORE_DIR IMG MNT IMG_BYTES IMG_INO STORE_INO FS_UUID LOSETUP E2STATE FALLOC RUN_UID S3_PORT BIND_IP MEM CPUS NPROC RESERVE_PCT SECRETS RETENTION_DAYS; do
  eval "[ -n \"\${$v:-}\" ]" || fail "config value $v missing"
done
trust_chain "$DOCKER" || deny "untrusted docker binary path"
case "$IMAGE" in *@sha256:????????????????????????????????????????????????????????????????) ;; *) fail "image must be pinned by digest";; esac

# --- 2. parse the caller's command: [a-z0-9 -], <= 80 chars, verb + at most three arguments (each verb checks its own) ---
CMD=${SSH_ORIGINAL_COMMAND-}
[ -n "$CMD" ] || deny "no command (interactive login refused)"
[ ${#CMD} -le 80 ] || deny "command too long"
case "$CMD" in *[!a-z0-9\ -]*) deny "illegal characters";; esac
set -f; set -- $CMD; set +f
[ $# -le 4 ] || deny "too many arguments"
VERB=$1; ARG=${2-}; ARG2=${3-}; ARG3=${4-}
log "verb=$VERB args=$ARG $ARG2 $ARG3 from=${SSH_CLIENT%% *}"
# one verb at a time (lock file lives in the root-only runtime dir)
exec 9>"$SELF_DIR/.lock"; flock -w 120 9 || fail "busy (another s3guard command is running)"
case "$RETENTION_DAYS" in ''|*[!0-9]*) fail "RETENTION_DAYS must be a number";; esac
# 0.7: the clean-up of old versions really deletes, so it is off unless the owner installed with PURGE_ENABLED=1 (the manager can't change it)
case "${PURGE_ENABLED:=0}" in 0|1) ;; *) fail "PURGE_ENABLED must be 0 or 1";; esac
[ "$RETENTION_DAYS" -ge 1 ] || fail "RETENTION_DAYS must be >= 1"

# --- Small helpers ---
D() { "$DOCKER" "$@"; }
exists()  { D container inspect "$NAME" >/dev/null 2>&1; }
running() { [ "$(D container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = true ]; }
admin()   { # root creds come from the container's own env (--env-file); never on a host command line
            tmo 60 "$DOCKER" exec "$NAME" sh -c 'ADMIN_ACCESS_KEY="$ROOT_ACCESS_KEY" ADMIN_SECRET_KEY="$ROOT_SECRET_KEY" exec /usr/local/bin/versitygw admin --er http://127.0.0.1:7071 "$@"' admin "$@"; }
need_arg_none() { [ -z "$ARG$ARG2$ARG3" ] || deny "verb takes no argument"; }
max_args()      { case $1 in 1) [ -z "$ARG2$ARG3" ] || deny "too many arguments";; 2) [ -z "$ARG3" ] || deny "too many arguments";; esac; }
bucket_name()   { case "$1" in [a-z0-9]*[a-z0-9]) ;; *) deny "bad bucket name";; esac
                  case "$1" in *--*) deny "bad bucket name";; esac
                  [ ${#1} -ge 3 ] && [ ${#1} -le 40 ] || deny "bad bucket name length"; }
num_arg()       { # value min max what
                  case "$1" in ''|*[!0-9]*) deny "$4 must be a number";; esac
                  [ ${#1} -le 4 ] && [ "$1" -ge "$2" ] && [ "$1" -le "$3" ] || deny "$4 must be $2-$3"; }
free_pct() { df -P "$VOLUME" | awk 'NR==2 {gsub("%","",$5); print 100-$5}'; }
# True while the volume keeps its free-space reserve.
reserve_ok() { [ "$(free_pct)" -ge "$RESERVE_PCT" ]; }
# root S3 creds: read from the root-only runtime copy, only for s3sig (NAS-local signed requests); never printed
load_secrets() { . "$SECRETS"; [ -n "${ROOT_ACCESS_KEY:-}" ] && [ -n "${ROOT_SECRET_KEY:-}" ] || fail "secrets incomplete"; }
sig() { S3SIG_AK=$ROOT_ACCESS_KEY S3SIG_SK=$ROOT_SECRET_KEY /bin/bash "$SELF_DIR/s3sig.sh" "$BIND_IP:$S3_PORT" "$@"; }
rand() { openssl rand -hex "$1"; }

FAULTF="$STORE_DIR/fault"; EVF="$STORE_DIR/events"   # on the data volume: faults + events survive reboots
cg_v1() { [ -d /sys/fs/cgroup/memory ] && [ -e /sys/fs/cgroup/memory/memory.limit_in_bytes ]; }
mem_mb() { case "$1" in *g) echo $(( ${1%g} * 1024 ));; *m) echo "${1%m}";; *) echo $(( $1 / 1048576 ));; esac; }
host_avail_mb() { awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo; }
# any other container that could reach the image, its block devices or the host (ctr_exposure in s3img.inc.sh) -> refuse
foreign_view() { local c e
  for c in $(D ps -aq); do
    case "$(D inspect -f '{{.Name}}' "$c" 2>/dev/null)" in /s3guard-s3|/s3guard-boot) continue;; esac
    e=$(ctr_exposure "$c"); [ -n "$e" ] && { echo "$(D inspect -f '{{.Name}}' "$c" 2>/dev/null) [$e]"; return 0; }
  done; return 1; }
sentinel_running() { set -- $(cat "$SELF_DIR/sentinel.pid" 2>/dev/null); [ -n "${1:-}" ] && [ "${2:-}" = "$(cat /proc/sys/kernel/random/boot_id)" ] &&
                     tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q 's3sentinel.sh'; }
# the boot container also runs with the OOM killer disabled: report whether it is blocked at its limit (nobody else watches it)
boot_uo() { local p c id; p=$(D inspect -f '{{.State.Pid}}' s3guard-boot 2>/dev/null); id=$(D inspect -f '{{.Id}}' s3guard-boot 2>/dev/null)
  c=$(awk -F: '$2=="memory" {print $3}' "/proc/$p/cgroup" 2>/dev/null); case "$c" in *"$id"*) ;; *) echo n/a; return;; esac
  awk '$1=="under_oom" {print $2}' "/sys/fs/cgroup/memory$c/memory.oom_control" 2>/dev/null; }
start_sentinel() { sentinel_running && return 0
  # 9>&- : the sentinel must NOT inherit the wrapper lock (fd 9) - it would hold it forever (found in VM test)
  # no setsid on the PR4100: a subshell that ignores HUP (a closing SSH session/pty cannot end the guard) and execs the
  # sentinel; it is reparented to init when the wrapper exits. TERM (shutdown, uninstall) still reaches the sentinel's trap.
  ( trap '' HUP; exec /bin/sh "$SELF_DIR/s3sentinel.sh" ) 9>&- </dev/null >/dev/null 2>&1 &
  i=0; until sentinel_running; do i=$((i+1)); [ $i -gt 10 ] && fail "sentinel did not start - refusing to run S3 without it"; sleep 1; done; }
discard_off() { local d; d=$(img_loopdev); [ -n "$d" ] || return 1
  f=/sys/block/${d#/dev/}/queue/discard_max_bytes; [ -w "$f" ] && echo 0 > "$f" 2>/dev/null; [ "$(cat "$f" 2>/dev/null)" = 0 ]; }
# the verified image must be mounted before ANY start of Versity; never formats/repairs.
# Also refused: a recorded fault (persistent problem; owner clears it), too little host memory, a foreign container view.
mount_or_deny() {
  [ -f "$FAULTF" ] && deny "a fault is recorded ($(cat "$FAULTF")) - review it, then run clear-fault"
  [ "$(cat "$SELF_DIR/shutting-down" 2>/dev/null)" = "$(cat /proc/sys/kernel/random/boot_id)" ] && deny "shutdown in progress (the sentinel received a shutdown signal in this boot) - start refused until reboot (or clear-fault)"
  a=$(host_avail_mb); need=$(( $(mem_mb "$MEM") + ${HOST_RESERVE_MB:-1024} ))
  [ "$a" -ge "$need" ] || deny "host memory too low to start S3 safely: $a MB available, need $need MB (limit + reserve for NAS services)"
  v=$(foreign_view) && deny "container $v - it could see the S3 image or the host; refusing"
  r=$(img_mount data) || deny "storage check failed: $r"
  if discard_off; then log "discard disabled on the image loop device"; else log "discard could not be disabled (kernel) - sentinel watches the allocation"; fi
  start_sentinel
  log "image verified+mounted $MNT"; }
create_container() {
  mount_or_deny
  # cgroup v1 (PR4100 kernel 4.14): the kernel OOM killer is DISABLED for this memory cgroup, because WD's OOM killer
  # can crash this kernel. At the limit tasks block instead; the sentinel releases + stops S3 and records a fault.
  OOMOPT=''; cg_v1 && OOMOPT=--oom-kill-disable
  # --restart no: dockerd must never start Versity on its own (e.g. at boot, before the image is mounted);
  # bind sources live INSIDE the image (MNT/data/...): if the image is not mounted they do not exist and docker refuses.
  # --mount (not -v): -v would CREATE a missing source dir on the bare mount point (found in VM rehearsal).
  D run -d --name "$NAME" \
    --label s3guard.managed=true \
    --restart no \
    --user "$RUN_UID:$RUN_UID" \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
    --cap-drop ALL --security-opt no-new-privileges \
    --memory "$MEM" --memory-swap "$MEM" $OOMOPT --cpus "$CPUS" \
    --ulimit nproc="$NPROC":"$NPROC" --ulimit nofile=4096:4096 \
    --log-opt max-size=10m --log-opt max-file=3 \
    -p "$BIND_IP:$S3_PORT:7070" \
    --mount "type=bind,source=$MNT/data/objects,target=/data/objects" \
    --mount "type=bind,source=$MNT/data/versions,target=/data/versions" \
    --mount "type=bind,source=$MNT/data/iam,target=/data/iam" \
    --env-file "$SECRETS" \
    "$IMAGE" \
      --quiet --port :7070 --admin-port 127.0.0.1:7071 --iam-dir /data/iam \
      posix --fsync --versioning-dir /data/versions /data/objects >/dev/null || {
        D rm -f "$NAME" >/dev/null 2>&1; r=$(img_unmount) || log "after failed run: $r"
        fail "docker run failed - half-created container removed, image unmounted"; }
  say "OK created $NAME"
}
# A failed stop leaves the image mounted: unmounting under a running S3 could damage it.
stop_and_unmount() {
  if exists && running; then D stop -t 60 "$NAME" >/dev/null || fail "docker stop failed - image left mounted"; fi
  r=$(img_unmount) || fail "container stopped, but: $r"
  log "stopped + image unmounted"
}

# --- 0.6: bucket + application-key registry (secret shown ONCE) ---
# Registry lives INSIDE the disk image (survives reboots, travels with the image), root-only, outside the data/ tree the
# S3 container can see. buckets.tsv: name lock_days lifecycle_days created ; keys.tsv: key_id bucket access created expires
MAX_BUCKETS=50; MAX_KEYS_PER_BUCKET=20
TAB=$(printf '\t')
meta() { META="$MNT/s3guard-meta"
  [ -L "$META" ] && fail "registry dir is a symlink"
  [ -d "$META" ] || { mkdir "$META" && chown 0:0 "$META" && chmod 700 "$META"; } || fail "cannot create registry"
  set -- $(ls -ldn "$META"); [ "$1" = drwx------ ] && [ "$3" = 0 ] || fail "registry dir owner/mode wrong"
  BT="$META/buckets.tsv"; KT="$META/keys.tsv"
  for f in "$BT" "$KT"; do [ -L "$f" ] && fail "registry file is a symlink"; [ -f "$f" ] || : > "$f"; done
  [ -f "$META/.migrated" ] || migrate_meta; }
tsv_put() { # file -> replaces it atomically with stdin
  t="$1.new.$$"; cat > "$t" && chmod 600 "$t" && mv -f "$t" "$1" || { rm -f "$t"; fail "registry write failed"; }; }
root_get() { sig GET "$1" "" "$2" "" 2>/dev/null; }    # bucket query -> code line + body
migrate_meta() { # first 0.6 run: register buckets/keys created by <= 0.5.8 from their live settings (read-only on S3)
  load_secrets
  for b in $(admin list-buckets | awk 'NR>2 {print $1}'); do
    grep -q "^$b$TAB" "$BT" && continue
    r=$(root_get "$b" "object-lock="); c=$(printf '%s\n' "$r" | head -1)
    case "$c" in 200|404) ;; *) fail "registry migration stopped: lock settings of $b unreadable (HTTP $c) - nothing changed, retry";; esac
    d=$(printf '%s' "$r" | tr -d '\n' | sed -n 's:.*<Days>\([0-9]*\)</Days>.*:\1:p' | head -1)
    r=$(root_get "$b" "policy="); c=$(printf '%s\n' "$r" | head -1)
    case "$c" in 200|404) ;; *) fail "registry migration stopped: policy of $b unreadable (HTTP $c) - nothing changed, retry";; esac
    printf '%s\t%s\t0\t0\n' "$b" "${d:-0}" >> "$BT"
    [ "$c" = 200 ] || continue
    # our own policy format: the object statement lists the keys; PutObject in it = read/write
    printf '%s\n' "$r" | sed 1d | tr -d '\n ' | sed 's/{"Effect"/\n{"Effect"/g' | grep '/\*"' | while IFS= read -r st; do
      acc=ro; case "$st" in *s3:PutObject*) acc=rw;; esac
      for k in $(printf '%s' "$st" | grep -o 'S3G[0-9A-F]\{16\}'); do
        grep -q "^$k$TAB" "$KT" || printf '%s\t%s\t%s\t0\t0\n' "$k" "$b" "$acc" >> "$KT"; done
    done
  done
  : > "$META/.migrated"; log "registry migrated from live bucket settings"; }
policy_apply() { # bucket -> (re)writes the bucket policy from the registry; no keys = no policy (owner/root only)
  b=$1; now=$(date +%s)
  rw=$(awk -F'\t' -v b="$b" -v n="$now" '$2==b && $3=="rw" && ($5==0 || $5>n) {printf "%s\"%s\"", s, $1; s=","}' "$KT")
  ro=$(awk -F'\t' -v b="$b" -v n="$now" '$2==b && $3=="ro" && ($5==0 || $5>n) {printf "%s\"%s\"", s, $1; s=","}' "$KT")
  if [ -z "$rw$ro" ]; then
    sig DELETE "$b" "" "policy=" "" >/dev/null 2>&1 && return 0
    [ "$(root_get "$b" "policy=" | head -1)" = 404 ]; return; fi
  all="$rw"; [ -n "$ro" ] && all="${all:+$all,}$ro"
  # bucket level (all keys): list + read the bucket's lock/versioning settings. Object level: rw = write/read/delete-MARKER,
  # ro = read only. Never: DeleteObjectVersion (0.5.8), PutObjectRetention, bucket config, policy, ACL, lock.
  j='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":['"$all"']},"Action":["s3:ListBucket","s3:ListBucketVersions","s3:GetBucketLocation","s3:GetBucketVersioning","s3:GetBucketObjectLockConfiguration"],"Resource":["arn:aws:s3:::'"$b"'"]}'
  [ -n "$rw" ] && j="$j"',{"Effect":"Allow","Principal":{"AWS":['"$rw"']},"Action":["s3:ListBucketMultipartUploads"],"Resource":["arn:aws:s3:::'"$b"'"]},{"Effect":"Allow","Principal":{"AWS":['"$rw"']},"Action":["s3:PutObject","s3:GetObject","s3:GetObjectVersion","s3:DeleteObject","s3:GetObjectRetention","s3:AbortMultipartUpload","s3:ListMultipartUploadParts"],"Resource":["arn:aws:s3:::'"$b"'/*"]}'
  [ -n "$ro" ] && j="$j"',{"Effect":"Allow","Principal":{"AWS":['"$ro"']},"Action":["s3:GetObject","s3:GetObjectVersion","s3:GetObjectRetention"],"Resource":["arn:aws:s3:::'"$b"'/*"]}'
  printf '%s]}' "$j" | sig PUT "$b" "" "policy=" - >/dev/null; }
key_id_arg() { K=$(printf '%s' "$1" | tr a-z A-Z); case "$K" in S3G*) ;; *) deny "bad key id";; esac
  [ ${#K} = 19 ] && [ -z "$(printf '%s' "${K#S3G}" | tr -d 0-9A-F)" ] || deny "bad key id"; }
# True only when the S3 engine confirms the key is gone (an unreadable user list is not "gone").
kdel_user() { local u; admin delete-user --access "$1" >/dev/null 2>&1; u=$(admin list-users 2>/dev/null) && [ -n "$u" ] || return 1
  ! printf '%s\n' "$u" | awk 'NR>2 {print $1}' | grep -qx "$1"; }
ev() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$EVF"; log "$*"; }
# The bucket's COMPLIANCE lock days as the S3 engine has them; nothing when unreadable or not set.
live_lock_days() { root_get "$1" "object-lock=" | tr -d '\n' | grep '<Mode>COMPLIANCE</Mode>' | sed -n 's:.*<Days>\([0-9]*\)</Days>.*:\1:p'; }
# Keys whose time is over: the user first, then its line in the bucket rules. A key that can't be removed now stays registered.
expire_keys() { local n k b; n=$(date +%s)
  for k in $(awk -F'\t' -v n="$n" '$5!=0 && $5<=n {print $1}' "$KT"); do
    b=$(awk -F'\t' -v k="$k" '$1==k {print $2}' "$KT")
    kdel_user "$k" || { ev "key $k expired but could not be removed yet (retried next run)"; continue; }
    grep -v "^$k$TAB" "$KT" | tsv_put "$KT"; policy_apply "$b" || true
    ev "key $k expired and was removed (bucket $b)"; done; }
# Lifecycle protection: a compromised manager must not be able to shorten how long replaced versions
# survive. Allowed values: 0 (keep forever) or >= the bucket's lock days. A change that LOWERS protection (forever -> N, or
# N -> smaller) only takes effect after lock_days days (stored as pending + recorded in the NAS events); raising is immediate.
prot() { [ "$1" = 0 ] && echo 999999 || echo "$1"; }
lc_ok() { [ "$1" = 0 ] || [ "$1" -ge "$2" ] || deny "lifecycle must be 0 (keep forever) or at least the lock period ($2 days)"; }
lc_promote() { # apply pending lifecycle changes whose waiting period is over
  n=$(date +%s); awk -F'\t' -v OFS='\t' -v n="$n" '$5!="" && $6!="" && $6<=n {$3=$5; $5=""; $6=""} {print}' "$BT" | tsv_put "$BT"; }
# lifecycle (Backblaze-style "keep old versions N days"): remove NONCURRENT versions that have been noncurrent for more
# than N days, and lone delete markers older than N days. Locked versions are refused by the S3 engine itself (counted).
uenc() { /bin/bash "$SELF_DIR/s3sig.sh" enc "$1"; }
# awk: undoes the XML escapes of a key ("&amp;" last, so an escaped escape stays what it was)
AWKX='function unx(s){ gsub(/&lt;/,"<",s); gsub(/&gt;/,">",s); gsub(/&(quot|#34);/,"\"",s); gsub(/&(apos|#39);/,"\047",s); gsub(/&amp;/,"\\&",s); return s }
'
# every version and delete marker of a bucket -> file $2: V|M, key, version id, LastModified, IsLatest. Fails on anything but a full listing,
# also when it is not done at time $3.
list_versions() { local b=$1 L=$2 e=${3:-} km='' vm='' pages=0 q r x
  : > "$L"
  while :; do
    q="max-keys=1000&versions="; [ -n "$km" ] && q="key-marker=$(uenc "$km")&max-keys=1000&version-id-marker=$vm&versions="
    r=$(sig GET "$b" "" "$q" "" 2>/dev/null) || { echo "list-failed"; return 1; }
    x=$(printf '%s\n' "$r" | sed 1d | tr -d '\n')
    printf '%s\n' "$x" | sed -e 's:<Version>:\nV :g' -e 's:<DeleteMarker>:\nM :g' | awk "$AWKX"'
      function tag(s, n,  i, j) { i=index(s, "<" n ">"); if (!i) return ""; s=substr(s, i+length(n)+2); j=index(s, "</" n ">"); return j ? substr(s, 1, j-1) : "" }
      /^[VM] / { print substr($0,1,1) "\t" unx(tag($0,"Key")) "\t" tag($0,"VersionId") "\t" tag($0,"LastModified") "\t" tag($0,"IsLatest") }' >> "$L"
    [ -z "$e" ] || [ "$(date +%s)" -lt "$e" ] || { echo "listing-too-slow"; return 1; }
    pages=$((pages+1)); [ $pages -le 200 ] || { echo "partial-listing-skipped"; return 1; }   # never decide on half a listing
    case "$x" in *"<IsTruncated>true</IsTruncated>"*) ;; *"<IsTruncated>false</IsTruncated>"*) return 0;; *) echo "list-failed"; return 1;; esac
    km=$(printf '%s' "$x" | sed -n 's:.*<NextKeyMarker>\([^<]*\)</NextKeyMarker>.*:\1:p'); vm=$(printf '%s' "$x" | sed -n 's:.*<NextVersionIdMarker>\([^<]*\)</NextVersionIdMarker>.*:\1:p')
    # a truncated listing without a usable marker is never "complete":
    # skip the bucket (fail safe) instead of deciding on partial or repeated data
    case "$km" in '') echo "partial-listing-skipped"; return 1;; esac
    km=$(printf '%s\n' "$km" | awk "$AWKX"'{ print unx($0) }'); case "$vm" in *[!A-Za-z0-9._-]*) echo "partial-listing-skipped"; return 1;; esac
  done; }
sorted() { LC_ALL=C sort -u -t "$TAB" -k2,3 "$1" | LC_ALL=C sort -t "$TAB" -k2,2 -k4,4r; }   # by key, newest first
# awk helpers: ISO time -> seconds, seconds -> ISO time (busybox date may not know "-d @N")
AWKT='function ep(t,  y,m,d,H,M,S,era,yoe,doy,doe){ y=substr(t,1,4)+0; m=substr(t,6,2)+0; d=substr(t,9,2)+0; H=substr(t,12,2)+0; M=substr(t,15,2)+0; S=substr(t,18,2)+0
      y-=(m<=2); era=int((y>=0?y:y-399)/400); yoe=y-era*400; doy=int((153*(m+(m>2?-3:9))+2)/5)+d-1; doe=yoe*365+int(yoe/4)-int(yoe/100)+doy
      return (era*146097+doe-719468)*86400+H*3600+M*60+S }
    function iso(e,  z,r,era,doe,yoe,y,doy,mp,d,m){ z=int(e/86400); r=e-z*86400; z+=719468; era=int(z/146097); doe=z-era*146097
      yoe=int((doe-int(doe/1460)+int(doe/36524)-int(doe/146096))/365); y=yoe+era*400; doy=doe-(365*yoe+int(yoe/4)-int(yoe/100)); mp=int((5*doy+2)/153)
      d=doy-int((153*mp+2)/5)+1; m=mp+(mp<10?3:-9); y+=(m<=2)
      return sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, int(r/3600), int((r%3600)/60), r%60) }'
# 0.7, same idea as the Unraid helper: checks that every version has the lock of its bucket, and sets it when it is not there:
# LastModified + the bucket's lock days, add only, read back. Only versions written or replaced since the last scan are asked
# ($META/relock.tsv: bucket, up to when it is done), oldest first, 25 s per run; failed ones are asked first the next time.
# An entry without a version id is left alone.
relock_bucket() { # bucket seconds-for-the-checks (after the listing) -> "checked=N relocked=N failed=N left=N" or the reason
  local b=$1 end L="$SELF_DIR/.relock.$$" RT_="$META/relock.tsv" RF="$META/relock.failed" now days wm new ck=0 fx=0 fl=0 lf=0 was at ky vi un r
  [ -L "$RT_" ] || [ -L "$RF" ] && { echo "state-file-is-a-link"; return 1; }
  touch "$RT_" "$RF"; now=$(date +%s); days=$(live_lock_days "$b")
  [ -n "$days" ] || { [ "$(awk -F'\t' -v b="$b" '$1==b {print $2}' "$BT")" = 0 ] && { echo "no-lock"; return 0; }; echo "lock-setting-unreadable"; return 1; }
  wm=$(awk -F'\t' -v b="$b" '$1==b {print $2}' "$RT_"); wm=${wm:-0}; new=$((now-600)); [ "$wm" -le "$now" ] || wm=0   # the clock was wrong once: start again
  was=$(awk -F'\t' -v b="$b" '$1==b {n++} END {print n+0}' "$RF")
  r=$(list_versions "$b" "$L" $((now+60))) || { rm -f "$L"; echo "$r"; return 1; }
  sorted "$L" | awk -F'\t' -v now="$now" -v days="$days" -v wm="$wm" -v b="$b" -v rf="$RF" "$AWKT"'
    BEGIN { while ((getline l < rf) > 0) { split(l, f, "\t"); if (f[1]==b) bad[f[2] "\t" f[3]]=1 } }
    { t=ep($4); nxt=($2==pk) ? pt : 0; lone=($2!=pk && $5!="true"); pk=$2; pt=t
      if ($1=="M") next
      if ($3=="" || $3=="null" || t+days*86400 <= now) next
      w=(nxt>t) ? nxt : t; if (lone || bad[$2 "\t" $3]) w=0; else if (w < wm) next
      print w "\t" $2 "\t" $3 "\t" iso(t+days*86400) }' | LC_ALL=C sort -t "$TAB" -k1,1n > "$L.c"
  rm -f "$L"; : > "$L.f"; end=$(( $(date +%s) + $2 ))
  while IFS="$TAB" read -r at ky vi un <&3; do
    [ "$(date +%s)" -lt "$end" ] || { lf=$((lf+1)); [ $lf = 1 ] && [ "$at" -lt "$new" ] && new=$at; [ "$at" = 0 ] && printf '%s\t%s\t%s\n' "$b" "$ky" "$vi" >> "$L.f"; continue; }
    ck=$((ck+1)); r=$(sig GET "$b" "$ky" "retention=&versionId=$vi" "" 2>/dev/null)
    case "$r" in 200*"<Mode>"*) continue;; 404*NoSuchObjectLockConfiguration*)
        printf '<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>COMPLIANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>' "$un" \
          | sig PUT "$b" "$ky" "retention=&versionId=$vi" - >/dev/null 2>&1
        r=$(sig GET "$b" "$ky" "retention=&versionId=$vi" "" 2>/dev/null)
        case "$r" in 200*COMPLIANCE*"${un%Z}"*) fx=$((fx+1)); ev "relock: $b $ky $vi lock set until $un"; continue;; esac;; esac
    fl=$((fl+1)); printf '%s\t%s\t%s\n' "$b" "$ky" "$vi" >> "$L.f"
  done 3< "$L.c"
  [ "$new" -ge "$wm" ] || new=$wm
  { awk -F'\t' -v b="$b" '$1!=b' "$RT_"; printf '%s\t%s\n' "$b" "$new"; } | tsv_put "$RT_"
  { awk -F'\t' -v b="$b" '$1!=b' "$RF"; cat "$L.f"; } | tsv_put "$RF"
  rm -f "$L.c" "$L.f"
  [ $fl = "$was" ] || ev "relock: $b has $fl version(s) that could not be checked or locked (retried next run)"
  echo "checked=$ck relocked=$fx failed=$fl left=$lf"; }
purge_bucket() { # bucket days -> "ok=N locked=N bad=N" (or list-failed)
  b=$1; days=$2; L="$SELF_DIR/.purge.$$"
  [ "${days:-0}" -gt 0 ] 2>/dev/null || { echo "keep-forever-skipped"; return 0; }    # 0 = keep forever: never purge
  r=$(list_versions "$b" "$L") || { rm -f "$L"; echo "$r"; return 1; }
  # sort by key, then newest first (the engine's listing order is not relied on): a noncurrent entry became noncurrent
  # when its newer neighbour was written. Lone delete marker = the ONLY entry left for the key AND the latest one.
  # No version id = never deleted: such a request would hide the live object instead of removing an old version.
  cand=$(sorted "$L" | awk -F'\t' -v now="$(date +%s)" -v lim=$((days*86400)) "$AWKT"'
    { k[NR]=$2; t[NR]=$1; v[NR]=$3; lm[NR]=ep($4); la[NR]=$5; cnt[$2]++ }
    END { for (i=1;i<=NR;i++) { if (v[i]=="" || v[i]=="null") continue
                                if (i>1 && k[i-1]==k[i]) { if (la[i]!="true" && now-lm[i-1] > lim) print k[i] "\t" v[i] }
                                else if (t[i]=="M" && la[i]=="true" && cnt[k[i]]==1 && now-lm[i] > lim) print k[i] "\t" v[i] } }' | head -500)
  rm -f "$L"
  t0=$(date +%s)   # time budget: s3guard holds its one-verb-at-a-time lock, so status polls must not wait for long purges
  printf '%s\n' "$cand" | while IFS="$TAB" read -r ky vi; do [ -n "$ky" ] || continue
      [ $(( $(date +%s) - t0 )) -lt 60 ] || { echo deferred; continue; }
      [ -n "$vi" ] || continue; c=$(sig DELETE "$b" "$ky" "versionId=$vi" "" 2>/dev/null </dev/null | head -1)
      case "$c" in 2*) echo ok;; 403) echo locked;; *) echo bad;; esac; done | sort | uniq -c | awk '{printf "%s=%s ", $2, $1} END {if (NR==0) printf "nothing-to-purge"}'; }

# --- 3. the verbs. Each one checks its own arguments first; deny = bad request, fail = could not do it ---
case "$VERB" in
  ping)    need_arg_none; say "OK s3guard 0.7.0" ;;
  status)  need_arg_none   # one line, key=value; the manager's desired-state reconciler + UI read this
           if exists; then c=$(D container inspect -f 'state={{.State.Status}} exit_code={{.State.ExitCode}} oom_killed={{.State.OOMKilled}} started={{.State.StartedAt}} image={{.Config.Image}} restart_policy={{.HostConfig.RestartPolicy.Name}} mem_limit={{.HostConfig.Memory}} oom_kill_disabled={{.HostConfig.OomKillDisable}} privileged={{.HostConfig.Privileged}} user={{.Config.User}} readonly={{.HostConfig.ReadonlyRootfs}}' "$NAME")
           else c="state=absent"; fi
           if r=$(img_mount_ok data); then m="storage=mounted-verified"; elif [ "$(mnt_lines | wc -l)" = 0 ]; then m="storage=not-mounted"; else m="storage=MOUNT-UNEXPECTED"; fi
           st=$(img_fs_state "$IMG")
           mm=''; if running; then p=$(D inspect -f '{{.State.Pid}}' "$NAME"); id=$(D inspect -f '{{.Id}}' "$NAME"); cg=$(awk -F: '$2=="memory" {print $3}' /proc/$p/cgroup 2>/dev/null)
             case "$cg" in *"$id"*) mm=$(awk '$1=="total_rss" {r=$2} $1=="total_shmem" {s=$2} $1=="total_cache" {c=$2} END {printf "mem_rss_mb=%d mem_shmem_mb=%d mem_cache_mb=%d", r/1048576, s/1048576, c/1048576}' /sys/fs/cgroup/memory$cg/memory.stat 2>/dev/null)
               mm="$mm under_oom=$(awk '$1=="under_oom" {print $2}' /sys/fs/cgroup/memory$cg/memory.oom_control 2>/dev/null)";; esac; fi
           a=$(du -k "$IMG" 2>/dev/null | cut -f1); [ -n "$a" ] && [ "$a" -ge $((IMG_BYTES / 1024)) ] && al=yes || al=NO
           d=$(img_loopdev); dc=n/a; [ -n "$d" ] && dc=$( [ "$(cat /sys/block/${d#/dev/}/queue/discard_max_bytes 2>/dev/null)" = 0 ] && echo off || echo ON)
           fl=none; [ -f "$FAULTF" ] && fl=$(cut -c1-160 "$FAULTF" | tr ' ' '_')
           sd=no; [ "$(cat "$SELF_DIR/shutting-down" 2>/dev/null)" = "$(cat /proc/sys/kernel/random/boot_id)" ] && sd=yes
           mm="$mm $(cat "$SELF_DIR/relock.last" 2>/dev/null) shutdown_signal=$sd purge=$([ "$PURGE_ENABLED" = 1 ] && echo on || echo off)"   # a manager starts the daily clean-up only when it sees purge=
           say "$c $m fs_state=$(echo "${st#*|}" | tr ' ' '_') allocation_ok=$al discard=$dc $mm host_mem_available_mb=$(host_avail_mb) sentinel=$(sentinel_running && echo running || echo absent) sentinel_beat_age_s=$(b=$(cat "$SELF_DIR/sentinel.beat" 2>/dev/null); [ -n "$b" ] && echo $(( $(date +%s) - b )) || echo none) boot_under_oom=$(boot_uo) fault=$fl exposure=$(v=$(foreign_view) && echo "$v" | tr " " _ | cut -c1-200 || echo none) boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" ;;
  events)  need_arg_none; tail -50 "$EVF" 2>/dev/null | tr -d '\000'; true ;;
  clear-fault) need_arg_none   # owner reviewed the fault (via the manager UI): allow starts again; logged
           # the shutdown marker of THIS boot is never cleared here (a real shutdown must not be undone); a reboot clears it
           if [ -f "$FAULTF" ]; then printf '%s fault cleared by manager (was: %s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(cat "$FAULTF")" >> "$EVF"; rm -f "$FAULTF"; say "OK fault cleared"; else say "OK no fault"; fi ;;
  logs)    need_arg_none; exists || fail "no container"
           D logs --tail 200 "$NAME" 2>&1 | sed -E -e 's/([Ss]ecret|SECRET)[^ ]*/[redacted]/g' -e 's/[0-9A-Fa-f]{32,}/[redacted]/g' ;;
  capacity) need_arg_none
           img_capacity
           say "reserve_pct=$RESERVE_PCT"
           reserve_ok && say "volume_reserve_ok=yes" || say "volume_reserve_ok=NO"
           say "hard_cap=disk-image size_kb=$((IMG_BYTES / 1024))" ;;
  create)  need_arg_none; exists && fail "already exists"; create_container ;;
  recreate) need_arg_none   # keeps data; picks up a new IMAGE digest the owner put in s3guard.conf
           mount_or_deny
           D image inspect "$IMAGE" >/dev/null 2>&1 || D pull -q "$IMAGE" >/dev/null 2>&1 || fail "pinned image not available - container left as is"
           if exists; then D rm -f "$NAME" >/dev/null || fail "remove failed"; fi
           create_container ;;
  start)   need_arg_none; exists || fail "no container"; mount_or_deny; D start "$NAME" >/dev/null && say OK ;;
  stop)    need_arg_none; stop_and_unmount; say "OK stopped, image unmounted" ;;   # the manager records desired=stopped
  restart) need_arg_none; exists || fail "no container"
           if running; then D stop -t 60 "$NAME" >/dev/null || fail "docker stop failed"; fi
           mount_or_deny; D start "$NAME" >/dev/null && say OK ;;
  remove)  need_arg_none   # container only; the image (and the data in it) is never touched by s3guard
           if exists; then D rm -f "$NAME" >/dev/null || fail "remove failed"; fi
           r=$(img_unmount) || fail "container removed, but: $r"
           say "OK removed container, image unmounted; data kept in $IMG" ;;
  bucket-list) need_arg_none; running || fail "not running"; admin list-buckets | awk 'NR>2 {print $1}' ;;   # names only
  bucket-info) need_arg_none; running || fail "not running"; load_secrets; meta   # one line per bucket (manager Buckets page)
           now=$(date +%s)
           lc_promote
           while IFS="$TAB" read -r b ld lc cr pd pa; do [ -n "$b" ] || continue
             kb=$(du -sk "$MNT/data/objects/$b" "$MNT/data/versions/$b" 2>/dev/null | awk '{s+=$1} END {print s+0}')
             nk=$(awk -F'\t' -v b="$b" -v n="$now" '$2==b && ($5==0 || $5>n)' "$KT" | wc -l)
             r=$(sig GET "$b" "" "max-keys=1&versions=" "" 2>/dev/null) && case "$r" in *"<Version>"*|*"<DeleteMarker>"*) em=no;; *) em=yes;; esac || em=unknown
             say "bucket=$b lock_mode=COMPLIANCE lock_days=$ld lifecycle_days=$lc size_kb=$kb keys=$nk created=$cr pending_lifecycle_days=${pd:-none} pending_at=${pa:-0} empty=$em"
           done < "$BT" ;;
  bucket-create) max_args 3; bucket_name "$ARG"; num_arg "$ARG2" 1 3650 "lock days"; LC=${ARG3:-0}; num_arg "$LC" 0 3650 "lifecycle days"
           lc_ok "$LC" "$ARG2"; running || fail "not running"; load_secrets; meta
           [ "$(grep -c . "$BT")" -lt $MAX_BUCKETS ] || fail "bucket limit reached ($MAX_BUCKETS)"
           # bucket with object lock, OWNED BY THE NAS-ONLY ROOT ACCOUNT (an owner can always rewrite its own policy, so no
           # application key ever owns a bucket); default COMPLIANCE retention; NO key is created here (key-create does that)
           admin create-bucket --bucket "$ARG" --owner "$ROOT_ACCESS_KEY" --object-lock-enabled-for-bucket >/dev/null || fail "bucket create failed (name taken?)"
           printf '%s\t%s\t%s\t%s\n' "$ARG" "$ARG2" "$LC" "$(date +%s)" >> "$BT"
           printf '<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>%s</Days></DefaultRetention></Rule></ObjectLockConfiguration>' "$ARG2" \
             | sig PUT "$ARG" "" "object-lock=" - >/dev/null || fail "bucket created but setting the lock failed - it has no keys; fix before adding one"
           log "bucket-create $ARG lock=${ARG2}d lifecycle=${LC}d"
           say "OK bucket=$ARG lock_mode=COMPLIANCE lock_days=$ARG2 lifecycle_days=$LC" ;;
  bucket-lifecycle) max_args 2; bucket_name "$ARG"; num_arg "$ARG2" 0 3650 "lifecycle days"; running || fail "not running"; load_secrets; meta
           lc_promote; set -- $(awk -F'\t' -v b="$ARG" '$1==b {print $2, $3}' "$BT"); [ -n "${1:-}" ] || fail "no such bucket"
           LD=$1; CUR=$2; lc_ok "$ARG2" "$LD"
           if [ "$(prot "$ARG2")" -ge "$(prot "$CUR")" ]; then
             awk -F'\t' -v OFS='\t' -v b="$ARG" -v d="$ARG2" '$1==b {$3=d; $5=""; $6=""} {print}' "$BT" | tsv_put "$BT"
             log "bucket-lifecycle $ARG ${ARG2}d (immediate: protection not lowered)"; say "OK bucket=$ARG lifecycle_days=$ARG2 effective=now"
           else
             at=$(( $(date +%s) + LD*86400 ))
             awk -F'\t' -v OFS='\t' -v b="$ARG" -v d="$ARG2" -v a="$at" '$1==b {$5=d; $6=a} {print}' "$BT" | tsv_put "$BT"
             printf '%s lifecycle of %s will be LOWERED from %s to %s days on %s (requested via the manager)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ARG" "$( [ "$CUR" = 0 ] && echo forever || echo "$CUR")" "$ARG2" "$(date -u -d @$at +%Y-%m-%d 2>/dev/null || echo "+${LD}d")" >> "$EVF"
             log "bucket-lifecycle $ARG lower to ${ARG2}d pending until $at"; say "OK bucket=$ARG lifecycle_days=$CUR pending_lifecycle_days=$ARG2 effective_at=$at"
           fi ;;
  key-create) max_args 3; bucket_name "$ARG"; case "$ARG2" in rw|ro) ;; *) deny "access must be rw or ro";; esac
           EX=${ARG3:-0}; num_arg "$EX" 0 3650 "expiry days"; running || fail "not running"; load_secrets; meta
           grep -q "^$ARG$TAB" "$BT" || fail "no such bucket"
           [ "$(live_lock_days "$ARG")" = "$(awk -F'\t' -v b="$ARG" '$1==b {print $2}' "$BT")" ] || fail "the bucket's lock setting is missing or differs from the registry - no key created"
           [ "$(awk -F'\t' -v b="$ARG" '$2==b' "$KT" | wc -l)" -lt $MAX_KEYS_PER_BUCKET ] || fail "key limit for this bucket reached"
           AK="S3G$(rand 8 | tr a-f A-F)"; SK=$(rand 20); now=$(date +%s); exp=0; [ "$EX" -gt 0 ] && exp=$((now + EX*86400))
           printf '%s\n' "$SK" | D exec -i "$NAME" sh -c 'read -r S; ADMIN_ACCESS_KEY="$ROOT_ACCESS_KEY" ADMIN_SECRET_KEY="$ROOT_SECRET_KEY" exec /usr/local/bin/versitygw admin --er http://127.0.0.1:7071 create-user --access "$1" --secret "$S" --role user' x "$AK" >/dev/null || fail "create-user failed"
           printf '%s\t%s\t%s\t%s\t%s\n' "$AK" "$ARG" "$ARG2" "$now" "$exp" >> "$KT"
           policy_apply "$ARG" || { kdel_user "$AK" || fail "setting the bucket policy failed and the key could not be removed - delete it from the key list"
             grep -v "^$AK$TAB" "$KT" | tsv_put "$KT"; policy_apply "$ARG" || true; fail "setting the bucket policy failed - key removed again"; }
           log "key-create $AK bucket=$ARG access=$ARG2 expires=$exp"     # the secret is never logged or stored on the NAS
           # the secret goes back ONCE to the manager, which shows it once and never stores or logs it
           say "OK key_id=$AK secret=$SK bucket=$ARG access=$ARG2 expires=$exp endpoint=http://$BIND_IP:$S3_PORT"; SK= ;;
  key-list) need_arg_none; running || fail "not running"; load_secrets; meta; now=$(date +%s)
           while IFS="$TAB" read -r k b a c e; do [ -n "$k" ] || continue
             st=active; [ "$e" != 0 ] && [ "$e" -le "$now" ] && st=expired
             say "key_id=$k bucket=$b access=$a created=$c expires=$e state=$st"; done < "$KT"
           # users the S3 engine has but the registry does not know (should not happen) are listed too
           admin list-users | awk 'NR>2 && $2=="user" {print $1}' | while read -r k; do grep -q "^$k$TAB" "$KT" || say "key_id=$k bucket=unknown access=unknown created=0 expires=0 state=unregistered"; done ;;
  key-delete) max_args 1; key_id_arg "$ARG"; running || fail "not running"; load_secrets; meta
           b=$(awk -F'\t' -v k="$K" '$1==k {print $2}' "$KT")
           kdel_user "$K" || fail "delete-user failed - the key stays registered, retry"
           grep -v "^$K$TAB" "$KT" | tsv_put "$KT"
           if [ -n "$b" ]; then policy_apply "$b" || fail "key deleted, but rewriting the bucket policy failed"; fi
           log "key-delete $K bucket=${b:-unregistered}"; say "OK deleted key_id=$K" ;;
  housekeeping) max_args 1; case "$ARG" in ''|keys|self) ;; *) deny "housekeeping takes no argument, 'keys' or 'self'";; esac
           # keys = expired keys only (manager, hourly); self = expired keys + lock check (the sentinel, hourly, so neither needs the
           # manager); no argument = expired keys + clean-up of old versions (manager, daily; only when PURGE_ENABLED=1)
           running || { say "OK skipped (not running)"; exit 0; }; load_secrets; meta
           echo $$ > "$SELF_DIR/hk.pid"; trap 'rm -f "$SELF_DIR/hk.pid"' EXIT; rm -f "$SELF_DIR"/.relock.* "$SELF_DIR"/.purge.* "$META"/*.new.[0-9]*   # the sentinel may stop this job when memory runs out
           expire_keys
           [ "$ARG" = keys ] && { say "OK housekeeping keys"; exit 0; }
           if [ "$ARG" = self ]; then
             # 25 s per bucket, no new bucket after a minute; the next run goes on with the bucket after the last one
             t0=$(date +%s); fl=0; lf=0; sk=0; wt=0; last=$(cat "$SELF_DIR/relock.next" 2>/dev/null)
             for b in $(awk -F'\t' -v l="$last" 'f {print $1; next} {a[++n]=$1} $1==l {f=1} END {for (i=1;i<=n;i++) print a[i]}' "$BT"); do
               [ $(( $(date +%s) - t0 )) -lt 60 ] || { wt=$((wt+1)); continue; }
               r=$(relock_bucket "$b" 25); say "relock bucket=$b $r"; echo "$b" > "$SELF_DIR/relock.next"
               case "$r" in checked=*) x=${r##*failed=}; fl=$((fl+${x%% *})); lf=$((lf+${r##*left=}));; no-lock) ;; *) sk=$((sk+1)); ev "lock check: bucket $b skipped ($r)";; esac; done
             echo "lockcheck_at=$(date +%s) lockcheck_failed=$fl lockcheck_left=$lf lockcheck_waiting=$wt lockcheck_skipped=$sk" > "$SELF_DIR/relock.last"
             say "OK housekeeping self"; exit 0; fi
           [ "$PURGE_ENABLED" = 1 ] || { say "lifecycle purge-disabled (installed without PURGE_ENABLED=1)"; say "OK housekeeping"; exit 0; }
           lc_promote
           while IFS="$TAB" read -r b ld lc cr pd pa; do [ -n "$b" ] && [ "${lc:-0}" -gt 0 ] || continue
             r=$(purge_bucket "$b" "$lc"); say "lifecycle bucket=$b days=$lc $r"
             case "$r" in *ok=*) printf '%s lifecycle %s: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$b" "$r" >> "$EVF";; esac
           done < "$BT"
           say "OK housekeeping" ;;
  bucket-delete) max_args 1; bucket_name "$ARG"; running || fail "not running"; load_secrets; meta
           # only a bucket with NOTHING in it (no object version, no delete marker): deleting it can never remove data.
           # A bucket holding locked versions stays until the locks end and the lifecycle rule has purged them.
           awk -F'\t' -v b="$ARG" '$1==b {f=1} END {exit !f}' "$BT" || admin list-buckets | awk 'NR>2 {print $1}' | grep -qx "$ARG" || fail "no such bucket"
           gone=''; for step in look again; do   # again = after its keys are gone, so nothing written in between is lost
           r=$(sig GET "$ARG" "" "max-keys=1&versions=" "" 2>/dev/null) || fail "could not list the bucket - nothing deleted"
           case "$r" in *"<Version>"*|*"<DeleteMarker>"*) fail "bucket is not empty - only empty buckets can be deleted (locked data must expire first)$gone";; esac
           r=$(sig GET "$ARG" "" "uploads=" "" 2>/dev/null) || fail "could not check for unfinished uploads - nothing deleted"
           case "$r" in *"<Upload>"*) fail "bucket has unfinished uploads - try again later";; esac
           [ $step = look ] || break; gone='; something was written just now, its keys are already removed'
           # its keys go first (so no client can write in between), then the policy, then the bucket itself (root)
           awk -F'\t' -v b="$ARG" '$2==b {print $1}' "$KT" | while read -r k; do kdel_user "$k" </dev/null || exit 1; done || fail "could not delete a key of the bucket - the bucket stays, retry"
           awk -F'\t' -v b="$ARG" '$2!=b' "$KT" | tsv_put "$KT"
           sig DELETE "$ARG" "" "policy=" "" >/dev/null 2>&1 || true
           done
           c=$(sig DELETE "$ARG" "" "" "" 2>/dev/null | head -1)
           case "$c" in 2*) ;; *) fail "the S3 engine refused to delete the bucket (HTTP $c) - its keys were removed, the bucket stays";; esac
           awk -F'\t' -v b="$ARG" '$1!=b' "$BT" | tsv_put "$BT"
           printf '%s bucket %s deleted (it was empty)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ARG" >> "$EVF"
           log "bucket-delete $ARG (empty)"; say "OK deleted bucket=$ARG" ;;
  key-pending) need_arg_none   # legacy (<= 0.5.8) credential files waiting for s3guard-key.sh; names only
           for f in "$SELF_DIR"/pending/*.cred; do [ -f "$f" ] && basename "$f" .cred; done; true ;;
  *)       deny "unknown verb" ;;
esac

#!/bin/sh
# s3guard installer (0.7.0). Run ONCE as root on the NAS over the owner's own SSH login, from a copy of this folder:
#   [DRYRUN=1] [VOLUME=/path] [IMG_GB=50] sh install.sh <manager-public-key-file> <bind-ip> <versity-image@sha256:..> <alpine-image@sha256:..>
# the S3 data lives in ONE dedicated, thick-allocated disk image with its own ext4 filesystem; the image
# size is the hard cap (no user quotas). The image is mounted only by s3guard itself (host root, fixed paths), never by a
# container. Tools are chosen by HOST CAPABILITY DETECTION, not by assuming a particular NAS.
# What it does (refuses and changes nothing if any preflight check fails; DRYRUN=1 stops after preflight):
#   1. capability detection + preflight (read-only)
#   2. pulls the pinned Versity image (no data-volume change yet)
#   3. creates $VOLUME/s3guard (root 0700) with mnt/ (root 0000) and s3data.img (root 0600), thick-allocated with fallocate
#      (never by writing zeros), formats THIS NEW FILE ONLY as ext4, test-mounts it with full verification, creates
#      data/{objects,versions,iam} (uid RUN_UID, 0700) inside, unmounts and detaches it again
#   4. builds s3guard-boot:local (wrapper, image layer, signer, key tool, docker CLI copy, config, root S3 creds) and starts it;
#      it (re)installs the root-only runtime dir and the manager's restricted key at every boot
# The S3 service is NOT started by the installer. An existing image is NEVER formatted, recreated or deleted.
set -eu
umask 077
PUB=$1; BIND_IP=$2; VGW_IMAGE=$3; BASE_IMAGE=$4
VOLUME=${VOLUME:-/mnt/HD/HD_a2}      # platform default (WD My Cloud); any local ext4 volume path works
IMG_GB=${IMG_GB:-50}                 # the hard cap, configurable
RESERVE_PCT=${RESERVE_PCT:-10}       # free space that must remain on the volume AFTER the image is allocated
S3_MEM=${S3_MEM:-512m}               # S3 container memory limit (enough for a few backup jobs at the same time)
MEM_STOP_PCT=${MEM_STOP_PCT:-80}     # sentinel stops S3 cleanly when rss+shmem passes this % of the limit (never reach OOM)
HOST_RESERVE_MB=${HOST_RESERVE_MB:-1024}   # host memory that must stay available for NAS services when S3 starts
HOST_STOP_MB=${HOST_STOP_MB:-512}          # sentinel stops S3 if the NAS has less than this available on 2 checks (S3 running)
S3_PORT=${S3_PORT:-9000}            # port of the S3 endpoint
RUN_UID=${RUN_UID:-1500}
RETENTION_DAYS=${RETENTION_DAYS:-30}
PURGE_ENABLED=${PURGE_ENABLED:-0}    # 1 = the daily clean-up of old versions may delete (off: nothing is ever cleaned up)
S3G_LOGIN=${S3G_LOGIN:-sshd}
S3G_SH=${S3G_SH:-/bin/sh}
RT=/usr/local/sbin/s3guard
STORE_DIR=$VOLUME/s3guard; IMG=$STORE_DIR/s3data.img; MNT=$STORE_DIR/mnt
HERE=$(cd "$(dirname "$0")" && pwd)
# Stops the install with a reason. Before section 3 nothing on the data volume has changed.
no() { echo "REFUSING: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
bb_has() { have busybox && busybox --list 2>/dev/null | grep -qx "$1"; }

# ---------- 1a. host capability detection (read-only) ----------
[ "$(id -u)" = 0 ] || no "run as root"
grep -qw ext4 /proc/filesystems || no "kernel has no ext4 support"
[ -e /dev/loop-control ] || [ -b /dev/loop0 ] || no "no loop device support (/dev/loop-control, /dev/loop0)"
# tools are recorded as ABSOLUTE commands: the wrapper and the sentinel may run under a different shell than this installer
# (busybox ash treats applets as builtins; dash/bash do not)
abs() { local p; p=$(command -v "$1" 2>/dev/null); case "$p" in /*) readlink -f "$p" 2>/dev/null | grep -q busybox && echo "$(command -v busybox) $1" || echo "$p";; *) bb_has "$1" && echo "$(command -v busybox) $1";; esac; }
LOSETUP=$(abs losetup); [ -n "$LOSETUP" ] || no "no losetup"
case "$($LOSETUP -f 2>/dev/null)" in /dev/loop[0-9]*) ;; *) no "no free loop device ($LOSETUP -f)";; esac
FALLOC=$(abs fallocate); [ -n "$FALLOC" ] || no "no fallocate: refusing to thick-allocate by writing zeros"
MKFS=''; for c in mke2fs mkfs.ext4; do p=$(command -v $c 2>/dev/null); case "$p" in /*) $p -V 2>&1 | grep -q '^mke2fs [0-9]' && { MKFS=$p; break; };; esac; done
[ -n "$MKFS" ] || no "no e2fsprogs mke2fs (busybox mke2fs cannot make ext4)"
E2STATE=''; for c in dumpe2fs:-h tune2fs:-l; do p=$(command -v ${c%%:*} 2>/dev/null); case "$p" in /*) E2STATE="$p ${c#*:}"; break;; esac; done
[ -n "$E2STATE" ] || no "no dumpe2fs/tune2fs to read filesystem state"
have mount && have umount && have du && have df || no "mount/umount/du/df missing"
echo "capabilities: arch=$(uname -m) kernel=$(uname -r) losetup='$LOSETUP' fallocate='$FALLOC' mkfs='$MKFS' fs-state='$E2STATE' e2fsck=$(have e2fsck && echo yes || echo no) resize2fs=$(have resize2fs && echo yes || echo no)"

# ---------- 1b. preflight (read-only) ----------
grep -qE '^ssh-ed25519 [A-Za-z0-9+/=]+( .*)?$' "$PUB" || no "need one ssh-ed25519 public key"
case "$VGW_IMAGE" in *@sha256:*) ;; *) no "versity image must be pinned by digest";; esac
case "$BASE_IMAGE" in *@sha256:*) ;; *) no "base image must be pinned by digest";; esac
printf '%s\n' "$BIND_IP" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || no "the address must be the NAS's IPv4 address, not a name"
case "$RETENTION_DAYS" in ''|*[!0-9]*) no "RETENTION_DAYS must be a number";; esac
case "$PURGE_ENABLED" in 0|1) ;; *) no "PURGE_ENABLED must be 0 or 1";; esac
case "$S3_PORT" in ''|0*|*[!0-9]*) no "S3_PORT must be a port number";; esac
case "$IMG_GB" in ''|0|*[!0-9]*) no "IMG_GB must be a positive number";; esac
case "$RESERVE_PCT" in ''|*[!0-9]*) no "RESERVE_PCT must be a number";; esac
IMG_BYTES=$((IMG_GB * 1024 * 1024 * 1024))
[ -d "$VOLUME" ] && [ ! -L "$VOLUME" ] || no "volume $VOLUME missing or a symlink"
grep -q "^[^:]*:[^:]*:$RUN_UID:" /etc/passwd && no "uid $RUN_UID already in /etc/passwd"
grep -q "^[^:]*:[^:]*:$RUN_UID:" /etc/group && no "gid $RUN_UID already in /etc/group"
LOGIN_HOME=$(awk -F: -v u="$S3G_LOGIN" '$1==u {print $6}' /etc/passwd)
[ -n "$LOGIN_HOME" ] && [ -d "$LOGIN_HOME" ] || no "login account $S3G_LOGIN / home not found"
# the boot container runs as root WITHOUT capabilities: the home dir, .ssh and authorized_keys must be root-owned real files/dirs
for p in "$LOGIN_HOME" "$LOGIN_HOME/.ssh" "$LOGIN_HOME/.ssh/authorized_keys"; do
  [ -L "$p" ] && no "$p is a symlink"
  [ -e "$p" ] && { set -- $(ls -ldn "$p"); [ "$3" = 0 ] || no "$p not owned by root"; echo "login path ok: $1 $p"; }
done
echo "login account: $S3G_LOGIN  home: $LOGIN_HOME"
netstat -tln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$S3_PORT\$" && no "port $S3_PORT already in use (choose another: S3_PORT=...)"
{ [ -e "$VOLUME/s3data" ] || [ -L "$VOLUME/s3data" ]; } && no "old-layout $VOLUME/s3data exists (pre-0.4 leftover) - clean it up first"
if [ "${ADOPT_IMAGE:-0}" = 1 ]; then
  # ADOPT (reviewed path, e.g. reinstall after a rollback that KEPT the image, or a restored image): use the existing image
  # as it is - it is never formatted, recreated or shrunk. Its real size replaces IMG_GB.
  [ -d "$STORE_DIR" ] && [ ! -L "$STORE_DIR" ] || no "ADOPT: $STORE_DIR missing or a symlink"
  set -- $(ls -ldn "$STORE_DIR"); [ "$1" = drwx------ ] && [ "$3" = 0 ] || no "ADOPT: $STORE_DIR owner/mode wrong ($1 uid $3)"
  [ "$(ls -A "$STORE_DIR" | grep -vxE 'events|fault' | tr '\n' ' ')" = "mnt s3data.img " ] || no "ADOPT: $STORE_DIR holds other entries: $(ls -A "$STORE_DIR" | tr '\n' ' ')"
  [ -f "$IMG" ] && [ ! -L "$IMG" ] || no "ADOPT: image missing or not a regular file"
  set -- $(ls -ln "$IMG"); [ "$1" = -rw------- ] && [ "$3" = 0 ] || no "ADOPT: image owner/mode wrong"; IMG_BYTES=$5
  [ -d "$MNT" ] && [ ! -L "$MNT" ] && [ -z "$(ls -A "$MNT")" ] || no "ADOPT: mount point missing, a symlink or not empty"
  [ "$($E2STATE "$IMG" 2>/dev/null | awk -F: '/^Filesystem volume name/ {s=$2; gsub(/[ \t]/,"",s); print s}')" = s3guard-data ] || no "ADOPT: filesystem label is not s3guard-data"
  $E2STATE "$IMG" 2>/dev/null | grep -qi '^Filesystem state:.*error' && no "ADOPT: filesystem has recorded errors - reviewed recovery first (README)"
  echo "adopt: existing image $IMG ($((IMG_BYTES / 1024)) KB) - will be verified, never formatted"
else
  { [ -e "$STORE_DIR" ] || [ -L "$STORE_DIR" ]; } && no "$STORE_DIR already exists - an existing image is never formatted or recreated; use the reviewed ADOPT_IMAGE=1 path"
fi
awk -v m="$MNT" '$2==m {f=1} END {exit !f}' /proc/mounts && no "something is mounted at $MNT"
set -- $(df -Pk "$VOLUME" | awk 'NR==2 {print $2, $4}'); VOL_KB=$1; FREE_KB=$2
if [ "${ADOPT_IMAGE:-0}" = 1 ]; then NEED_KB=$((VOL_KB / 100 * RESERVE_PCT)); else NEED_KB=$((IMG_BYTES / 1024 + VOL_KB / 100 * RESERVE_PCT)); fi
[ "$FREE_KB" -ge "$NEED_KB" ] || no "not enough free space: $FREE_KB KB free, need $NEED_KB KB (image + ${RESERVE_PCT}% reserve)"
echo "space: volume free ${FREE_KB} KB; image $((IMG_BYTES / 1024)) KB; after allocation $((FREE_KB - IMG_BYTES / 1024)) KB free (reserve ${RESERVE_PCT}% = $((VOL_KB / 100 * RESERVE_PCT)) KB)"
DOCKER_SRC=$(readlink -f "$(command -v docker)")
[ -x "$DOCKER_SRC" ] || no "docker CLI not found"
docker container inspect s3guard-boot >/dev/null 2>&1 && no "container s3guard-boot already exists"
docker container inspect s3guard-s3   >/dev/null 2>&1 && no "container s3guard-s3 already exists"
echo "docker CLI found: $DOCKER_SRC"
echo "  sha256 fingerprint (for noticing later changes ONLY - NOT a trust check: on WD this path is under the world-writable"
echo "  Nas_Prog tree, so run nas-check.sh first): $(openssl dgst -sha256 "$DOCKER_SRC" | sed 's/^.* //')"
echo "preflight OK"
[ "${DRYRUN:-0}" = 1 ] && { echo "DRYRUN=1: stopping after preflight - nothing was changed"; exit 0; }

# ---------- 2. Versity image (network; no data-volume change yet) ----------
docker image inspect "$VGW_IMAGE" >/dev/null 2>&1 || docker pull -q "$VGW_IMAGE" >/dev/null || no "cannot pull $VGW_IMAGE"
echo "versity image present"

# ---------- 3. dedicated disk image (first changes on the data volume) ----------
. "$HERE/s3img.inc.sh"
if [ "${ADOPT_IMAGE:-0}" = 1 ]; then
  echo "STEP: adopting $IMG"
  a=$(du -k "$IMG" | cut -f1)
  if [ "$a" -lt $((IMG_BYTES / 1024)) ]; then $FALLOC -l "$IMG_BYTES" "$IMG" || no "re-reserving the image failed"; echo "space reservation restored ($a KB -> $(du -k "$IMG" | cut -f1) KB)"; fi
  IMG_INO=$(ls -di "$IMG" | awk '{print $1}'); STORE_INO=$(ls -di "$STORE_DIR" | awk '{print $1}')
  FS_UUID=$(img_fs_state "$IMG" | cut -d'|' -f1); [ -n "$FS_UUID" ] || no "could not read the filesystem UUID"
  r=$(img_mount fs) || no "adopt test mount: $r"
  if [ "$(ls -A "$MNT" | tr '\n' ' ')" = "lost+found " ]; then   # formatted earlier, data folders never created
    mkdir -p "$MNT/data/objects" "$MNT/data/versions" "$MNT/data/iam"
    chown -h "$RUN_UID:$RUN_UID" "$MNT/data" "$MNT/data/objects" "$MNT/data/versions" "$MNT/data/iam"
    chmod 0700 "$MNT/data" "$MNT/data/objects" "$MNT/data/versions" "$MNT/data/iam"
  fi
  r=$(img_mount_ok data) || { img_unmount >/dev/null; no "adopt verification: $r"; }
  echo "adopted + verified: $(df -Pk "$MNT" | awk 'NR==2 {print $2" KB filesystem, "$3" KB used"}'), uuid $FS_UUID"
  r=$(img_unmount) || no "unmount after adopt test: $r"
  echo "image unmounted and detached (S3 service not started)"
else
echo "STEP: creating $IMG (if anything fails from here, run the rollback; the image is never deleted automatically)"
mkdir "$STORE_DIR"; chmod 0700 "$STORE_DIR"
mkdir "$MNT"; chmod 0000 "$MNT"
$FALLOC -l "$IMG_BYTES" "$IMG" || no "fallocate failed"
chmod 0600 "$IMG"
A_KB=$(du -k "$IMG" | cut -f1)
[ "$A_KB" -ge $((IMG_BYTES / 1024)) ] || no "image not fully allocated ($A_KB KB) - stopping"
echo "image allocated: $A_KB KB on disk (thick)"
# formatting is allowed ONLY here: on the file this run just created (inode recorded right now)
NEW_INO=$(ls -di "$IMG" | awk '{print $1}')
# -E nodiscard: mke2fs would otherwise punch holes into the file and undo the thick allocation.
# lazy_itable_init=0,lazy_journal_init=0: initialise everything now; ext4's background lazy init would later zero inode
# tables through the loop device, which punches holes into the image (both found in VM rehearsal).
# (no -O mmp: tried; an inconsistent MMP block makes the image unmountable -> manual repair; concurrency is
#  handled by the s3guard flock, which the rollback also takes)
$MKFS -t ext4 -F -q -L s3guard-data -m 0 -i 65536 -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 "$IMG" || no "mkfs failed"
A_KB=$(du -k "$IMG" | cut -f1)
[ "$A_KB" -ge $((IMG_BYTES / 1024)) ] || no "image lost its allocation during format ($A_KB KB) - stopping"
[ "$(ls -di "$IMG" | awk '{print $1}')" = "$NEW_INO" ] || no "image inode changed during format"
IMG_INO=$NEW_INO
STORE_INO=$(ls -di "$STORE_DIR" | awk '{print $1}')
FS_UUID=$(img_fs_state "$IMG" | cut -d'|' -f1)
[ -n "$FS_UUID" ] || no "could not read the new filesystem UUID"
echo "filesystem: ext4 label s3guard-data uuid $FS_UUID state '$(img_fs_state "$IMG" | cut -d'|' -f2)'"
r=$(img_mount fs) || no "test mount: $r"
mkdir -p "$MNT/data/objects" "$MNT/data/versions" "$MNT/data/iam"
chown -h "$RUN_UID:$RUN_UID" "$MNT/data" "$MNT/data/objects" "$MNT/data/versions" "$MNT/data/iam"
chmod 0700 "$MNT/data" "$MNT/data/objects" "$MNT/data/versions" "$MNT/data/iam"
r=$(img_mount_ok data) || { img_unmount >/dev/null; no "verification after creating data folders: $r"; }
echo "test mount verified: $(df -Pk "$MNT" | awk 'NR==2 {print $2" KB filesystem, "$4" KB free"}')"
r=$(img_unmount) || no "unmount after test: $r"
echo "image unmounted and detached (S3 service not started)"
fi

# ---------- 4. boot image (built in RAM, then wiped) + boot container ----------
B=$(mktemp -d /tmp/s3g-build.XXXXXX)
wipe() { [ -f "$B/payload/root.env" ] && dd if=/dev/zero of="$B/payload/root.env" bs=128 count=1 conv=notrunc 2>/dev/null; rm -rf "$B"; }
trap 'wipe' EXIT
mkdir -p "$B/payload"
for f in s3guard.sh s3img.inc.sh s3sentinel.sh s3sig.sh s3guard-key.sh boot-entry.sh; do cp "$HERE/$f" "$B/payload/$f"; done
cp "$DOCKER_SRC" "$B/payload/docker"
head -1 "$PUB" | awk '{print $1" "$2" s3-container-manager"}' > "$B/payload/manager.pub"
printf 'S3G_SH="%s"\n' "$S3G_SH" > "$B/payload/boot.env"
printf 'ROOT_ACCESS_KEY=ROOT%s\nROOT_SECRET_KEY=%s\n' "$(openssl rand -hex 8)" "$(openssl rand -hex 24)" > "$B/payload/root.env"
cat > "$B/payload/s3guard.conf" <<EOF
# s3guard locked settings (baked into the root-only boot image; the manager can never change these)
DOCKER=$RT/docker
IMAGE=$VGW_IMAGE
NAME=s3guard-s3
VOLUME=$VOLUME
STORE_DIR=$STORE_DIR
IMG=$IMG
MNT=$MNT
IMG_BYTES=$IMG_BYTES
IMG_INO=$IMG_INO
STORE_INO=$STORE_INO
FS_UUID=$FS_UUID
LOSETUP="$LOSETUP"
E2STATE="$E2STATE"
FALLOC="$FALLOC"
RUN_UID=$RUN_UID
S3_PORT=$S3_PORT
BIND_IP=$BIND_IP
MEM=$S3_MEM
MEM_STOP_PCT=$MEM_STOP_PCT
HOST_RESERVE_MB=$HOST_RESERVE_MB
HOST_STOP_MB=$HOST_STOP_MB
CPUS=1.0
NPROC=256
RESERVE_PCT=$RESERVE_PCT
SECRETS=$RT/root.env   # guard:allow (a file path, not a secret)
RETENTION_DAYS=$RETENTION_DAYS
PURGE_ENABLED=$PURGE_ENABLED
EOF
printf 'FROM %s\nLABEL s3guard.base="%s" s3guard.vgw="%s" s3guard.version="0.7.0"\nCOPY payload/ /payload/\nENTRYPOINT ["/bin/sh","/payload/boot-entry.sh"]\n' "$BASE_IMAGE" "$BASE_IMAGE" "$VGW_IMAGE" > "$B/Dockerfile"
docker build -q -t s3guard-boot:local "$B" >/dev/null || no "image build failed"
wipe; trap - EXIT
echo "boot image built (build dir wiped)"
echo "STEP: starting s3guard-boot (if anything fails from here, run the rollback)"
# 128m: on a RAM root filesystem (PR4100) the ~40 MB the boot container writes there (docker CLI copy etc.) is charged to its
# memory limit; 32m was OOM-killed mid-copy on the PR4100 and reproduced on the VM.
# cgroup v1: OOM killer disabled for this container too (WD kernel 4.14 oopsed inside the OOM killer) - with ~37 MB of 128 MB
# used it should never be near the limit; if it ever were, it would block (visible in status) instead of oopsing the kernel.
BOOT_OOM=''; [ -e /sys/fs/cgroup/memory/memory.limit_in_bytes ] && BOOT_OOM=--oom-kill-disable
docker run -d --name s3guard-boot --label s3guard.managed=boot --restart always \
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 128m --memory-swap 128m $BOOT_OOM --cpus 0.1 --log-opt max-size=1m --log-opt max-file=2 \
  -v /usr/local/sbin:/host/sbin -v "$LOGIN_HOME":/host/login \
  s3guard-boot:local >/dev/null || no "boot container failed to start"
sleep 3
docker logs s3guard-boot 2>&1 | tail -1
[ -x "$RT/s3guard.sh" ] && grep -q ' s3-container-manager$' "$LOGIN_HOME/.ssh/authorized_keys" || no "boot container did not install runtime/key"
echo "installed. The manager can now run: ping / status / create (create mounts the verified image, then starts S3)."

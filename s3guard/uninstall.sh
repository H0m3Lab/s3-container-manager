#!/bin/sh
# s3guard uninstall / rollback (0.7.0). Run as root on the NAS over the owner's own SSH login.
#   sh uninstall.sh                         -> removes the manager key line, containers (S3 stopped first), s3guard images,
#                                              runtime dir; unmounts + detaches the disk image. The image (and data) is KEPT.
#   sh uninstall.sh --delete-empty-image    -> same, and ALSO deletes the disk image + its folder, but ONLY if it provably
#                                              never held S3 data: label s3guard-data (+ UUID if known), mounted READ-ONLY for
#                                              the check, data/{objects,versions,iam} empty, nothing else inside. Owner-invoked
#                                              only (an image is never deleted automatically).
#   sh uninstall.sh --remove-empty-data     -> legacy (pre-0.4 layout): also rmdir an EMPTY $VOLUME/s3data tree
#   sh uninstall.sh --check [options]       -> shows what would happen, changes nothing
# Never: docker prune, rmi -f, rm -r, formatting, quota changes. Old per-user quota entries are REPORTED only.
# Exit code 0 only if everything is verifiably as expected afterwards; any failed check is reported, never forced.
set -u
VOLUME=${VOLUME:-/mnt/HD/HD_a2}; RUN_UID=1500; RT=/usr/local/sbin/s3guard; LOGIN=${S3G_LOGIN:-sshd}
HERE=$(cd "$(dirname "$0")" && pwd)
CHECK=0; RMDATA=0; DELIMG=0
for a in "$@"; do case "$a" in --check) CHECK=1;; --remove-empty-data) RMDATA=1;; --delete-empty-image) DELIMG=1;; *) echo "unknown option $a"; exit 2;; esac; done
have() { command -v "$1" >/dev/null 2>&1; }
bb_has() { have busybox && busybox --list 2>/dev/null | grep -qx "$1"; }
# image facts: from the installed runtime config if present, else the fixed layout + capability detection
STORE_DIR=$VOLUME/s3guard; IMG=$STORE_DIR/s3data.img; MNT=$STORE_DIR/mnt; FS_UUID=''; IMG_INO=''
[ -f "$RT/s3guard.conf" ] && eval "$(grep -E '^(STORE_DIR|IMG|MNT|FS_UUID|IMG_INO|VOLUME|RUN_UID)=[A-Za-z0-9/._-]*$' "$RT/s3guard.conf")"
# the sentinel (0.5) guards the mounted image. Ask it FIRST to stop S3 + unmount cleanly and exit - before taking the lock,
# so even a sentinel that holds the lock (0.5.0 pre-fix behaviour, seen on the VM) cannot block the rollback.
if [ "$CHECK" = 0 ] && set -- $(cat "$RT/sentinel.pid" 2>/dev/null) && [ -n "${1:-}" ] && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q s3sentinel.sh; then
  kill -TERM "$1" 2>/dev/null; i=0; while [ -d "/proc/$1" ] && [ $i -lt 45 ]; do sleep 1; i=$((i+1)); done
  [ -d "/proc/$1" ] && echo "WARNING: sentinel did not exit within 45 s" || echo "sentinel stopped (it stopped S3 and unmounted the image)"
fi
# same lock as the wrapper: never act while an s3guard verb is running (flock if the host has it)
if [ "$CHECK" = 0 ] && [ -d "$RT" ]; then
  have flock || { echo "REFUSING: flock not available - cannot lock out running s3guard commands"; exit 1; }
  exec 9>"$RT/.lock"; flock -w 120 9 || { echo "busy: an s3guard command is running - try again"; exit 1; }
fi
if have losetup; then LOSETUP=losetup; elif bb_has losetup; then LOSETUP="busybox losetup"; else LOSETUP=false; fi
if have dumpe2fs; then E2STATE="dumpe2fs -h"; elif have tune2fs; then E2STATE="tune2fs -l"; else E2STATE=false; fi
. "$HERE/s3img.inc.sh"
DATA=$VOLUME/s3data
HOME_DIR=$(awk -F: -v u="$LOGIN" '$1==u {print $6}' /etc/passwd)
AK="$HOME_DIR/.ssh/authorized_keys"
VGW=$(sed -n 's/^IMAGE=//p' "$RT/s3guard.conf" 2>/dev/null)
[ -n "$VGW" ] || VGW=$(docker image inspect -f '{{index .Config.Labels "s3guard.vgw"}}' s3guard-boot:local 2>/dev/null)
[ -n "$VGW" ] || VGW=$(docker container inspect -f '{{.Config.Image}}' s3guard-s3 2>/dev/null)
# the settings of this install as they go on the install line of the next one (install.sh does not remember them)
[ -f "$RT/s3guard.conf" ] && echo "settings to use again: $(grep -E '^(S3_PORT|MEM|MEM_STOP_PCT|HOST_RESERVE_MB|HOST_STOP_MB|RESERVE_PCT|RETENTION_DAYS|PURGE_ENABLED|RUN_UID)=[A-Za-z0-9.]+$' "$RT/s3guard.conf" | sed 's/^MEM=/S3_MEM=/' | tr '\n' ' ')VOLUME=$VOLUME"
PORT=$(sed -n 's/^S3_PORT=//p' "$RT/s3guard.conf" 2>/dev/null); case "$PORT" in *[!0-9]*) PORT='';; esac   # empty = already removed, so there is no port to check
BASE=$(docker image inspect -f '{{index .Config.Labels "s3guard.base"}}' s3guard-boot:local 2>/dev/null)
kl() { n=$(grep -c ' s3-container-manager$' "$AK" 2>/dev/null); echo "${n:-0}"; }
in_use() { iid=$(docker image inspect -f '{{.Id}}' "$1" 2>/dev/null) || return 1
  for c in $(docker ps -aq); do [ "$(docker inspect -f '{{.Image}}' "$c" 2>/dev/null)" = "$iid" ] && return 0; done; return 1; }
# what is mounted at MNT, if anything: ours (loop backed by IMG) / foreign / none
mnt_kind() { local d; [ "$(mnt_lines | wc -l)" = 0 ] && { echo none; return; }
  d=$(mnt_lines | awk '{print $1; exit}'); case "$d" in /dev/loop[0-9]*) [ "$(cat /sys/block/${d#/dev/}/loop/backing_file 2>/dev/null)" = "$IMG" ] && { echo ours; return; };; esac; echo foreign; }
img_label() { $E2STATE "$1" 2>/dev/null | awk -F: '/^Filesystem volume name/ {s=$2; gsub(/[ \t]/,"",s); print s}'; }
# legacy empty tree (pre-0.4): 0 removable, 2 absent, 3 holds data (kept), 1 unexpected
data_empty_tree() {
  [ -L "$DATA" ] && { echo "$DATA is a symlink"; return 1; }
  [ -e "$DATA" ] || { echo "absent"; return 2; }
  [ -d "$DATA" ] || { echo "$DATA is not a directory"; return 1; }
  awk -v p="$DATA" '$2==p {f=1} END {exit !f}' /proc/mounts && { echo "$DATA is a mount point"; return 1; }
  [ "$(ls -A "$DATA" | tr '\n' ' ')" = "iam objects versions " ] || { echo "$DATA holds other entries"; return 3; }
  for p in "$DATA" "$DATA/iam" "$DATA/objects" "$DATA/versions"; do
    [ -L "$p" ] && { echo "$p is a symlink"; return 1; }
    set -- $(ls -ldn "$p"); [ "$3" = "$RUN_UID" ] || { echo "$p not owned by uid $RUN_UID"; return 1; }
    [ "$p" = "$DATA" ] && continue; [ -z "$(ls -A "$p")" ] || { echo "$p is NOT empty (holds data)"; return 3; }
  done; return 0; }
# image provably empty? mounts it READ-ONLY (noload: no journal replay, no writes) on a private temp dir. 0 = empty + ours
image_never_used() {
  local t dev st root r=0
  [ -d "$STORE_DIR" ] && [ ! -L "$STORE_DIR" ] || { echo "store dir missing or symlink"; return 1; }
  set -- $(ls -ldn "$STORE_DIR"); [ "$1" = drwx------ ] && [ "$3" = 0 ] || { echo "store dir owner/mode wrong"; return 1; }
  [ "$(ls -A "$STORE_DIR" | grep -vxE 'events|fault' | tr '\n' ' ')" = "mnt s3data.img " ] || { echo "store dir holds other entries: $(ls -A "$STORE_DIR" | tr '\n' ' ')"; return 1; }
  [ -f "$IMG" ] && [ ! -L "$IMG" ] || { echo "image missing or not a regular file"; return 1; }
  set -- $(ls -ln "$IMG"); [ "$1" = -rw------- ] && [ "$3" = 0 ] || { echo "image owner/mode wrong"; return 1; }
  [ -z "$IMG_INO" ] || [ "$(img_inode "$IMG")" = "$IMG_INO" ] || { echo "image inode differs from the installed one"; return 1; }
  [ "$(img_label "$IMG")" = s3guard-data ] || { echo "filesystem label is not s3guard-data"; return 1; }
  st=$(img_fs_state "$IMG"); [ -z "$FS_UUID" ] || [ "${st%%|*}" = "$FS_UUID" ] || { echo "filesystem UUID differs from the installed one"; return 1; }
  # only a CLEANLY unmounted filesystem can be judged read-only: after a power loss, data may exist only in the journal,
  # and the noload check below would not see it
  [ "${st#*|}" = clean ] || { echo "filesystem state is '${st#*|}', not clean - mount it once via s3guard start/stop, then retry"; return 1; }
  $E2STATE "$IMG" 2>/dev/null | grep -qi '^Filesystem features:.*needs_recovery' && { echo "journal needs recovery - mount it once via s3guard start/stop, then retry"; return 1; }
  [ "$(mnt_kind)" = none ] && [ -z "$(img_loopdev)" ] || { echo "image is still mounted or attached"; return 1; }
  [ -z "$(ls -A "$MNT" 2>/dev/null)" ] || { echo "mount point is not empty"; return 1; }
  t=$(mktemp -d /tmp/s3g-ro.XXXXXX) || { echo "mktemp failed"; return 1; }
  $LOSETUP -r -f "$IMG" 2>/dev/null || { rmdir "$t"; echo "read-only attach failed"; return 1; }   # one step: no find-then-attach race
  dev=$(img_loopdev)
  if [ "$(img_loopdev | wc -l)" != 1 ]; then for d in $dev; do $LOSETUP -d "$d" 2>/dev/null; done; rmdir "$t"; echo "image attached to [$dev], expected one device"; return 1; fi
  if mount -t ext4 -o ro,noload,nodev,nosuid,noexec "$dev" "$t" 2>/dev/null; then
    root=$(ls -A "$t" | tr '\n' ' ')
    if [ "$root" = "lost+found " ]; then :   # formatted, but the data folders were never created (install stopped early)
    elif [ "$root" != "data lost+found " ]; then echo "image root holds other entries: $root"; r=1
    elif [ "$(ls -A "$t/data" | tr '\n' ' ')" != "iam objects versions " ]; then echo "image data folder holds other entries"; r=1
    elif [ -n "$(ls -A "$t/data/objects")$(ls -A "$t/data/versions")$(ls -A "$t/data/iam")" ]; then echo "image HOLDS S3 DATA"; r=3; fi
    [ $r = 0 ] && [ -n "$(ls -A "$t/lost+found")" ] && { echo "lost+found is not empty"; r=1; }
    umount "$t" 2>/dev/null || { echo "read-only unmount failed"; r=1; }
  else echo "read-only mount failed"; r=1; fi
  $LOSETUP -d "$dev" 2>/dev/null; rmdir "$t" 2>/dev/null
  return $r
}
qrep() { have repquota || { echo "repquota not available"; return; }
  repquota -unv "$VOLUME" 2>/dev/null | awk -v u="#$RUN_UID" '$1==u {i=6; if ($i !~ /^[0-9]+$/) i++; print "limits " $4, $5, $(i+1), $(i+2) " used " $3 "KB/" $i " inodes"; f=1} END {if (!f) print "no entry"}'; }

if [ "$CHECK" = 1 ]; then
  echo "would remove: containers: $(docker ps -a --filter label=s3guard.managed --format '{{.Names}}' | tr '\n' ' ') (S3 stopped first)"
  for i in s3guard-boot:local ${VGW:-} ${BASE:-}; do
    docker image inspect "$i" >/dev/null 2>&1 || { echo "image $i: not present"; continue; }
    if in_use "$i"; then echo "image $i: in use by a non-s3guard container -> would be KEPT"; else echo "would remove: image $i"; fi
  done
  echo "would remove: $RT ($( [ -d "$RT" ] && echo present || echo absent)); manager key lines: $(kl)"
  echo "disk image: $IMG ($( [ -f "$IMG" ] && echo "present, $(du -k "$IMG" | cut -f1) KB allocated" || echo absent)); mount at $MNT: $(mnt_kind); loop devices: $(img_loopdev | tr '\n' ' ')"
  [ "$(mnt_kind)" = foreign ] && echo "  !! something OTHER than the s3guard image is mounted at $MNT - it would NOT be touched"
  if [ "$DELIMG" = 1 ]; then
    if [ "$(mnt_kind)" = none ] && [ -z "$(img_loopdev)" ]; then r=$(image_never_used); rc=$?
      case $rc in 0) echo "would DELETE: $IMG, rmdir $MNT, rmdir $STORE_DIR (image proven empty, read-only check)";; 3) echo "would KEEP the image: it holds S3 data";; *) echo "would KEEP the image: $r";; esac
    else echo "would check, after unmounting, whether the image is provably empty before deleting it"; fi
  else echo "would KEEP: the disk image and its folder"; fi
  if [ "$RMDATA" = 1 ]; then r=$(data_empty_tree); case $? in 0) echo "would rmdir: legacy $DATA tree (empty)";; 2) echo "legacy s3data: absent";; *) echo "would KEEP legacy $DATA: $r";; esac; fi
  echo "uid $RUN_UID quota (report only, never changed): $(qrep)"
  echo "not touched: docker prune never used; other images/containers; quotas; formatting"
  exit 0
fi
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
F=0; KEEP_IMG_INFO=''
# order: cut manager access first, then stop service, unmount, then clean up
if [ -f "$AK" ] && [ "$(kl)" != 0 ]; then grep -v ' s3-container-manager$' "$AK" > "$AK.new"; chmod 600 "$AK.new"; mv -f "$AK.new" "$AK"; echo "manager key line removed"; fi
# remove a container even if it is in a restart loop (PR4100: an OOM-looping boot container survived a plain "rm -f"):
# restart policy off first, stop, then remove; retried; Docker's own error is shown if it still fails
# memory cgroup (v1) of a container's main task: prints "<dir> <under_oom>" or nothing
ctr_memcg() { local p c id
  p=$(docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null); [ -n "$p" ] && [ "$p" != 0 ] || return 0
  id=$(docker inspect -f '{{.Id}}' "$1" 2>/dev/null)
  c=$(awk -F: '$2=="memory" {print $3}' "/proc/$p/cgroup" 2>/dev/null)
  # only a cgroup that belongs to THIS container (a stale PID can point at any host process - seen on the PR4100)
  case "$c" in *"$id"*) ;; *) return 0;; esac
  [ -n "$id" ] && [ -d "/sys/fs/cgroup/memory$c" ] || return 0
  echo "/sys/fs/cgroup/memory$c $(awk '$1=="under_oom" {print $2}' "/sys/fs/cgroup/memory$c/memory.oom_control" 2>/dev/null)"; }
rm_ctr() { local n=$1 t=$2 i e m
  docker container inspect "$n" >/dev/null 2>&1 || return 0
  for i in 1 2 3 4 5; do
    docker update --restart=no "$n" >/dev/null 2>&1
    # PR4100 (kernel 4.14, cgroup v1): a task blocked in a full memory cgroup cannot be killed ("did not receive an exit
    # event"). Raising the limit releases it so the kill can complete - no Docker restart, no reboot (proven on the VM).
    set -- $(ctr_memcg "$n")
    if [ "${2:-0}" = 1 ] || [ $i -ge 2 ]; then
      [ -n "${1:-}" ] && echo "  $n memory cgroup: under_oom=${2:-?} usage=$(cat "$1/memory.usage_in_bytes" 2>/dev/null) limit=$(cat "$1/memory.limit_in_bytes" 2>/dev/null) tasks: $(for p in $(cat "$1/tasks" 2>/dev/null); do awk '/^(Name|State):/ {printf "%s ", $2}' /proc/$p/status 2>/dev/null; done)"
      m=$(docker update --memory 512m --memory-swap 1g "$n" 2>&1) && echo "  raised the memory limit of $n to release a task stuck in memory-cgroup OOM" || echo "  memory raise failed: $m"
      sleep 3
    fi
    docker stop -t "$t" "$n" >/dev/null 2>&1
    e=$(docker rm -f "$n" 2>&1) && { echo "$n stopped + removed"; return 0; }
    docker container inspect "$n" >/dev/null 2>&1 || { echo "$n removed"; return 0; }
    sleep 3
  done
  echo "FAIL  could not remove container $n: $e"; return 1; }
# the sentinel (0.5) guards the mounted image: ask it to stop S3 + unmount cleanly (it exits afterwards), then continue
if set -- $(cat "$RT/sentinel.pid" 2>/dev/null) && [ -n "${1:-}" ] && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q s3sentinel.sh; then
  kill -TERM "$1" 2>/dev/null; i=0; while [ -d "/proc/$1" ] && [ $i -lt 40 ]; do sleep 1; i=$((i+1)); done
  [ -d "/proc/$1" ] && { echo "FAIL  sentinel did not exit"; F=$((F+1)); } || echo "sentinel stopped (S3 stopped, image unmounted by it)"
fi
rm_ctr s3guard-s3 30 || F=$((F+1))
rm_ctr s3guard-boot 5 || F=$((F+1))
# a boot task released from OOM may have re-written the key line before it died: sweep again now that it is gone
if [ -f "$AK" ] && [ "$(kl)" != 0 ]; then grep -v ' s3-container-manager$' "$AK" > "$AK.new"; chmod 600 "$AK.new"; mv -f "$AK.new" "$AK"; echo "manager key line removed (second sweep)"; fi
case "$(mnt_kind)" in
  ours) if r=$(img_unmount); then echo "disk image unmounted + detached"; else echo "FAIL  $r"; F=$((F+1)); fi;;
  foreign) echo "FAIL  something other than the s3guard image is mounted at $MNT - not touched"; F=$((F+1));;
  none) if [ -n "$(img_loopdev)" ]; then if r=$(img_unmount); then echo "stale loop device detached"; else echo "FAIL  $r"; F=$((F+1)); fi; fi;;
esac
for i in s3guard-boot:local ${VGW:-} ${BASE:-}; do
  docker image inspect "$i" >/dev/null 2>&1 || continue
  if in_use "$i"; then echo "KEPT image $i: in use by a container"; continue; fi
  docker rmi "$i" >/dev/null 2>&1 && echo "image $i removed" || echo "image $i could not be removed"
done
if [ -d "$RT" ]; then [ -f "$RT/root.env" ] && dd if=/dev/zero of="$RT/root.env" bs=128 count=1 conv=notrunc 2>/dev/null; rm -rf "$RT"; echo "runtime dir removed"; fi
if [ "$DELIMG" = 1 ] && { [ -e "$IMG" ] || [ -e "$STORE_DIR" ]; }; then
  r=$(image_never_used); rc=$?
  if [ $rc = 0 ]; then
    if rm -f "$IMG" "$STORE_DIR/events" "$STORE_DIR/fault" && rmdir "$MNT" && rmdir "$STORE_DIR"; then echo "EMPTY disk image deleted (owner-invoked; proven empty read-only)"; else echo "FAIL  deleting the empty image"; F=$((F+1)); fi
  elif [ $rc = 3 ]; then echo "KEPT $IMG: it holds S3 data (never deleted here)"; KEEP_IMG_INFO=data
  else echo "FAIL  KEPT $IMG: $r"; F=$((F+1)); fi
fi
if [ "$RMDATA" = 1 ]; then r=$(data_empty_tree); case $? in
  0) rmdir "$DATA/iam" && rmdir "$DATA/objects" && rmdir "$DATA/versions" && rmdir "$DATA" && echo "legacy empty $DATA tree removed (rmdir)";;
  2) ;; 3) echo "KEPT legacy $DATA: holds data";; *) echo "FAIL  legacy $DATA: $r"; F=$((F+1));; esac; fi
echo "uid $RUN_UID quota (report only; s3guard 0.4 uses no quotas): $(qrep)"
# ---- verify (exit nonzero otherwise) ----
# Runs one check and counts a failure. The checks are fixed text in this file, never input.
v() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; F=$((F+1)); fi; }
v "no s3guard containers"           '[ -z "$(docker ps -a --filter label=s3guard.managed -q)" ]'
v "no s3guard-boot image"           '! docker image inspect s3guard-boot:local >/dev/null 2>&1'
v "no Versity image (or in use by another container)" '[ -z "$VGW" ] || in_use "$VGW" || ! docker image inspect "$VGW" >/dev/null 2>&1'
v "runtime dir absent"              '[ ! -e "$RT" ]'
v "0 manager key lines"             '[ "$(kl)" = 0 ]'
v "S3 port closed"                  '[ -z "$PORT" ] || ! netstat -tln 2>/dev/null | awk "{print \$4}" | grep -qE "[:.]$PORT\$"'
v "disk image not mounted, no loop device attached" '[ "$(mnt_kind)" = none ] && [ -z "$(img_loopdev)" ]'
if [ "$DELIMG" = 1 ] && [ "$KEEP_IMG_INFO" != data ]; then v "disk image + folder absent" '[ ! -e "$STORE_DIR" ] && [ ! -L "$STORE_DIR" ]'
elif [ -e "$IMG" ]; then echo "INFO  disk image KEPT: $IMG ($(du -k "$IMG" | cut -f1) KB allocated); deleting it is up to you"; fi
[ "$F" -eq 0 ] && { echo "ROLLBACK VERIFIED"; exit 0; }
echo "ROLLBACK INCOMPLETE ($F checks failed)"; exit 1

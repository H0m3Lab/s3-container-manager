# s3guard disk-image layer - sourced by install.sh, uninstall.sh and s3guard.sh (runtime copy).
# shellcheck shell=sh
# the S3 data lives in ONE dedicated, thick-allocated image file with its own ext4 filesystem; the
# image size is the hard cap. The image is mounted ONLY by s3guard (host root, fixed paths) - never by a container.
# Rules: verify before mount and before every start; never format, recreate or delete an
# existing image; filesystem errors stop everything and need a reviewed recovery; safe unmount on stop.
# Needs from the caller (s3guard.conf): IMG MNT STORE_DIR IMG_BYTES IMG_INO STORE_INO FS_UUID RUN_UID LOSETUP E2STATE
# LOSETUP / E2STATE are the commands chosen by host capability detection at install (e.g. "losetup" or "busybox losetup";
# "dumpe2fs -h" or "tune2fs -l"); nothing here assumes a particular NAS.

# ge A B: true when A >= B, for sizes, bytes and dates. The [ of the PR4100 counts in 32 bits: above 2,147,483,647 its -ge/-lt/-gt are wrong,
# while $(( )) is right. Anything that is not a plain whole number is "no" (08 would end the shell).
ge() { case "$1$2" in *[!0-9]*) return 1;; esac; case "$1:$2" in :*|*:|0[0-9]*|*:0[0-9]*) return 1;; esac; [ $(($1 >= $2)) = 1 ]; }
# bounded command: tmo SECONDS cmd args...  (pure shell - the PR4100 busybox has NO timeout and NO setsid applet). The watchdog is detached from the caller's stdout so $(...) never waits for it.
tmo() { local s=$1 p w rc; shift
  "$@" & p=$!
  ( trap 'kill $z 2>/dev/null; exit 0' TERM; sleep "$s" & z=$!; wait $z; kill -9 $p 2>/dev/null ) >/dev/null 2>&1 </dev/null &
  w=$!; wait $p; rc=$?; kill $w 2>/dev/null; wait $w 2>/dev/null; return $rc; }
# Container exposure: prints why container $1 could reach the S3 image, raw disks or the host; empty = none.
# privileged; host PID namespace; dangerous added capabilities (any case, with/without CAP_); host block devices, raw-disk
# character devices (/dev/sg*, NVMe controllers, /dev/mem|kmem|port) or device directories; device-cgroup rules for block, all
# or raw-disk character devices; seccomp/apparmor/systempaths unconfined; bind mounts (Mounts AND HostConfig.Binds, symlinks
# resolved) of the image dir or any parent of it, or of any parent of: the Docker/containerd sockets, /var/lib/docker, /dev,
# /proc, /sys. A container that cannot be inspected counts as exposed (fail closed).
DANGER_CAPS=" ALL SYS_ADMIN SYS_RAWIO SYS_MODULE DAC_READ_SEARCH SYS_PTRACE BPF PERFMON MAC_ADMIN MAC_OVERRIDE SYS_BOOT "
SENSITIVE="/var/run/docker.sock /run/docker.sock /run/containerd /var/lib/docker /var/lib/containerd /dev /proc /sys"
ctr_exposure() { local o pr pid caps devs rules sec m r='' x y rp img
  o=$(tmo 20 "$DOCKER" inspect -f '{{.HostConfig.Privileged}}|{{.HostConfig.PidMode}}|{{range .HostConfig.CapAdd}}{{.}} {{end}}|{{range .HostConfig.Devices}}{{.PathOnHost}} {{end}}|{{range .HostConfig.DeviceCgroupRules}}{{.}},{{end}}|{{range .HostConfig.SecurityOpt}}{{.}} {{end}}' "$1" 2>/dev/null) || { echo "cannot-inspect"; return 0; }
  m=$(tmo 20 "$DOCKER" inspect -f '{{range .Mounts}}{{println .Source}}{{end}}{{range .HostConfig.Binds}}{{println .}}{{end}}' "$1" 2>/dev/null) || { echo "cannot-inspect"; return 0; }
  IFS='|' read -r pr pid caps devs rules sec <<EOF
$o
EOF
  set -f                                            # no file-name expansion of inspected values
  [ "$pr" = true ] && r="$r privileged"
  [ "$pid" = host ] && r="$r pid=host"
  for x in $(echo "$caps" | tr a-z A-Z); do x=${x#CAP_}; case "$DANGER_CAPS" in *" $x "*) r="$r cap=$x";; esac; done
  for x in $devs; do
    if [ -b "$x" ]; then r="$r block-device=$x"; elif [ -d "$x" ]; then r="$r device-dir=$x"
    else case "$x" in /dev/mem|/dev/kmem|/dev/port|/dev/sg*|/dev/nvme[0-9]|/dev/nvme[0-9][0-9]|/dev/bsg*|/dev/loop*|/dev/md*|/dev/dm-*|/dev/mapper/*) r="$r raw-device=$x";; esac; fi
  done
  for x in $(echo "$rules" | tr ' ,' '_ '); do r="$r device-rule=$x"; done   # ANY explicit device rule (MKNOD is a default cap)
  for x in $sec; do case "$x" in *seccomp*unconfined*|*apparmor*unconfined*|*systempaths*unconfined*) r="$r $x";; esac; done
  img=$(readlink -f "$STORE_DIR" 2>/dev/null || echo "$STORE_DIR")
  # Docker's REAL data root (on WD it lives on the data volume, e.g. Nas_Prog/docker_data - not /var/lib/docker)
  [ -n "${DROOT:-}" ] || DROOT=$(tmo 10 "$DOCKER" info -f '{{.DockerRootDir}}' 2>/dev/null)
  while IFS= read -r x; do
    case "$x" in /*) ;; *) continue;; esac          # named volumes / empty lines
    x=${x%%:*}; rp=$(readlink -f "$x" 2>/dev/null || echo "$x")
    # flagged when the mount is the path, ANY parent of it, or ANYTHING inside it (e.g. /proc/1/root, an image subdirectory)
    for y in "$STORE_DIR" "$img"; do case "$y/" in "${x%/}/"*|"${rp%/}/"*) r="$r sees-image($x)"; continue 2;; esac
      case "${x%/}/" in "$y/"*) r="$r sees-image($x)"; continue 2;; esac; case "${rp%/}/" in "$y/"*) r="$r sees-image($x)"; continue 2;; esac; done
    for y in $SENSITIVE ${DROOT:-}; do case "$y/" in "${x%/}/"*|"${rp%/}/"*) r="$r mounts($x)"; continue 2;; esac
      case "${x%/}/" in "$y/"*) r="$r mounts($x)"; continue 2;; esac; case "${rp%/}/" in "$y/"*) r="$r mounts($x)"; continue 2;; esac; done
  done <<EOF
$m
EOF
  set +f
  echo "${r# }"; }
img_inode()   { ls -di "$1" 2>/dev/null | awk '{print $1}'; }
# loop devices whose backing file is exactly our image (one per line)
img_loopdev() { for b in /sys/block/loop*; do [ -r "$b/loop/backing_file" ] || continue
                  [ "$(cat "$b/loop/backing_file" 2>/dev/null)" = "$IMG" ] && echo "/dev/${b##*/}"; done; }
mnt_lines()   { awk -v m="$MNT" '$2==m' /proc/mounts; }
# superblock facts of an image file or loop device: "<uuid>|<state>"
img_fs_state() { $E2STATE "$1" 2>/dev/null | awk -F: '/^Filesystem UUID/ {gsub(/[ \t]/,"",$2); u=$2}
                   /^Filesystem state/ {s=$2; sub(/^[ \t]+/,"",s)} END {print u "|" s}'; }

# the image file and its folder (read-only checks); prints the reason on failure
img_file_ok() {
  local a
  [ -d "$STORE_DIR" ] && [ ! -L "$STORE_DIR" ] || { echo "store dir $STORE_DIR missing or a symlink"; return 1; }
  set -- $(ls -ldn "$STORE_DIR"); [ "$1" = drwx------ ] && [ "$3" = 0 ] || { echo "store dir owner/mode wrong ($1 uid $3)"; return 1; }
  [ "$(img_inode "$STORE_DIR")" = "$STORE_INO" ] || { echo "store dir was replaced (inode changed)"; return 1; }
  [ -f "$IMG" ] && [ ! -L "$IMG" ] || { echo "image $IMG missing or not a regular file"; return 1; }
  set -- $(ls -ln "$IMG"); [ "$1" = -rw------- ] && [ "$3" = 0 ] || { echo "image owner/mode wrong ($1 uid $3)"; return 1; }
  [ "$5" = "$IMG_BYTES" ] || { echo "image size $5 bytes, expected $IMG_BYTES"; return 1; }
  [ "$(img_inode "$IMG")" = "$IMG_INO" ] || { echo "image file was replaced (inode changed)"; return 1; }
  a=$(tmo 20 du -k "$IMG" 2>/dev/null | cut -f1)
  [ -n "$a" ] && ge "$a" $((IMG_BYTES / 1024)) || { echo "image is not fully allocated on disk (${a:-?} KB of $((IMG_BYTES / 1024)) KB)"; return 1; }
  [ -d "$MNT" ] && [ ! -L "$MNT" ] || { echo "mount point $MNT missing or a symlink"; return 1; }
  return 0
}

# $1 = "data" (default) also checks the S3 data folders inside; "fs" checks the filesystem only (used by install)
img_mount_ok() {
  local mode=${1:-data} dev fst opt n st r d p
  [ "$(mnt_lines | wc -l)" = 1 ] || { echo "$MNT: expected exactly 1 mount, found $(mnt_lines | wc -l)"; return 1; }
  set -- $(mnt_lines | awk '{print $1, $3, $4}'); dev=$1; fst=$2; opt=",$3,"
  case "$dev" in /dev/loop[0-9]*) ;; *) echo "$MNT is mounted from $dev, not a loop device"; return 1;; esac
  [ "$fst" = ext4 ] || { echo "$MNT filesystem is $fst, not ext4"; return 1; }
  case "$opt" in *,rw,*) ;; *) echo "$MNT is not read-write (filesystem errors -> remounted read-only?)"; return 1;; esac
  for o in nodev nosuid noexec; do case "$opt" in *,$o,*) ;; *) echo "$MNT is mounted without $o"; return 1;; esac; done
  n=${dev#/dev/}
  [ "$(cat /sys/block/$n/loop/backing_file 2>/dev/null)" = "$IMG" ] || { echo "$dev is not backed by $IMG"; return 1; }
  [ "$(cat /sys/block/$n/loop/offset 2>/dev/null)" = 0 ] && [ "$(cat /sys/block/$n/loop/sizelimit 2>/dev/null)" = 0 ] || { echo "$dev has an offset/sizelimit"; return 1; }
  [ "$(img_loopdev | wc -l)" = 1 ] || { echo "image is attached to more than one loop device"; return 1; }
  st=$(img_fs_state "$dev"); [ "${st%%|*}" = "$FS_UUID" ] || { echo "filesystem UUID on $dev is ${st%%|*}, expected $FS_UUID"; return 1; }
  r=$(img_file_ok) || { echo "$r"; return 1; }
  [ "$mode" = fs ] && return 0
  for d in data data/objects data/versions data/iam; do
    p="$MNT/$d"; [ -d "$p" ] && [ ! -L "$p" ] || { echo "$p missing or a symlink"; return 1; }
    set -- $(ls -ldn "$p"); [ "$1" = drwx------ ] && [ "$3" = "$RUN_UID" ] || { echo "$p owner/mode wrong ($1 uid $3)"; return 1; }
  done
  return 0
}

# attach + mount; never formats or repairs; undoes its own attach on any failure. $1 = data|fs (passed to img_mount_ok)
img_mount() {
  local r st dev
  r=$(img_mount_ok "${1:-data}") && return 0
  [ "$(mnt_lines | wc -l)" = 0 ] || { echo "REFUSING: $MNT is already mounted but failed verification: $r"; return 1; }
  r=$(img_file_ok) || { echo "REFUSING: $r"; return 1; }
  # the bare mount point must be empty: anything there was written to the volume instead of the image
  [ -z "$(ls -A "$MNT" 2>/dev/null)" ] || { echo "REFUSING: the bare mount point $MNT is not empty (something wrote to the volume instead of the image) - needs review"; return 1; }
  [ -z "$(img_loopdev)" ] || { echo "REFUSING: image is attached to a loop device without being mounted at $MNT - needs review"; return 1; }
  st=$(img_fs_state "$IMG")
  [ "${st%%|*}" = "$FS_UUID" ] || { echo "REFUSING: filesystem UUID in the image is '${st%%|*}', expected $FS_UUID"; return 1; }
  case "${st#*|}" in
    *rror*) echo "REFUSING: FILESYSTEM ERRORS recorded in the image ('${st#*|}'). Nothing is repaired automatically - follow the reviewed recovery procedure."; return 1;;
    clean|"not clean") ;;   # "not clean" = journal replay pending after a power loss; ext4 replays it on mount
    *) echo "REFUSING: unknown filesystem state '${st#*|}'"; return 1;;
  esac
  # attach in ONE step ("losetup -f FILE": first free device), then find it by its backing file - no find-then-attach race
  $LOSETUP -f "$IMG" 2>/dev/null || { echo "REFUSING: could not attach the image to a free loop device"; return 1; }
  dev=$(img_loopdev)
  if [ "$(img_loopdev | wc -l)" != 1 ]; then for d in $dev; do $LOSETUP -d "$d" 2>/dev/null; done; echo "REFUSING: image attached to [$dev] (expected exactly one loop device)"; return 1; fi
  # re-check right after attach: same file (inode), same device mapping
  if [ "$(cat /sys/block/${dev#/dev/}/loop/backing_file 2>/dev/null)" != "$IMG" ] || [ "$(img_inode "$IMG")" != "$IMG_INO" ]; then
    $LOSETUP -d "$dev" 2>/dev/null; echo "REFUSING: loop device does not point at the expected image"; return 1; fi
  if ! mount -t ext4 -o rw,nodev,nosuid,noexec,noatime,errors=remount-ro "$dev" "$MNT" 2>/dev/null; then
    $LOSETUP -d "$dev" 2>/dev/null; echo "REFUSING: mount failed (see kernel log); nothing repaired"; return 1; fi
  r=$(img_mount_ok "${1:-data}") || { umount "$MNT" 2>/dev/null; $LOSETUP -d "$dev" 2>/dev/null; echo "REFUSING: after mount: $r"; return 1; }
  return 0
}

# safe unmount: caller must have stopped the S3 container first
img_unmount() {
  local dev
  if [ "$(mnt_lines | wc -l)" != 0 ]; then
    sync
    umount "$MNT" 2>/dev/null || { echo "unmount of $MNT failed (still in use?)"; return 1; }
  fi
  for dev in $(img_loopdev); do $LOSETUP -d "$dev" 2>/dev/null || { echo "could not detach $dev"; return 1; }; done
  [ "$(mnt_lines | wc -l)" = 0 ] && [ -z "$(img_loopdev)" ] || { echo "image still mounted or attached"; return 1; }
  return 0
}

# capacity facts (read-only): inside the image + the underlying volume
img_capacity() {
  local st
  if img_mount_ok >/dev/null; then tmo 20 df -Pk "$MNT" | awk 'NR==2 {print "image_kb_total="$2" image_kb_used="$3" image_kb_free="$4; if ($2>0) print "cap_used_pct=" int(($3*100)/$2)}'
    tmo 20 df -Pi "$MNT" 2>/dev/null | awk 'NR==2 && $2>0 {print "inode_total="$2" inode_used="$3" inode_used_pct=" int(($3*100)/$2)}'   # many small objects/versions can run out of inodes first
  else echo "image_mounted=no"; fi
  echo "image_kb_allocated=$(tmo 20 du -k "$IMG" 2>/dev/null | cut -f1) image_kb_size=$((IMG_BYTES / 1024))"
  tmo 20 df -Pk "$VOLUME" | awk 'NR==2 {print "volume_kb_total="$2" volume_kb_free="$4; if ($2>0) print "volume_free_pct=" int(($4*100)/$2)}'
  st=$(img_fs_state "$IMG"); echo "fs_state=${st#*|}" | tr ' ' '_'
}

#!/bin/sh
# s3guard sentinel (0.7.0) - a small ROOT process that runs on the host ONLY while the S3 disk image is mounted.
# Started by the s3guard wrapper (start/create/restart/recreate); never by a container. No network, no arguments.
# It keeps these invariants without anyone having to remember them:
#   1. image mounted  <=>  S3 container running. If S3 stops for ANY reason (crash, memory handling, dockerd stopping containers
#      during a graceful NAS shutdown, a manual docker stop) the image is unmounted + detached within ~10 s.
#   2. Graceful shutdown/reboot: on TERM/INT/HUP (firmware shutdown; also sent by the uninstaller) it syncs, stops S3 (short
#      grace), unmounts and detaches the image so the data volume (md1) is not held busy, and sets a boot-scoped marker:
#      no s3guard start is accepted for the rest of this boot (a shutdown is never undone).
#   3. Memory safety (the WD 4.14 kernel oopsed inside its OOM killer): S3 runs with the kernel OOM killer DISABLED for its memory
#      cgroup. The sentinel stops S3 itself, long before the limit (MEM_STOP_PCT of non-reclaimable memory), when the NAS itself
#      runs low on memory (MemAvailable < HOST_STOP_MB on 2 ticks), or - if S3 is ever blocked at the limit (under_oom=1) -
#      kills it (killable wait; no extra memory needed) and only if that fails raises the limit a little, if the NAS can spare it.
#      Every one of these records a FAULT: automatic recovery is then refused until the owner reviews it.
#   4. Space guarantee: the image must stay fully allocated; punched holes are re-reserved with fallocate (data untouched).
#   5. Hourly (first ~30 s after a start): "housekeeping self" of the wrapper = expired keys + lock check. In the background, so the
#      shutdown check never waits for it.
# Every docker/du call is bounded by a timeout (a wedged dockerd must not freeze the guard or a shutdown). The sentinel writes
# a heartbeat each tick (status reports its age). Faults and events are kept on the data volume (survive reboots).
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
SELF_DIR=$(cd "$(dirname "$0")" && pwd -P)
. "$SELF_DIR/s3guard.conf"
. "$SELF_DIR/s3img.inc.sh"
EV="$STORE_DIR/events"; FAULT="$STORE_DIR/fault"; PIDF="$SELF_DIR/sentinel.pid"; BEAT="$SELF_DIR/sentinel.beat"
BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
# --- Small helpers ---
D() { tmo 20 "$DOCKER" "$@"; }   # tmo: s3img.inc.sh
# Adds a line to the event log and trims it.
ev() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$EV"; logger -t s3guard-sentinel "$*" 2>/dev/null
       n=$(wc -l < "$EV"); if [ "$n" -gt 400 ]; then tail -200 "$EV" > "$EV.new"; mv -f "$EV.new" "$EV"; fi; return 0; }
# Records why S3 was stopped. The first reason is kept; starts are refused until the owner clears it.
fault() { [ -f "$FAULT" ] || printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" > "$FAULT"; ev "FAULT: $*"; return 0; }
running() { [ "$(D container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = true ]; }
# three states: running / stopped (CONFIRMED by docker, incl. container absent) / unknown (docker timed out or not answering).
# "unknown" must never be treated as stopped - unmounting under a live S3 would be the result.
rstate() { local o rc; o=$(D container inspect -f '{{.State.Running}}' "$NAME" 2>&1); rc=$?
  if [ $rc = 0 ]; then [ "$o" = true ] && echo running || echo stopped; return 0; fi
  case "$o" in *"No such"*) echo stopped;; *) echo unknown;; esac; }
# when docker does not answer, decide from S3's OWN process (cached while docker answered): alive -> docker is merely hung,
# leave everything alone; gone -> S3 really stopped (e.g. the firmware stopped Docker first at shutdown) -> unmount.
S3PID=''
s3state() { local r; r=$(rstate)
  if [ "$r" = unknown ]; then
    if [ -n "$S3PID" ]; then
      if tr '\0' ' ' < "/proc/$S3PID/cmdline" 2>/dev/null | grep -q versitygw; then echo unknown-alive; else echo stopped; fi
    else
      # no PID cached (sentinel (re)started while docker was already unreachable): any versitygw process on the host = alive
      for d in /proc/[0-9]*; do tr '\0' ' ' < "$d/cmdline" 2>/dev/null | grep -q '^/usr/local/bin/versitygw ' && { echo unknown-alive; return 0; }; done
      echo stopped
    fi
  else echo "$r"; fi; }
# The same lock the wrapper uses, so the guard and a start or stop never act at the same moment.
lock() { exec 8>"$SELF_DIR/.lock"; flock -w "${1:-20}" 8; }
unlock() { flock -u 8 2>/dev/null; exec 8>&-; }
avail_mb() { awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo; }
# The memory folder of the S3 container; fails when it does not clearly belong to this container.
memcg() { local id p c; id=$(D inspect -f '{{.Id}}' "$NAME" 2>/dev/null); p=$(D inspect -f '{{.State.Pid}}' "$NAME" 2>/dev/null)
  [ -n "$id" ] && [ -n "$p" ] && [ "$p" != 0 ] || return 1
  c=$(awk -F: '$2=="memory" {print $3}' "/proc/$p/cgroup" 2>/dev/null); case "$c" in *"$id"*) ;; *) return 1;; esac
  [ -d "/sys/fs/cgroup/memory$c" ] && echo "/sys/fs/cgroup/memory$c"; }
# Ends a running clean-up or lock check (its pid is in hk.pid) with everything it started, so it can't keep the lock while S3 hangs.
# Safe at any moment: it only adds locks or removes one expired version at a time, and the next run goes on.
killtree() { local c; kill -STOP "$1" 2>/dev/null
  for c in $(cat /proc/[0-9]*/status 2>/dev/null | awk -v P="$1" '/^Pid:/ {p=$2} /^PPid:/ && $2==P {print p}'); do killtree "$c"; done; kill -9 "$1" 2>/dev/null; }
hk_stop() { local p; p=$(cat "$SELF_DIR/hk.pid" 2>/dev/null); case "$p" in ''|*[!0-9]*) return 0;; esac
  tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -qF "$SELF_DIR/s3guard.sh" && tr '\0' '\n' < "/proc/$p/environ" 2>/dev/null | grep -q '^SSH_ORIGINAL_COMMAND=housekeeping' && { killtree "$p"; ev "clean-up or lock check interrupted (${1:-memory})"; }; rm -f "$SELF_DIR/hk.pid"; }
# stop S3 because of memory. A task blocked at its limit is in a KILLABLE wait: SIGKILL needs no extra memory. Only if it has
# not exited after ~10 s is the limit raised by a SMALL step (128 MB), and only if the NAS can spare it.
memory_stop() { # $1 = reason
  D stop -t 5 "$NAME" >/dev/null 2>&1
  running && D kill -s KILL "$NAME" >/dev/null 2>&1
  i=0; while running && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done
  if running; then
    lim=$(D inspect -f '{{.HostConfig.Memory}}' "$NAME" 2>/dev/null)
    if [ -n "$lim" ] && [ "$(avail_mb)" -ge $((128 + ${HOST_RESERVE_MB:-1024})) ]; then
      n=$((lim + 134217728)); D update --memory "$n" --memory-swap "$n" "$NAME" >/dev/null 2>&1 && ev "raised S3's limit by 128 MB so the blocked task can exit"
      D kill -s KILL "$NAME" >/dev/null 2>&1
    else ev "S3 still blocked and the NAS cannot spare memory to release it - left blocked (it holds only its own limit)"; fi
  fi
  fault "$1"; }
# WD firmware stop helpers: shutdown.sh / do_reboot run kill_running_process, then
# umount_dev.sh, whose umount_sata does `fuser -mk` + umount (lazy fallback) + `mdadm -S`. Nothing sends this sentinel a signal
# and custom_shutdown.sh runs only AFTER the unmount. So the sentinel watches (read-only, every second) for any of these
# helpers and releases the image the moment one appears - long before WD reaches the volume unmount. WD itself is untouched.
# Only helpers that run SOLELY on shutdown/reboot (upssched-cmd runs on every UPS event; volume_stop.sh,
# kill_process.sh and safe_mode.sh may run outside a shutdown -> stopping S3 first is a runbook step for those).
STOP_COMMS='shutdown\.sh|do_reboot|do_poweroff|kill_running_pr|umount_dev\.sh'
STOP_CMDS='shutdown\.sh|do_reboot|do_poweroff|kill_running_process|umount_dev\.sh'
root_proc() { awk '/^Uid:/ {exit !($2==0)}' "$1/status" 2>/dev/null; }   # only root's processes count (no local DoS)
wd_stopping() { local f a
  # 1) a helper exec'd directly: its comm IS the helper name
  for f in $(grep -l -s -E "^(${STOP_COMMS})\$" /proc/[0-9]*/comm 2>/dev/null | grep -v "^/proc/$$/"); do
    root_proc "${f%/*}" && break; f=''
  done
  if [ -z "$f" ]; then
    # 2) a helper run as "sh /path/helper ..." : argv[0] is a shell and argv[1] the helper. A command line that merely
    #    MENTIONS a helper (grep, an editor, our own facts script) does not count.
    for f in $(grep -l -s -E "(${STOP_CMDS})" /proc/[0-9]*/cmdline 2>/dev/null); do
      root_proc "${f%/*}" || { f=''; continue; }
      a=$(tr '\0' '\n' < "$f" 2>/dev/null | head -2 | sed 's|.*/||' | tr '\n' ' ')
      case "$a" in "sh "*|"ash "*|"bash "*) set -- $a; echo "$2" | grep -qE "^(${STOP_CMDS})\$" && break;; esac
      f=''
    done
  fi
  [ -n "$f" ] || return 1
  WD_WHO=$(tr '\0' ' ' < "${f%/*}/cmdline" 2>/dev/null | cut -c1-80); [ -n "$WD_WHO" ] || WD_WHO=$(cat "${f%/*}/comm" 2>/dev/null)
  return 0; }
# stop S3 and release the image FAST: docker gets 3 s; if it does not answer (or the firmware already killed it) the Versity
# process is killed directly; then sync, unmount, detach. Sets the boot-scoped marker: no s3guard start until the reboot.
shutdown_now() {
  trap '' TERM INT HUP
  echo "$BOOT" > "$SELF_DIR/shutting-down"
  ev "${1:-shutdown signal received} - stopping S3 and releasing the image; starts refused until reboot"
  hk_stop shutdown
  lock 3 || true
  tmo 6 "$DOCKER" stop -t 3 "$NAME" >/dev/null 2>&1
  for d in /proc/[0-9]*; do tr '\0' ' ' < "$d/cmdline" 2>/dev/null | grep -q '^/usr/local/bin/versitygw ' && { kill -9 "${d#/proc/}" 2>/dev/null; ev "S3 process ${d#/proc/} killed directly (docker did not stop it in time)"; }; done
  tmo 10 sync
  i=0; while [ $i -lt 10 ]; do r=$(img_unmount) && { ev "image unmounted + detached (clean)"; break; }; sleep 1; i=$((i+1)); done
  [ $i -ge 10 ] && ev "could not unmount within 10 s: $r (journal replay will handle it at the next start)"
  rm -f "$PIDF" "$BEAT"; exit 0
}
# --- Main loop: look for a shutdown every second, check the rest about every 5 seconds ---
trap shutdown_now TERM INT HUP
echo "$$ $BOOT" > "$PIDF"
ev "sentinel started (pid $$)"
gone=0; low=0; unk=0; next=$(( $(date +%s) + 30 ))
while :; do
  i=0; while [ $i -lt 5 ]; do sleep 1 & wait $!; wd_stopping && shutdown_now "WD firmware is stopping the volume ($WD_WHO)"; i=$((i+1)); done
  date +%s > "$BEAT"
  # nothing mounted any more (stop/remove did it): exit - under the lock, so a concurrent start cannot be left unguarded
  if [ "$(mnt_lines | wc -l)" = 0 ] && [ -z "$(img_loopdev)" ] && lock 5; then
    if [ "$(mnt_lines | wc -l)" = 0 ] && [ -z "$(img_loopdev)" ]; then ev "image not mounted - sentinel exits"; rm -f "$PIDF" "$BEAT"; unlock; exit 0; fi
    unlock
  fi
  rs=$(s3state)
  if [ "$rs" = unknown-alive ]; then
    unk=$((unk+1)); [ $unk = 1 ] && ev "docker is not answering but S3 is alive - no action until docker answers (image stays mounted)"
  elif [ "$rs" = running ]; then
    gone=0; unk=0
    p=$(D inspect -f '{{.State.Pid}}' "$NAME" 2>/dev/null); [ -n "$p" ] && [ "$p" != 0 ] && S3PID=$p
    # sooner (10 minutes) while the lock check still has versions left
    case "$(cat "$SELF_DIR/relock.last" 2>/dev/null)" in *"lockcheck_left=0 lockcheck_waiting=0 "*|'') ;; *) [ $next -le $(( $(date +%s) + 600 )) ] || next=$(( $(date +%s) + 600 ));; esac
    if [ "$(date +%s)" -ge $next ]; then
      next=$(( $(date +%s) + 3600 ))
      ( SSH_ORIGINAL_COMMAND='housekeeping self'; export SSH_ORIGINAL_COMMAND; exec /bin/sh "$SELF_DIR/s3guard.sh" ) </dev/null >/dev/null 2>&1 &
    fi
    a=$(avail_mb)
    if [ "$a" -lt "${HOST_STOP_MB:-512}" ]; then low=$((low+1)); else low=0; fi
    if [ $low -ge 2 ]; then hk_stop; if lock 20; then memory_stop "NAS memory low ($a MB available) - S3 stopped to protect NAS services"; unlock; low=0; else ev "NAS memory low but the lock was busy - retrying next tick"; fi
    elif c=$(memcg); then
      uo=$(awk '$1=="under_oom" {print $2}' "$c/memory.oom_control" 2>/dev/null)
      lim=$(cat "$c/memory.limit_in_bytes" 2>/dev/null)
      used=$(awk '$1=="total_rss" {r=$2} $1=="total_shmem" {s=$2} END {print r+s}' "$c/memory.stat" 2>/dev/null)
      if [ "${uo:-0}" = 1 ]; then hk_stop; lock 20 && { memory_stop "S3 blocked at its memory limit (under_oom) - killed; the kernel OOM killer was never invoked"; unlock; }
      elif [ -n "$lim" ] && [ -n "$used" ] && [ "$used" -gt $((lim / 100 * ${MEM_STOP_PCT:-80})) ]; then
        hk_stop; lock 20 && { memory_stop "S3 non-reclaimable memory $((used / 1048576)) MB > ${MEM_STOP_PCT:-80}% of its limit - stopped before any OOM"; unlock; }
      fi
    fi
  else
    gone=$((gone+1)); unk=0
    if [ $gone -ge 2 ] && lock 20; then
      if [ "$(s3state)" = stopped ] && [ "$(mnt_lines | wc -l)" != 0 ]; then
        st=$(D inspect -f 'exit={{.State.ExitCode}} oomkilled={{.State.OOMKilled}}' "$NAME" 2>/dev/null)
        if r=$(img_unmount); then ev "S3 is not running (${st:-container absent}) - image unmounted + detached"; else ev "S3 not running but unmount failed: $r"; fi
      fi
      unlock
    fi
  fi
  # space guarantee (every tick)
  if [ -f "$IMG" ]; then
    a=$(tmo 20 du -k "$IMG" 2>/dev/null | cut -f1)
    if [ -n "$a" ] && [ "$a" -lt $((IMG_BYTES / 1024)) ] && lock 20; then
      if $FALLOC -l "$IMG_BYTES" "$IMG" 2>/dev/null && [ "$(tmo 20 du -k "$IMG" 2>/dev/null | cut -f1)" -ge $((IMG_BYTES / 1024)) ]; then
        ev "space reservation restored: image had $a KB allocated, re-reserved to $((IMG_BYTES / 1024)) KB"
      else fault "image lost allocation ($a KB) and re-reserving failed"; fi
      unlock
    fi
  fi
done

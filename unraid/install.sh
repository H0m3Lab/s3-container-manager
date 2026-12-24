#!/bin/bash
# First install of S3 on Unraid with ZFS (run as root ON the server, from a copy of this folder). Safe to re-run: every step checks first and
# never touches a dataset or file that already holds data. It never deletes anything.
#   install.sh check      read-only: what would be done (default)
#   install.sh apply      create datasets/folders/secrets/keys, start the stack, write the storage-id (build the helper image first)
# MGR_PUB = the manager's public SSH key line (ssh-ed25519 AAAA... comment), passed in the environment for "apply".
set -euo pipefail
MODE=${1:-check}; HERE=$(cd "$(dirname "$0")" && pwd)
# BIND and FROM have no default: pass them, e.g. BIND=192.0.2.10 FROM=192.0.2.20 ./install.sh check. HOST=<name> also checks the server's name.
HOST=${HOST:-$(hostname)}; POOL=${POOL:-storage}; DS=${DS:-storage/s3}; ADS=${ADS:-storage/appdata/s3}
BIND=${BIND:?set BIND=<LAN address of this server>}; PORT=${PORT:-9000}; SSH_PORT=${SSH_PORT:-2222}
REFQUOTA=${REFQUOTA:-1T}; QUOTA=${QUOTA:-1300G}
FROM=${FROM:?set FROM=<address of the manager>[,<another>]}   # who may reach the helper's SSH port
PM=$(zfs get -H -o value mountpoint "$POOL"); D=$PM/${DS#*/}; A=$PM/${ADS#*/}; ENDPOINT=http://$BIND:$PORT
# say = progress line, die = stop. Until here nothing has been changed.
say() { echo "[$MODE] $*"; }; die() { echo "STOP: $*"; exit 2; }
[ "$(hostname)" = "$HOST" ] || die "this is not $HOST"
[ "$(id -u)" = 0 ] || die "run as root"
zpool list -H -o health "$POOL" | grep -qx ONLINE || die "pool $POOL is not ONLINE"
docker info >/dev/null 2>&1 || die "Docker is not running"
HIMG=s3helper:0.1.6-v1.12.0; HID=${HID:-}   # HID = expected image ID of the tested helper build (optional)
docker image inspect $HIMG >/dev/null 2>&1 || die "image $HIMG missing: build it first: docker build -t $HIMG ."
[ -z "$HID" ] || [ "$(docker image inspect -f '{{.Id}}' $HIMG)" = "$HID" ] || die "image $HIMG is not the tested build ($HID)"
for p in $PORT $SSH_PORT; do ss -ltn "( sport = :$p )" | grep -q LISTEN && ! docker ps --format '{{.Names}}' | grep -qE '^s3-(versity|helper)$' && die "port $p is in use"; done
for n in $(docker network ls --format '{{.Name}}' | grep -vx s3_s3net); do
  docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$n" | grep -q '172\.31\.99\.' && die "subnet 172.31.99.0/24 used by network $n"; done

# 1. datasets (created empty; an existing data dataset is only accepted when its key properties match)
mkds() { local ds=$1; shift
  if zfs list -H "$ds" >/dev/null 2>&1; then say "dataset $ds exists: $(zfs get -H -o property,value refquota,quota,recordsize,xattr,sync,compression "$ds" | tr '\t\n' '= ')"
  else say "create dataset $ds $*"; if [ "$MODE" = apply ]; then zfs create "$@" "$ds"; fi; fi; }
mkds $DS -o recordsize=1M -o compression=on -o xattr=sa -o atime=off -o sync=standard -o refquota=$REFQUOTA -o quota=$QUOTA
mkds $ADS -o xattr=sa -o atime=off
if [ "$MODE" = apply ]; then
  [ "$(zfs get -H -o value recordsize,xattr,sync $DS | tr '\n' ' ')" = "1M sa standard " ] || die "$DS: recordsize/xattr/sync differ from 1M/sa/standard"
  [ "$(zfs get -H -o value refquota $DS)" != none ] || die "$DS has no refquota"
  [ "$(zfs get -H -o value mountpoint $DS)" = $D ] && mountpoint -q $D || die "$DS is not mounted at $D"
fi

# 2. folders (owner 1500 = Versity, 1600 = helper); statfs stays EMPTY and read-only (the helper measures free space there)
if [ "$MODE" = apply ]; then
  for f in objects versions iam; do [ -d $D/$f ] || { mkdir $D/$f; chown 1500:1500 $D/$f; chmod 750 $D/$f; }; done
  [ -d $D/statfs ] || { mkdir $D/statfs; chmod 555 $D/statfs; }
  mkdir -p $A/config $A/state; chmod 700 $A; chown 1600:1600 $A/config $A/state; chmod 500 $A/config; chmod 700 $A/state   # helper = uid 1600
else say "folders: $D/{objects,versions,iam,statfs}, $A/{config,state}"; fi

# 3. secrets + settings (only created when missing; never overwritten)
C=$A/config
newfile() { [ -e "$C/$1" ] && { say "keep existing $C/$1"; return 1; } || { say "create $C/$1"; [ "$MODE" = apply ]; }; }
if newfile root.env; then ( umask 077
  printf 'ROOT_ACCESS_KEY=P%s\nROOT_SECRET_KEY=%s\n' "$(tr -dc A-F0-9 </dev/urandom | head -c 16)" "$(tr -dc A-Za-z0-9 </dev/urandom | head -c 40)" > $C/root.env ); fi
if newfile helper.json; then ( umask 077
  printf '{"versity": "http://versity:7070", "admin": "http://versity:7071", "endpoint_public": "%s", "storage_id": "%s", "reserve_pct": 10, "purge_enabled": false}\n' \
    "$ENDPOINT" "$(tr -dc a-f0-9 </dev/urandom | head -c 32)" > $C/helper.json ); fi
if newfile sshd_config; then cp "$HERE/sshd_config" $C/sshd_config; fi
if newfile authorized_keys; then
  [ -n "${MGR_PUB:-}" ] || die "MGR_PUB (the manager's public key line) is not set"
  printf '%s\n' "$MGR_PUB" | grep -qE '^ssh-ed25519 [A-Za-z0-9+/=]+( [^ ]+)?$' || die "MGR_PUB is not one ssh-ed25519 key line"
  printf 'restrict,from="%s",command="/usr/local/bin/python3 /app/s3helper.py" %s\n' "$FROM" "$MGR_PUB" > $C/authorized_keys
fi
if [ "$MODE" = apply ]; then
  # all owner-only for the helper user (it reads root.env for the admin API; Docker reads it as root for Versity's env_file)
  chown 1600:1600 $C/root.env $C/helper.json $C/sshd_config $C/authorized_keys; chmod 400 $C/root.env $C/helper.json $C/sshd_config $C/authorized_keys
fi

# 4. compose settings (.env next to compose.yml), then start
if [ "$MODE" = apply ]; then
  printf 'S3_DATA=%s\nS3_APPDATA=%s\nS3_BIND=%s\nS3_PORT=%s\nS3_SSH_PORT=%s\n' "$D" "$A" "$BIND" "$PORT" "$SSH_PORT" > "$HERE/.env"
  cd "$HERE"; docker compose up -d
  ok=0; for n in $(seq 1 30); do docker exec s3-helper python3 /app/s3helper.py --local init && { ok=1; break; }; sleep 2; done
  [ $ok = 1 ] || die "storage-id init failed (see above); the stack is up but refuses every change"
  echo "--- status"; docker exec -e SSH_ORIGINAL_COMMAND=status s3-helper python3 /app/s3helper.py
else say "then: docker compose up -d; s3helper --local init (only on an empty dataset)"; fi
say "done"

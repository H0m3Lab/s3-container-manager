#!/bin/sh
# s3guard boot container entrypoint (0.7.0). Runs inside the "s3guard-boot" container, which dockerd starts at every boot
# (restart=always) from Docker's ROOT-ONLY image store - so nothing s3guard executes depends on the world-writable data volume.
# Puts back what the PR4100's RAM root filesystem loses on reboot:
#   1) the root-only runtime dir /usr/local/sbin/s3guard (wrapper, image layer, signer, owner key tool, docker CLI, config, root S3 creds)
#      It NEVER mounts the S3 disk image and has no loop-device access: mounting is done by the s3guard wrapper.
#   2) the manager's restricted key line in the login account's authorized_keys (only the line tagged s3-container-manager)
# Pending owner credentials (runtime dir 'pending/') are kept if they exist. Fails closed: on any error nothing is enabled.
set -eu
umask 077
P=/payload
RT=/host/sbin/s3guard          # = host /usr/local/sbin/s3guard
HOMEDIR=/host/login            # = host home dir of the SSH login account
. "$P/boot.env"                # S3G_SH (shell for the forced command) - written at install time

say() { echo "s3guard-boot: $*"; }
PUB=$(cat "$P/manager.pub")
case "$PUB" in "ssh-ed25519 "*" s3-container-manager") ;; *) say "bad manager.pub - key NOT installed"; exit 1;; esac

# 1) runtime dir (replace files atomically, keep pending/)
mkdir -p "$RT" "$RT/pending"; chmod 0700 "$RT" "$RT/pending"
for f in s3guard.sh s3img.inc.sh s3sentinel.sh s3sig.sh s3guard-key.sh docker s3guard.conf root.env; do
  cp "$P/$f" "$RT/.$f.new"; chmod 0700 "$RT/.$f.new"; mv -f "$RT/.$f.new" "$RT/$f"
done
chmod 0600 "$RT/s3guard.conf" "$RT/root.env"

# 2) restricted key line (forced command -> runtime copy; restrict = no pty, no forwarding of any kind)
LINE="restrict,command=\"$S3G_SH /usr/local/sbin/s3guard/s3guard.sh\" $PUB"
mkdir -p "$HOMEDIR/.ssh"; chmod 0700 "$HOMEDIR/.ssh"
AK="$HOMEDIR/.ssh/authorized_keys"
touch "$AK"; chmod 0600 "$AK"
grep -v ' s3-container-manager$' "$AK" > "$AK.new" || true
printf '%s\n' "$LINE" >> "$AK.new"
mv -f "$AK.new" "$AK"
say "runtime dir + manager key installed $(date -u +%Y-%m-%dT%H:%M:%SZ)"

# stay up (tiny) so restart=always does not loop; dockerd re-runs this at every boot
trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done

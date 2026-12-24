#!/bin/sh
# s3guard-key - OWNER tool (0.2). Shows the S3 credentials of a newly created bucket ONCE, then wipes the file.
# Run it yourself over your own SSH login to the NAS (never by the manager):
#     sh /usr/local/sbin/s3guard/s3guard-key.sh            -> lists buckets with credentials waiting
#     sh /usr/local/sbin/s3guard/s3guard-key.sh <bucket>   -> prints them, then overwrites + deletes the file
# The file lives only in RAM (root-only dir); a NAS reboot before you collect it loses it (create a new bucket then).
# Nothing secret is typed on the command line, so shell history holds only the bucket name.
set -eu
umask 077
[ "$(id -u)" = 0 ] || { echo "run as root (your sshd login)"; exit 1; }
P=$(cd "$(dirname "$0")" && pwd -P)/pending
if [ $# -eq 0 ]; then
  n=0; for f in "$P"/*.cred; do [ -f "$f" ] && { basename "$f" .cred; n=$((n+1)); }; done
  [ $n -gt 0 ] || echo "(no credentials waiting)"; exit 0
fi
case "$1" in *[!a-z0-9-]*|"") echo "bad bucket name"; exit 1;; esac
F="$P/$1.cred"
[ -f "$F" ] && [ ! -L "$F" ] || { echo "no credentials waiting for $1"; exit 1; }
echo "----- copy these into your S3 client now; they are shown once -----"
cat "$F"
echo "-----------------------------------------------------------------------------"
# wipe: overwrite the bytes, then remove
sz=$(wc -c < "$F"); dd if=/dev/zero of="$F" bs="$sz" count=1 conv=notrunc 2>/dev/null || true
rm -f "$F"
logger -t s3guard "owner collected credentials for bucket $1" 2>/dev/null || true
echo "credentials file wiped. Tip: clear your terminal scrollback after copying (e.g. 'clear')."

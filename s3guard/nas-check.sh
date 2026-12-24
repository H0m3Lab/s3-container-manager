#!/bin/sh
# nas-check - looks for the known weak spots of a WD My Cloud NAS that s3guard can't protect you from. Run as root on the NAS.
#   sh nas-check.sh          read-only: prints OK / WEAK lines, changes nothing. Exit code: 0 = all OK, 1 = something is weak, 2 = could not check.
#   sh nas-check.sh --fix    closes the folder weakness only: takes the write right of everybody but the owner off the app folders, and sets the
#                            sticky bit on the volume folder, so nobody but root can rename or replace the app folder. The undo lines are saved first.
# Why: WD starts its apps (Docker too) as root at every boot from a folder that every account may write to. A program or container that
# can write there becomes root at the next boot. Shares, their files and their rights are not touched. SSH and owners are only reported.
# WD's firmware may put the old rights back (an update, or installing an app): run the check again after each of those.
set -u
umask 077
VOLUME=${VOLUME:-/mnt/HD/HD_a2}; APPS=$VOLUME/Nas_Prog; SSHD=${SSHD:-/etc/ssh/sshd_config}; FIX=0
case "${1:-}" in '') ;; --fix) FIX=1;; *) echo "usage: nas-check.sh [--fix]"; exit 2;; esac
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
[ -d "$APPS" ] && [ ! -L "$APPS" ] || { echo "no app folder at $APPS (set VOLUME=...)"; exit 2; }
case "$VOLUME" in /*) ;; *) echo "VOLUME must start with /"; exit 2;; esac
mode() { ls -ldn "$1" | awk '{print $1}'; }
octal() { mode "$1" | awk '{ s=substr($1,2,9); r=0; for (i=1;i<=9;i++) { c=substr(s,i,1); if (c!="-" && c!="S" && c!="T") r+=2^(9-i) } sp=(substr(s,3,1)~/[sS]/)*4+(substr(s,6,1)~/[sS]/)*2+(substr(s,9,1)~/[tT]/)
  printf "%d%d%d%d\n", sp, int(r/64), int(r/8)%8, r%8 }'; }
weak() { echo "WEAK  $*"; W=$((W+1)); }
show() { printf '%s\n' "$1" | head -10 | sed 's/^/        /'; }
# Every file and folder of the apps, without Docker's own data and without following links. A search that fails is never "OK".
find_apps() { find "$APPS" -xdev ! -type l \( -type d -o -type f \) ! -path "$APPS/docker_data/*" "$@"; }
check() {
  W=0; sticky=no; bad=''
  # names that would break a line or a quote can't be handled safely (the undo lines are meant to be run as root)
  odd=$(find_apps \( -name "*'*" -o -name '*
*' \)) && all=$(find_apps -print | tr '\n' '\000' | xargs -0 ls -ldn) && links=$(find "$APPS" -xdev -type l ! -path "$APPS/docker_data/*") && [ -n "$all" ] || { echo "could not read all of $APPS - nothing is certain"; exit 2; }
  n=$(printf '%s\n' "$all" | grep -c .)
  [ -z "$odd" ] || { weak "there are file names with a quote or a line break in $APPS. Look at them yourself; --fix does nothing until they are gone:"; show "$odd"; }
  # Write right for group or others. With an ACL ("+") the group letters show the most that any extra entry can do, so they are covered too.
  bad=$(printf '%s\n' "$all" | awk -v a="$APPS" 'substr($1,6,1)=="w" || substr($1,9,1)=="w" { print substr($0, index($0, a)) }')
  own=$(printf '%s\n' "$all" | awk -v a="$APPS" '$3!="0" { print "uid " $3 ": " substr($0, index($0, a)) }')
  if [ -n "$bad" ]; then weak "$(printf '%s\n' "$bad" | grep -c .) of $n app folders and files can be written by other accounts than their owner, and run as root at boot:"; show "$bad"; fi
  if [ -n "$own" ]; then weak "$(printf '%s\n' "$own" | grep -c .) of $n belong to another account than root, which can change them (not changed by --fix):"; show "$own"; fi
  [ -n "$bad$own" ] || echo "OK    only root can write to the app folders ($n folders and files looked at)"
  [ -z "$links" ] || { echo "NOTE  $(printf '%s\n' "$links" | grep -c .) link(s) in the app folders. If one points into a share, others may change what it leads to:"; printf '%s\n' "$links" | head -10 | while IFS= read -r p; do echo "        $p -> $(readlink "$p")"; done; }
  # the volume folder: whoever may write there can move the app folder away and put another one in its place
  v=$(mode "$VOLUME"); case "$v" in ?????????[tT]*) sticky=yes;; esac
  if [ "$(ls -ldn "$VOLUME" | awk '{print $3}')" != 0 ]; then weak "$VOLUME does not belong to root"
  else case "$v" in ?????w*|????????w*) [ $sticky = yes ] && echo "OK    nobody but root can replace the app folder" || weak "other accounts can rename folders in $VOLUME ($v)";; *) sticky=yes; echo "OK    nobody but root can replace the app folder";; esac; fi
  # SSH: the first line counts. A rule inside a "Match" block is not seen
  if [ "$(awk 'tolower($1)=="passwordauthentication" {print tolower($2); exit}' "$SSHD" 2>/dev/null)" = no ]; then echo "OK    SSH takes keys only (as far as $SSHD says)"
  else weak "SSH accepts the root password. WD rewrites this file at boot, so it can't be fixed here: use a long unique password, never forward port 22"; fi; }
check
[ $FIX = 1 ] || { [ $W = 0 ]; exit; }
[ -z "$odd" ] || { echo "nothing changed: first look at the odd file names above"; exit 1; }
[ -n "$bad" ] || [ $sticky = no ] || { echo "nothing to fix"; [ $W = 0 ]; exit; }
# In root's own home (never on the volume, where somebody else could swap it)
UNDO=$(cd ~ && pwd)/nas-check-undo-$(date +%Y%m%d-%H%M%S)-$$.sh
{ [ -z "$bad" ] || printf '%s\n' "$bad" | while IFS= read -r p; do echo "chmod $(octal "$p") '$p'"; done
  [ $sticky = yes ] || echo "chmod $(octal "$VOLUME") '$VOLUME'"; } > "$UNDO" && [ -s "$UNDO" ] || { echo "could not write $UNDO - nothing changed"; exit 2; }
echo "--- to undo (saved in $UNDO; copy it to your computer, a reboot empties that folder):"; cat "$UNDO"
echo "--- fixing"
[ -z "$bad" ] || printf '%s\n' "$bad" | while IFS= read -r p; do [ -L "$p" ] || chmod go-w "$p" || echo "FAIL  $p"; done
[ $sticky = yes ] || chmod +t "$VOLUME" || echo "FAIL  $VOLUME"
echo "done - checking again:"; check; [ $W = 0 ]

# CLAUDE.md: S3 Container Manager

Follows https://github.com/H0m3Lab/.github/blob/main/STANDARDS.md.

## Purpose
A web page to manage S3 backup storage at home (Unraid or WD PR4100): health, buckets, application keys. It can only ask; the storage side decides.

## Architecture
```
manager/manager.py     page, accounts, sessions, watcher; talks SSH with a fixed list of verbs (class H = all routes)
manager/bucketcopy.py  optional read-only copy of buckets, in its own process (off)
unraid/                S3 on Unraid: Versity + s3helper.py (forced SSH command, bucket/key verbs, lock check, key expiry), RUNBOOK.md
s3guard/               S3 on a PR4100 (shell, runs as root on the NAS; README.md, nas-check.sh)
                       limits: busybox ash, kernel 4.14, cgroup v1, no setsid/timeout//dev/stdin, /tmp noexec,
                       32-bit [ -ge ] (use ge() for sizes, bytes and dates)
tests/                 test_manager.py, everything outside replaced by fakes
```
Python standard library only. State: SQLite (`/data/manager.db`) and the helper's `/state/registry.json`.

## Commands
| Task | Command |
|---|---|
| Test | `docker run --rm -v "$PWD":/src:ro -w /src python:3.12-slim python -B -m unittest -v tests.test_manager` |
| Manager image | `docker build -t s3mgr-manager:<version> manager` |
| Helper image | `docker build -t s3helper:<version>-v1.12.0 unraid` |
| Check a config before switching images | `docker run --rm --network <net> -v <config>:/config:ro s3mgr-manager:<new version> check-config` (`docker exec` would ask the old code) |

## Data safety (do not break)
- Locks can only get stricter. Lowering "keep old versions" waits one lock period.
- Only an empty bucket can be deleted. A check that could not be made is not "empty" and not "none": nothing is deleted.
- Changes need the right dataset (`storage_gate`). Never downgrade Versity on existing data (see the runbook).
- The clean-up of old versions is off after every install (`PURGE_ENABLED`, `purge_enabled`) and can't be turned on by the manager.

## Security
- A key's secret is shown once: never store, log or show it again. The S3 admin login never leaves the storage side.
- Arguments are checked in the manager and again on the storage side. Nothing from a request reaches a shell.
- Every route passes `_gate()` first; every POST after sign-in needs the form token. A new route needs both.
- Never trust the Docker gateway as a sign-in proxy.
- No home addresses, keys or `.env` in git; the live compose files stay on the servers.

## Releases
Versions are in `manager/manager.py` (first line), `docker-compose.example.yml`, `unraid/s3helper.py` (`VERSION` and first line), and the helper
image tag in `unraid/compose.yml`, `unraid/install.sh` and `unraid/RUNBOOK.md`. CHANGELOG, commit, build, keep the old image tag.
Manager: `check-config` with the new image and the live config, then switch, then sign in once through the real name (the proxy must send
`X-Forwarded-Proto`). Helper: the runbook's "Update the helper" (key dates, tarball, image ID, `--no-deps` so Versity is not restarted).

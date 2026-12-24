# S3 Container Manager (s3mgr)

**Private S3 backup storage on your own NAS or Unraid server, managed from a web page that can only ask, never command.**

Backup tools such as [restic](https://restic.net) work best with S3 storage: uploads can be locked against deletion for a number of days,
old versions are kept, and every app gets its own key for its own bucket. s3mgr gives you that at home, for two kinds of storage:

| Storage | Folder | Guide |
|---|---|---|
| **Unraid** (7 or newer, with a ZFS pool) | `unraid/` | [unraid/RUNBOOK.md](unraid/RUNBOOK.md) |
| **WD My Cloud PR4100** (My Cloud OS 5) | `s3guard/` | [s3guard/README.md](s3guard/README.md) |

The S3 server itself is [Versity S3 Gateway](https://github.com/versity/versitygw). s3mgr adds a web page with **Buckets**, **Application keys**
and health, and a small helper on the storage side that decides what is allowed.

> **Status: early.** It runs on the author's own servers and is tested on virtual machines. s3guard 0.7 was upgraded, started, backed up to, restored from and stopped on a real PR4100 (My Cloud OS 5.33); a reboot with it was tried on a virtual machine only. Nobody else has reported using it
> yet. Read [What it protects, and what it doesn't](#what-it-protects-and-what-it-doesnt) and keep a second copy of anything you can't lose.

## What you get

- **Buckets with a lock.** Every upload is locked (S3 Object Lock, COMPLIANCE mode) for the days you choose. Nobody can delete or change it through S3 before that,
  not even the S3 admin account.
- **Keep old versions for N days.** When a file is replaced or deleted, the old version stays that long. That is your time to notice a mistake or an attack.
- **Application keys**, one bucket each: read & write or read only, with an optional end date. The secret is shown once and never stored by the manager.
- **Lock check.** At every start and every hour the storage side checks that every version has the lock of its bucket, and sets it if not.
- **A size limit** that S3 can't pass: a fixed-size disk image on the PR4100, a ZFS quota on Unraid.
- **Health at a glance:** running, right storage mounted, space, locks, and a log in plain language.
- **PR4100:** S3 comes back by itself after a reboot if you wanted it running, stops cleanly when the NAS shuts down, and stops before it uses up the NAS's memory.
- **Built-in sign-in** with rate limits. Sign-in through a reverse proxy (for example Authentik) is optional.

## How it works

```
 backup apps --- S3, port 9000 ---> Versity S3 (unprivileged container) --> locked storage
 you --- browser ---> manager --- SSH, one key, fixed list of jobs ---> helper on the storage side
```

The manager's SSH key can run one program only: `s3guard` on the PR4100, `s3helper` on Unraid. That program accepts a short, fixed list of jobs
(status, create a bucket, add a key, and so on) and checks every argument again. The manager gets no shell, no Docker access and no S3 admin login.

## Install

1. **Storage side:** follow the guide for [Unraid](unraid/RUNBOOK.md) or the [PR4100](s3guard/README.md). Come back here for the manager when the guide says so.
2. **Manager**, on any machine with Docker in the same private network:

   ```sh
   docker build -t s3mgr-manager:0.11.0 manager
   mkdir -p config data
   cp manager.example.json config/manager.json      # your addresses; remove the service you don't have
   ssh-keygen -t ed25519 -N '' -C manager -f config/key    # config/key.pub goes to the storage side
   cp docker-compose.example.yml docker-compose.yml        # your address and folders
   ```

   When the storage side is installed, store its host key. Compare the fingerprint with the one shown on the storage side itself:

   ```sh
   ssh-keyscan -t ed25519 -p <port> <storage address> > config/known_hosts
   ssh-keygen -lf config/known_hosts
   sudo chown -R 10001:10001 config data && sudo chmod 700 config data && sudo chmod 600 config/key
   docker compose up -d
   docker exec -it s3mgr python3 /app/manager.py set-password <your name>
   ```

3. Open `http://<manager address>:8095`, sign in, create a bucket and add a key. The key page has a block to paste into your app.

## Settings of the manager (`manager.json`)

| Setting | Default | Meaning |
|---|---|---|
| `services` | needed | The storage: `id`, `name`, `backend` (`helper` = Unraid, `s3guard` = PR4100), `host`, `port`, `user`, `key`, `known_hosts` |
| `bind`, `port` | `127.0.0.1`, `8090` | Where the page listens inside the container (`0.0.0.0` in Docker) |
| `db` | `/data/manager.db` | Accounts, sessions, activity log |
| `poll_seconds`, `housekeeping_hours` | `30`, `24` | How often the storage is checked and cleaned up |
| `auth.mode` | `local` | `local` = own accounts, `proxy` = sign-in by a proxy, `both` |
| `auth.allow_networks` | private ranges | Who may open the page at all |
| `auth.trusted_proxies` | empty | The proxy's own address. For `proxy` and `both` the Docker gateway is refused, because other containers arrive from it too |
| `auth.proxy_allowed_users`, `auth.proxy_required_group` | empty | Who may sign in through the proxy; `proxy` and `both` need one of them |
| `auth.session_idle_minutes`, `auth.session_max_hours` | `30`, `12` | When a session ends |
| `auth.max_failures_per_ip`, `auth.max_failures_per_user`, `auth.failure_window_minutes` | `5`, `10`, `15` | Sign-in limit |
| `auth.cookie_secure` | `auto` | `auto` = https-only cookie when the trusted proxy says the page is https |
| `copy` | off | Optional [bucket copy](#bucket-copy-optional) |

With `proxy` or `both`, the proxy must overwrite the identity header (`X-authentik-username`) on every request. A proxy must also send `X-Forwarded-Proto`.

Check a changed file before you restart: `docker run --rm --network <the manager's network> -v <config folder>:/config:ro s3mgr-manager:<version> check-config`

## Using it with restic

```sh
export AWS_ACCESS_KEY_ID=<key id> AWS_SECRET_ACCESS_KEY=<secret>
export RESTIC_REPOSITORY=s3:http://<storage address>:9000/<bucket>
export RESTIC_PASSWORD=<long passphrase; keep a copy somewhere else>
restic init && restic backup /path/to/data && restic check --read-data
restic forget --keep-daily 30 --prune
```

- Use one bucket and one key per app, and a read only key for restore checks.
- **Deleting doesn't free space right away.** `forget` and `prune` work, but the old files stay until "keep old versions" is over. Plan room for that.
- **Test a restore** after the first backup and now and then after that.

restic 0.18 and 0.19 are tested. Other tools (rclone, Kopia, Duplicati, Veeam) are not. This is what differs from a normal S3 service:

- Deleting one specific version, setting a lock per file, and changing bucket settings are refused (`AccessDenied`). Use the manager for bucket settings.
- The S3 lifecycle API is not used. "Keep old versions" is s3mgr's own clean-up.
- Path-style addresses, region `us-east-1`, Signature v4, plain HTTP.

### The clean-up of old versions

- It is **off after an install**, on both kinds of storage, so nothing is ever deleted until you turn it on where the storage is
  (`PURGE_ENABLED=1` on the PR4100, `purge_enabled` in `helper.json` on Unraid). The manager can't turn it on. While it is off, used space only grows.
- It runs about once a day while the manager is up. It never removes a current file or a version that is still locked. If the list of a bucket
  can't be read completely, nothing in it is deleted.
- Lowering "keep old versions" waits one full lock period, so somebody who takes over the manager can't clear the history quickly.

## What it protects, and what it doesn't

| If this happens | You are protected by | But |
|---|---|---|
| **An app's key is stolen** | The lock, and keys that work on one bucket only | The thief can read that bucket (encrypt in the backup tool), fill it, and hide files. Hidden files come back only within "keep old versions" days |
| **The manager is taken over** | The fixed list of jobs, checked on the storage side | It can do all the page can: create a key for any bucket, delete keys, stop S3 on a PR4100. It can't shorten a lock, delete a bucket that isn't empty, or run commands |
| **Somebody is root on the storage** | Nothing | Object Lock is a rule of the S3 software, not of the disks. Root can delete everything |
| **A disk or the whole server dies** | RAID or ZFS, for a single disk | **A lock is not a second copy.** Keep one somewhere else |
| **Somebody listens on your network** | Encryption in the backup tool; the secret itself is never sent | S3 is plain HTTP. File names, sizes and unencrypted contents are visible |

**Keep the S3 port and the manager inside your private network.** Never forward them to the internet. The manager page is plain HTTP too, and new secrets are shown on it:
put it behind an HTTPS reverse proxy if you don't trust every device on the network.

## Bucket copy (optional)

The manager can keep a second copy of the current files of chosen buckets on another disk. **It is off by default and has only been tested on a virtual machine.**
A copy counts only after every file was downloaded and checked, and older copies are never deleted. The price: a read only key for that bucket is stored
in the manager, and somebody who takes over the manager can read that bucket and destroy the copies.

```json
"copy": {"dir": "/copies", "max_gib": 60, "min_free_gib": 5, "hours": 24,
         "buckets": [{"service": "<service id>", "bucket": "<bucket>", "endpoint": "http://<storage address>:9000", "key_file": "/copy-keys/<bucket>.json"}]}
```

1. Mount an empty disk at `/copies` and a private folder at `/copy-keys`, both owned by uid 10001 with mode 0700.
2. `docker exec <container> python3 /app/manager.py copy-init` marks the disk. Without the mark nothing is written.
3. Create a **read only** key, then `docker exec -it <container> python3 /app/manager.py copy-set-key <service id> <bucket>`.
4. The **Copies** page shows the last good copy and why a run failed.

To restore without the manager you need only Python 3 and `manager/bucketcopy.py`: `list <folder>`, `verify <manifest>`, `export <manifest> <new folder>`.
The exported folder is a normal restic repository; run `restic check --read-data` on it.

## Upgrade, rollback, remove

- **Manager:** build the new version, run `check-config` with the new image, change the tag, `docker compose up -d`. Keep the old image and a copy of the `data` folder; to go
  back, put the old tag and the copy back.
- **Storage side:** see the guide of your storage. **Never go back to an older Versity on existing data.**
- **Remove the manager:** `docker compose down`. S3 keeps running without it.

## Troubleshooting

| What you see | Why, and what to do |
|---|---|
| "refusing to start - configuration problems" in the log | The line below it says what to change |
| "forbidden: this form came from another address" | The page is opened over https, but the proxy doesn't send `X-Forwarded-Proto` |
| "Too many failed sign-ins" | Wait 15 minutes, or `docker exec <container> python3 /app/manager.py unlock` |
| Forgot the password | `docker exec -it <container> python3 /app/manager.py set-password <name>` |
| "MOUNT-UNEXPECTED", every change refused | The wrong storage is mounted, or none. See your storage's guide |
| "No answer from the NAS in time" | It may have been done anyway. Reload and look before you try again |
| "The connection to the NAS failed" | The reason is behind it (storage side down, key or host key). Probably nothing was done |

## Development

- `manager/` the web app, `unraid/` the Unraid side, `s3guard/` the PR4100 side, `tests/` tests with fakes (nothing real is reached).
- Tests: `docker run --rm -v "$PWD":/src:ro -w /src python:3.12-slim python -B -m unittest -v tests.test_manager`
- Read [CLAUDE.md](CLAUDE.md) before changing code. Versions are in [CHANGELOG.md](CHANGELOG.md).

## Licence

[MIT](LICENSE). The software it uses is downloaded by you from its own makers and keeps its own licence: Versity S3 Gateway (Apache-2.0), Python (PSF), Alpine Linux
packages (various), OpenSSH (BSD). Western Digital, My Cloud, Unraid and Versity are names of their owners; this project is not connected to them.

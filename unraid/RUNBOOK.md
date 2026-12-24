# S3 on Unraid

Versity S3 (pinned version) runs next to `s3helper`, the small program the manager talks to. The data is a ZFS dataset with a quota; settings and state are in a second dataset.

**You need:** Unraid 7 or newer with a ZFS pool, Docker, and a manager on some machine in the same network. Free: port 9000, port 2222 and the Docker subnet 172.31.99.0/24.

## Install

1. Copy this folder to the server, somewhere that survives a reboot, for example `/mnt/<pool>/projects/s3`.
2. `docker build -t s3helper:0.1.6-v1.12.0 .`
3. Look first, then install. `FROM` is the address of the manager; only that address may use the helper.

   ```sh
   export POOL=storage DS=storage/s3 ADS=storage/appdata/s3 REFQUOTA=1T QUOTA=1300G
   export BIND=<this server's address> FROM=<manager's address> MGR_PUB="$(cat key.pub)"
   bash install.sh check
   bash install.sh apply
   ```

   It creates the two datasets, the folders, the S3 admin login and the settings, starts both containers and shows the status. It never overwrites something that exists.
4. Add the server to the manager: `"backend": "helper"`, user `s3h`, port 2222. The fingerprint to compare is in `ssh-keygen -lf /mnt/<pool>/appdata/s3/state/ssh_host_ed25519_key.pub`.
5. In Unraid, set Settings > Docker > **Docker stop timeout** to **75** or more. Unraid uses this value for every container when the server shuts down.

**Clean-up of old versions** is off. To turn it on, set `"purge_enabled": true` in `config/helper.json` and restart the helper. Without it, used space only grows.

## Start and stop

- Start with `docker compose up -d`, stop with `docker compose down` (waits up to 60 seconds). The manager can't start or stop S3 on Unraid.
- Stop it properly: no `docker kill`, and no forced stop of the array.
- `restart: always` is on purpose: Unraid stops every container at shutdown, and with `unless-stopped` they would stay off after a boot.
- If the dataset isn't mounted, Versity refuses to start. Mount it, then `docker compose up -d`.

## Health (Overview page of the manager)

- **Storage** must be `mounted-verified`. Anything else means the helper refuses every change: check that the dataset is mounted.
- **Lock check** runs at every start and every hour. The manager warns when there was none for 3 hours, or when one failed.
- **Capacity** is the real free space of the dataset.

## After an unplanned stop

`docker compose up -d`, wait for a lock check without a warning, then run `restic check --read-data` on each repository, as after any power cut.

## Backup and restore

A lock is not a second copy. Back up the data dataset, the settings dataset and this folder (with `.env`) to another machine, **with extended attributes**: locks and versions live in them.
restic and ZFS send keep them. The settings contain the S3 admin login, so encrypt the backup.

1. Restore both datasets and this folder to the same places. Owner: uid 1500 for `objects`, `versions` and `iam`; uid 1600 for `config` and `state`.
2. Build or load the helper image, then `docker compose up -d`. The status must say `mounted-verified`.
3. `restic check --read-data` on each repository.

## Update

**Helper** (backups don't notice it):

1. Look at the keys page first: the helper removes a key whose date has passed as soon as it starts.
2. Build the new image, keep the old one, put the new tag in `compose.yml`.
3. `docker compose up -d --no-deps helper`. Always with `--no-deps`, so Versity isn't restarted.
4. Overview must show `mounted-verified` and a fresh lock check. To go back: the old tag and the same command.

**Versity:** test the new version on a spare machine, including a restore. Then stop, change the digest in `compose.yml` **and** `Dockerfile`, start, and run a lock check and `restic check`.
**Never go back to an older version on existing data.** The way back is a restore.

## Remove

`docker compose down`. The datasets stay. Deleting them (`zfs destroy`) deletes every backup in them, locked or not.

# S3 on a WD My Cloud PR4100

`s3guard` runs Versity S3 on the NAS inside one fixed-size disk image, and is the only thing the manager can talk to.
Read the whole page once before you start.

**Supported:** PR4100 with My Cloud OS 5 (first tested on 5.33, kernel 4.14). The installer looks for the tools it needs instead of assuming them, so other Intel/AMD
models may work, but nobody has tried. ARM models are not supported: the Versity image used here is tested on Intel/AMD only.

## Before you install

You need: the Docker app from WD, SSH turned on (the login is called `sshd` and is root), free space for the image plus 10 % of the volume, and about 1.5 GB of free memory.

**Check the NAS itself first.** WD starts its apps, Docker included, as root at every boot from a folder that every account can write to. Whoever can write
there owns the NAS after the next boot, with or without s3guard. SSH also accepts the root password.

```sh
sh nas-check.sh          # looks only
sh nas-check.sh --fix    # optional: closes the folder weakness and saves the lines that undo it
```

It is normal that the SSH line says WEAK (and that the exit code is 1). The fix takes write rights off WD's app folders; it doesn't touch your shares. An app that saves
settings in its own folder without being root may stop working. The undo lines put everything back: they are shown and saved in `/home/root`, which is empty after a reboot,
so copy them to your computer. On a real PR4100 (5.33) it changed four app folders and the volume folder, and Docker kept working. A WD update, installing an app, or a reboot may put the old rights back, so run the check again after those. The SSH password can't be
turned off for good, because WD rewrites the setting at boot: use a long password that is used nowhere else, and never forward port 22.

## Install

On the NAS, as root, from a copy of this folder that only root can write to (for example `/home/root/s3guard`, never a share). That place is in memory and empty after a
reboot, so keep the folder on your computer too. `<NAS address>` is the NAS's IPv4
address, not a name. `manager.pub` is the manager's public key (`config/key.pub`).

```sh
VGW=docker.io/versity/versitygw@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158    # 1.12.0
BASE=alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
DRYRUN=1 IMG_GB=50 sh install.sh manager.pub <NAS address> $VGW $BASE     # checks everything, changes nothing
IMG_GB=50 sh install.sh manager.pub <NAS address> $VGW $BASE
```

Then add the NAS to the manager (`"backend": "s3guard"`, user `sshd`, port 22) and press **Start** there. Reboot the NAS once and see that S3 comes back by itself.

| Setting | Default | Meaning |
|---|---|---|
| `IMG_GB` | 50 | Size of the disk image. S3 can never use more. It can't be changed later |
| `VOLUME` | `/mnt/HD/HD_a2` | The data volume |
| `S3_PORT` | 9000 | Port of the S3 service |
| `PURGE_ENABLED` | 0 | 1 = the daily clean-up may delete old versions that are past their time |
| `RETENTION_DAYS` | 30 | Lock of a new bucket when none is given |
| `S3_MEM` | 512m | Memory limit of S3 |
| `RESERVE_PCT` | 10 | Free space that must stay on the volume |
| `HOST_RESERVE_MB`, `HOST_STOP_MB` | 1024, 512 | Free NAS memory needed to start S3, and below which S3 is stopped |

If the installer stops halfway, run `sh uninstall.sh`, then install again. If the disk image was already made, add `ADOPT_IMAGE=1`: it uses the image that is there, and never formats it.

The fingerprint to compare for the manager: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.

## Upgrade, or change a setting

The disk image with your data stays where it is and is never formatted.

Do it outside your backup hours: S3 is off from step 2 to step 5, and backups fail meanwhile. The NAS needs internet, because the images are downloaded again.

1. `sh uninstall.sh --check` shows what will be removed, and the line **"settings to use again"**. Copy that line: the installer doesn't remember settings.
2. Press **Stop** in the manager.
3. `sh uninstall.sh`. The last line must be `ROLLBACK VERIFIED`.
4. With the new version: `ADOPT_IMAGE=1 <the settings> sh install.sh manager.pub <NAS address> $VGW $BASE`.
5. Press **Start**, and look at Overview: storage `mounted-verified`, no fault. The manager's log shows the version.

Update the NAS first, then the manager. The other order works too, but then the clean-up waits until the NAS is updated.

**Go back:** the same steps with the old version of this folder, and the same Versity image as now. Never use an older Versity on existing data.

**From 0.6 or older:** 0.7 starts to check every version's lock right after the first start, a part every 10 minutes. With a lot of data that takes days; Overview shows how many are left. The last ten minutes are always looked at again.
The clean-up is off after the upgrade, also if it ran before: add `PURGE_ENABLED=1` in step 4 if you want it.

## Remove

- `sh uninstall.sh` removes s3guard and **keeps the disk image with your data**.
- `sh uninstall.sh --delete-empty-image` also deletes the image, but only if it never held any data.
- To delete an image with data, do it yourself: first uninstall until it says `ROLLBACK VERIFIED`, then `rm -r /mnt/HD/HD_a2/s3guard` (or the folder in your
  own `VOLUME`). There is no way back.

## When something is wrong

- **S3 is stopped and the manager shows a fault.** Read the reason in Overview. The guard stops S3 when it uses too much memory, because this old kernel can crash when a
  container reaches its limit. Look for the cause, then press **Clear fault**.
- **After a power cut:** press nothing. The NAS boots and the manager starts S3. Then run `restic check --read-data` on your repositories, as after any power cut.
- **"filesystem errors":** S3 is not started. Copy `s3data.img` to another disk first, then run `e2fsck` on the copy.
- **The NAS died, the disks are fine:** put the disks in a new PR4100, install the Docker app and s3guard with `ADOPT_IMAGE=1`. Buckets, locks and keys are inside the image.
  The S3 admin login is new after each install; app keys keep working.
- **Second copy:** never copy the image while S3 runs. Press Stop first, or copy through S3 with your backup tool.

## Known limits

- The guard looks every few seconds. A very fast memory peak can still get past it.
- 50 buckets, 20 keys per bucket. An expired key is removed within the hour.
- Per run the clean-up removes at most 500 versions per bucket. Object names longer than 1024 characters or with control characters can't be repaired or cleaned.
- S3 is plain HTTP.

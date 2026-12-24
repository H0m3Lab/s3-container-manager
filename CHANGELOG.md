# Changelog

## [0.11.0] - 2026-12-23

First public version. s3guard 0.7.0 was tested on a virtual machine built like a PR4100 and on a real one (the reboot and power cuts on the virtual one only).
Manager 0.11.0, s3guard 0.7.0 (PR4100), s3helper 0.1.6 (Unraid), Versity 1.12.0.

### s3guard 0.7.0 (PR4100)
- Lock check, like on Unraid: the NAS checks that every version has the lock of its bucket, soon after a start and every hour. It works without the manager, and Overview shows the result.
- The memory guard can interrupt a clean-up or lock check, and no request to S3 can wait forever.
- Deleting a bucket looks a second time after its keys are gone.
- Expired keys are removed by the NAS itself, also when the manager is down. A key counts as deleted only when it is really gone.
- The clean-up of old versions is off unless the NAS was installed with `PURGE_ENABLED=1`. The manager can't turn it on.
- The clean-up deletes nothing in a bucket whose list can't be read completely, and handles every file name.
- No new key for a bucket whose real lock is missing or differs.
- `S3_PORT` can be chosen. S3 gets 60 seconds to stop instead of 30.
- `nas-check.sh` finds, and can close, the PR4100 folder weakness that gives root at boot.
- `uninstall.sh --check` no longer calls s3guard's own containers foreign. Uninstall no longer reports a failure when another container uses the same Versity image.
- The PR4100's shell compares numbers above 2,147,483,647 wrongly. The installer could refuse a volume with plenty of free space; images above 2 TB and memory limits of 2 GB and more were affected too, and from 2028 the key list would have been. Fixed for all sizes, bytes and key dates.
- Removed the test-only clock switch.

### Manager 0.11.0
- The daily clean-up is only sent to a PR4100 that has the off switch. An older s3guard gets key expiry only.
- Neutral wording on the key page.

## Before the first public version

- Manager 0.10.x: Unraid support, health check, limits for the activity log, form checks. 0.9: optional bucket copy. 0.8: friendlier pages, delete empty buckets.
  0.7: buckets and application keys. 0.6: sign-in on every page.
- s3guard 0.5: safe across reboots. 0.4: fixed-size disk image as the hard limit.

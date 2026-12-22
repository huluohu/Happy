# Lab scripts for the Linux upgrade rehearsal

These scripts only ever ran inside the disposable OrbStack Linux machine `happy-d-wave`
(Ubuntu, systemd 255, arm64) that holds the rehearsal of the v0.1.3 native installation. They are
not part of any product, package or release, they read no secret other than the lab owner's
password file, and they never print it. Paths, account names and digests are those of that machine.

| Script | What it does | State |
| --- | --- | --- |
| `reset_old.py` | Brings the machine back to a freshly installed v0.1.3 with the first owner and the lab rule, following the D1 steps; the previous data directory is moved aside, never deleted | works |
| `lab_api.py` | Signs in as the lab owner over the management port, plain HTTP or HTTPS with the lab certificate | works |
| `lab_media.py` | `prepare` creates two ext4 loop images, mounts A at `/srv/happy-media` and enrolls the folder library on it with v0.1.3's own `happy folders-enroll` on a real terminal; `break` and `restore` swap the mounted image | works |
| `unfinished_unresolved_job.py` | Tries to leave an unresolved job behind by killing the real service during an upload or a publication; the cold inspection never counted one | unfinished |

The evidence and the findings are in
[docs/handoff/evidence/2026-12-22/linux-native-d2-groundwork.txt](../../../../docs/handoff/evidence/2026-12-22/linux-native-d2-groundwork.txt).
The executor for the seven cases is `scripts/native-forward-evidence.py`.

# Compiled Scanner Runtime Mount

The signed Linux scanner is a Nuitka onefile executable. It must execute an
extracted child; the previous container's noexec `/tmp` prevented even `--help`
from starting. Host lifecycle scripts therefore provision a dedicated runtime:

- Root filesystem stays read-only.
- `/tmp` explicitly remains noexec, nosuid, nodev.
- `/run/arckon-runtime` is a 512 MiB executable tmpfs, mode 0700, owned by the
  existing service UID/GID 999, with nosuid and nodev.
- `TMPDIR` selects that location. Other applications honoring TMPDIR share this
  intentional exception; it is not an isolation boundary against the same UID.
- No authentication, networking, runtime-user, or privilege/capability flags
  are changed. tmpfs usage counts toward the existing container memory budget.

An isolated network-disabled container using the exact signed 1.0.87 image
passed the healthcare JSON check: all 17 required groups present, synthetic
identifiers withheld, disabled controls did not receive PASS, limited detector
coverage disclosed, and the synthetic workspace was unchanged. The original
noexec layout returned an executable-child permission error.

222 lifecycle tests passed. Actual Claude Opus and DeepSeek reviews approved
the narrow correction with no blocker. This host-script update does not change
or retag the signed application images. The normal release pipeline deliberately
requires reviewed host-source updates separately from signed image promotion.

Restart tenant containers sequentially using their exact signed image IDs, and
verify effective mount options, the installed compiled scanner, readiness, and
public login/API smoke afterward. Interrupted extraction can leave temporary
payloads; monitor runtime-space and memory use rather than relaxing the bound.

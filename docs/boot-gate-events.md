# Boot gate event record (Public interface for the Private notify side)

`dxp4800-boot-complete.service` appends one JSON record per boot-gate
evaluation to `@persist/dxp4800-boot-gate.jsonl` (JSON Lines, UTF-8).
`@persist` is shared by both A/B slots, so a record written by a failing
slot stays readable after the fallback slot boots — that is how the
notify side tells rollback stories apart without trusting the volatile
journal.

Writes are best-effort and rotation-capped, and never affect the verdict:
a missing/unwritable `@persist`, a missing `dxp4800-json` helper, or a
full disk only skips the record (logged to the console). At most 200
records are kept; older ones are dropped on append (same-filesystem
atomic replace).

## Record schema (schema: 1)

One JSON object per line, keys sorted:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | int | Record format version (1). Bump on any breaking change. |
| `ts` | string | Evaluation time, UTC `YYYY-MM-DDTHH:MM:SSZ` (`unknown` if the clock is unreadable). |
| `slot` | string\|null | Booted slot (`a`/`b`) from the UKI cmdline rootflags; null when undetectable (raw test images). |
| `counted` | bool | True when the boot came from a counted UKI (LoaderBootCountPath present). Only counted boots can auto-reboot. |
| `tries_remaining` | int\|null | Remaining attempts parsed off the booted counted UKI name (`+N`); null when uncounted or unparseable. Informational (read at gate time). |
| `result` | string | `pass` or `fail` — the gate verdict. |
| `reason` | string\|null | Machine-readable failure cause (`cannot import ZFS pool 'tank'`, `pool 'tank' health is FAULTED`, `bless failed ...`, ...); null on pass. |
| `pools` | object | Per configured pool: `{result, health}`. `result` is `already_imported`, `imported`, or `import_failed`; `health` is the `zpool list` health or `UNKNOWN`. `{}` when no POOLS are configured. |
| `auto_reboot_scheduled` | bool | True when this failure arms the PID1 reboot (counted boot and AUTO_REBOOT=1). "Scheduled", not "done": an operator `systemctl stop` during the grace cancels the reboot after the record is written. |
| `grace_secs` | int | The REBOOT_GRACE value in effect for this evaluation. |
| `boot_id` | string\|null | `/proc/sys/kernel/random/boot_id` of the boot that wrote the record (null when unreadable). A consumer must match this to the live boot before treating a record as *this* boot's verdict; a pass from an earlier boot is stale. `early-config` degraded/applied records (review2 item-6) carry the same field so the degraded signature is per-boot attributable. |

Example (failing counted boot, pool missing; one line on the wire,
wrapped here for readability):

```json
{
  "auto_reboot_scheduled": true,
  "boot_id": "3f2a...-...",
  "counted": true,
  "grace_secs": 10,
  "pools": {
    "dxp4800-no-such-pool": {
      "health": "UNKNOWN",
      "result": "import_failed"
    }
  },
  "reason": "cannot import ZFS pool 'dxp4800-no-such-pool'",
  "result": "fail",
  "schema": 1,
  "slot": "b",
  "tries_remaining": 3,
  "ts": "2026-12-08T00:00:00Z"
}
```

## What is NOT recorded

A boot that never reaches boot-complete writes no record (kernel panic,
initrd emergency, bootloader failure). That layer's evidence is the ESP
counter state (counted UKI still present with its remaining tries), which
the notify side combines with this log for the full picture.

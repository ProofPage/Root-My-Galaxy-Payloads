# S938NKSUEDZL7 CVE-2026-98260 payload

This is the EDZL7 timer payload for the Korean Galaxy S25 Ultra
(`SM-S938N`, codename `pa3q`). It carries the SamTimer chain: timer UAF ->
pipe read/write -> fake `system_unbound_wq` work -> `call_usermodehelper` ->
`uhexec` -> KSud late-load.

- `cve-2026-98260-app.so`: the app payload. Its constructor stages the
  embedded timer binary and `uhexec`, writes the late-load action for the
  manager package named by `CVE98260_KSU_PACKAGE`, then waits for the
  `kernelsu` module and prints the success markers the app reads.
- The timer process parks after the UMH handoff, by design. It must not be
  killed. A second run in one boot is refused, and a reboot clears it.

Kernel release: `6.6.127-android15-8-p51d15ae-abogkiS938NKSUEDZL7-4k`.
Artifact size: `4448408` bytes.
SHA-256: `3b1eefcc73431dab4f7b76b79081beedd39a4df8cb44b5b7b8a942b0d542138a`.

The full firmware-to-profile derivation is in
[`../../src/targets/pa3q-S938NKSUEDZL7/port-report.md`](../../src/targets/pa3q-S938NKSUEDZL7/port-report.md).
The payload and all three KernelSU flavours are device-tested on `SM-S938N`
running `S938NKSUEDZL7`.

The feed also carries all three KernelSU flavours for this release:

| Flavour | Daemon | Size | SHA-256 |
| --- | --- | ---: | --- |
| KernelSU 3.3.2 | `ksud-pa3q-S938NKSUEDZL7-kdp` | 3976728 | `92cc22cf0f144e39de08778c95c58e58b9b05da60db843f6fb60bd4494fcfdc1` |
| KernelSU-Next 3.4.2 | `ksud-next-pa3q-S938NKSUEDZL7-kdp` | 4283544 | `12f38a29b50a8efc508327a6733015708f3e2d6cec42f8951f91e7d9d263dbc9` |
| BakaSU 4.2.0-rc3 | `ksud-rsksu-pa3q-S938NKSUEDZL7-kdp` | 4380448 | `48d01fb37d45cb83d9d2916a73e0c3aa9b8552746c9e01fd7cfd612823db8aa3` |

These daemons are the existing pa3q ZL1 builds with their embedded module's
vermagic changed from `S938BXXSEDZL1` to `S938NKSUEDZL7`. The standalone
`.ko` files in `kernelsu/` are retained for auditing. Static audit against
the recovered EDZL7 `vmlinux` found all undefined symbols present (248 for
KernelSU, 233 for KernelSU-Next, 230 for BakaSU) and zero missing symbols.
All three daemons are device-tested on EDZL7.

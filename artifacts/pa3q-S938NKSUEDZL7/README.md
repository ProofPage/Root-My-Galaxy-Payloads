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
| KernelSU 3.2.5 | `ksud-pa3q-S938NKSUEDZL7-325-kdp` | 3597664 | `c88a25a7423dfe37f93abb414e5be379e663e5de4ecc1d4c8fd2099f382440a1` |
| KernelSU 3.3.1 | `ksud-pa3q-S938NKSUEDZL7-331-kdp` | 3752304 | `19bd0786e1d9027479bbcc3863b070eb0d5da04a72b0fc94245a35df2ea8774f` |
| KernelSU 3.3.0 | `ksud-pa3q-S938NKSUEDZL7-330-kdp` | 3714792 | `973559aa41b9d498bb6fdc8877aa76ebeac36bd8d8cfd1ead528e6adc6f7f982` |
| KernelSU-Next 3.5.0 | `ksud-next-pa3q-S938NKSUEDZL7-kdp` | 4377384 | `5817acda758d8a6f33f1193e033c4921a043454ad719a798768c59ec4533ef97` |
| KernelSU-Next 3.4.0 | `ksud-next-pa3q-S938NKSUEDZL7-340-kdp` | 4231776 | `5ad9d17ae47934551864ba5b3d82c8fe77b8752dee782ae5873c7b30ac583fc7` |
| KernelSU-Next 3.3.0 | `ksud-next-pa3q-S938NKSUEDZL7-330-kdp` | 3858872 | `4366bf160a465577ff64ffd9dc2a933aff33dcd60b2a3000b2c197f79cc9a27c` |
| KernelSU-Next 3.4.2 | `ksud-next-pa3q-S938NKSUEDZL7-342-kdp` | 4284584 | `9e10f8339967a0440e913548b41d3dee8cccb5152ac52720a3f6a4ab30eeb028` |
| BakaSU 1.0.0 | `ksud-rsksu-pa3q-S938NKSUEDZL7-kdp` | 4588344 | `8d54797ffbebd0a37c533a3f71f0c6626bca531e80b83d7ba5deba07073b4768` |
| FinaSU 2.3.1 | `ksud-finasu-pa3q-S938NKSUEDZL7-kdp` | 6284672 | `01da290988020d02bbd8044ca0052167bc9412a056ad57af43963a4ca14a4e31` |
| KazeSU 1.0.2 | `ksud-kaze-pa3q-S938NKSUEDZL7-kdp` | 4850256 | `19efd32add76a0282a2f8b395250e7493c414650c3d63e91917e40abb22b474e` |
| FinaSU 2.3.2 | `ksud-finasu232-pa3q-S938NKSUEDZL7-kdp` | 6292608 | `51a53df9ebb5d78add303405269635a84cf032ea90724677f921593ae3ad5fac` |

The KernelSU 3.3.2 and KernelSU-Next 3.4.2 daemons are the existing pa3q ZL1 builds with their
embedded module's vermagic changed from `S938BXXSEDZL1` to `S938NKSUEDZL7`;
the KernelSU-Next 3.5.0 daemon is a fresh build from KernelSU-Next `v3.5.0`
(`11c5ff88`) with `kernelsu/patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch`
applied, and the BakaSU 1.0.0 daemon is a fresh build from Baka-SU/BakaSU `fb554f3`
(patch `kernelsu/patches/BakaSU-v1.0.0-samsung-kdp-rkp-defex.patch`), both with the EDZL7
release header substituted. The standalone
`.ko` files in `kernelsu/` are retained for auditing. Static audit against
the recovered EDZL7 `vmlinux` found all undefined symbols present (248 for
KernelSU, 254 for KernelSU-Next, 257 for BakaSU) and zero missing symbols.
The KernelSU and KernelSU-Next daemons are device-tested on EDZL7; the BakaSU
1.0.0 pair is compiled and symbol-audited against the EDZL7 vmlinux.

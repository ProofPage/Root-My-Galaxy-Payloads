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
| KernelSU-Next 3.5.0 | `ksud-next-pa3q-S938NKSUEDZL7-kdp` | 4377384 | `3f4c5f94fd97d44bf8478d8f2a470228b80b6794ca86506dc8a2c129facc495e` |
| KernelSU-Next 3.4.0 | `ksud-next-pa3q-S938NKSUEDZL7-340-kdp` | 4231744 | `00f3a22dd2c3fc6b4246394f37455192a5670a52a707ebce670aa4518a4e2e75` |
| KernelSU-Next 3.3.0 | `ksud-next-pa3q-S938NKSUEDZL7-330-kdp` | 3859000 | `18cc2176793c4861a02bc3d740240b4d30d31ef7a008586972a83f8a8ee51bb9` |
| KernelSU-Next 3.4.2 | `ksud-next-pa3q-S938NKSUEDZL7-342-kdp` | 4283544 | `12f38a29b50a8efc508327a6733015708f3e2d6cec42f8951f91e7d9d263dbc9` |
| BakaSU 1.0.0 | `ksud-rsksu-pa3q-S938NKSUEDZL7-kdp` | 4575032 | `183a239b8737b53dfb94a5161619f1a2b339bb1301ccfbb3943408fc2e926861` |
| FinaSU 2.3.1 | `ksud-finasu-pa3q-S938NKSUEDZL7-kdp` | 6284800 | `31151c05454ce1d95fe15aadbbf05b9977963eeca1bd15a6f80f760a8c2a7fde` |
| KazeSU 1.0.2 | `ksud-kaze-pa3q-S938NKSUEDZL7-kdp` | 4850256 | `a2ee8124df67e75d70fe77c569c4d9b87c834a1163d23dbcb39ca07bcad8d57c` |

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

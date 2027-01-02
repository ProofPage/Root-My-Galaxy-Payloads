# SM-S938N / S938NKSUEDZL7 (pa3q) CVE-2026-98260 port

This record covers the Korean Galaxy S25 Ultra firmware
`S938NKSUEDZL7` (`SM-S938N`, KOO).

## Identity

```text
model: SM-S938N
region: KOO
AP/PDA: S938NKSUEDZL7
CSC: S938NOKREDZL7
CP: S938NKSUEDZL7_CP37778394
display build: CP2A.260605.016.S938NKSUEDZL7
Android: 17 (SDK 37)
security patch: 2026-12-05
system fingerprint: samsung/pa3qksx/qssi_64:17/CP2A.260605.016/S938NKSUEDZL7:user/release-keys
kernel release: 6.6.127-android15-8-p51d15ae-abogkiS938NKSUEDZL7-4k
```

## Kernel image

```text
boot.img size: 101122048
boot.img SHA-256: 9686afc3ff0330250c99852c0384b9156249e13e3f7be3fa653e3247c9cb4dc0
kernel size: 39115264
kernel SHA-256: e4532af0ab9b36962b1c39bc5288bb664301de34dd0279ff655a590b7aa3f0af
ARM64 Image text_offset: 0x0
ARM64 Image size: 0x27f0000
ARM64 Image flags: 0xa
```

The kernel is `6.6.127-android15-8-p51d15ae`, the same commit as the
existing pa3q DZL1/DZL3/DZK6 profiles, but it is a distinct build string.
The recovered ELF PT_LOAD base is `0xffffffc080000000`; the raw BTF blob
is `[0x18aca6c, 0x1ecd6b6)` (6425674 bytes).

## Exploit profile

The full symbol and BTF derivation is recorded in
[`../src/targets/pa3q-S938NKSUEDZL7/port-report.md`](../src/targets/pa3q-S938NKSUEDZL7/port-report.md).
The resulting `profile.h` uses:

```text
page_offset       0xffffff7f80000000
timer_link        0xffffffc080196acc   do_timer_create+0xa8
cred_link         0xffffffc0800e49c8   prepare_creds+0x20
task_alloc_link   0xffffffc0800acc74   copy_process+0xcf8
selinux_state     0xffffffc0825a0810   enforcing at offset 0
root_user         0xffffffc08235f220
init_user_ns      0xffffffc08235ef90
init_groups       0xffffffc082360780
init_ucounts      0xffffffc082360d18
task_struct.cred  0x820
sizeof(task_struct) 0x12c0
sizeof(cred)      0xb8
sizeof(k_itimer)  0x108
k_itimer.it       0x78
```

The EDZL7 `cred_jar_ro` KDP cache is created with object size `0xd8` and
`SLAB_HWCACHE_ALIGN`, giving `bytes_req = 0xd8` and `bytes_alloc = 0x100`.
The timer source therefore uses `CRED_REQ_KDP = 0xd8` and
`CRED_ALLOC_KDP = 0x100`, not the DZL1 template's `0xd0`.

The P0 table was regenerated from the EDZL7 Image at probe `0x1f0000`; it
differs from DZL1 at slide `0x1a0000`.

## Artifact

```text
path: artifacts/pa3q-S938NKSUEDZL7/cve-2026-98260-app.so
size: 4448408 bytes
sha256: 3b1eefcc73431dab4f7b76b79081beedd39a4df8cb44b5b7b8a942b0d542138a
toolchain: Android NDK r29, clang 21.0.0
```

## KernelSU flavours

The feed carries one entry per flavour for `SM-S938N` and the exact EDZL7
kernel release:

| Flavour | Payload id | Daemon | Size | SHA-256 |
| --- | --- | --- | ---: | --- |
| KernelSU 3.3.2 | `pa3q-S938NKSUEDZL7-cve-2026-98260-ksu` | `kernelsu/ksud-pa3q-S938NKSUEDZL7-kdp` | 3976728 | `92cc22cf0f144e39de08778c95c58e58b9b05da60db843f6fb60bd4494fcfdc1` |
| KernelSU 3.2.5 | `pa3q-S938NKSUEDZL7-cve-2026-98260-ksu325` | `kernelsu/ksud-pa3q-S938NKSUEDZL7-325-kdp` | 3597664 | `c88a25a7423dfe37f93abb414e5be379e663e5de4ecc1d4c8fd2099f382440a1` |
| KernelSU 3.3.1 | `pa3q-S938NKSUEDZL7-cve-2026-98260-ksu331` | `kernelsu/ksud-pa3q-S938NKSUEDZL7-331-kdp` | 3752304 | `19bd0786e1d9027479bbcc3863b070eb0d5da04a72b0fc94245a35df2ea8774f` |
| KernelSU 3.3.0 | `pa3q-S938NKSUEDZL7-cve-2026-98260-ksu330` | `kernelsu/ksud-pa3q-S938NKSUEDZL7-330-kdp` | 3714792 | `973559aa41b9d498bb6fdc8877aa76ebeac36bd8d8cfd1ead528e6adc6f7f982` |
| KernelSU-Next 3.5.0 | `pa3q-S938NKSUEDZL7-cve-2026-98260-ksun` | `kernelsu/ksud-next-pa3q-S938NKSUEDZL7-kdp` | 4377384 | `5817acda758d8a6f33f1193e033c4921a043454ad719a798768c59ec4533ef97` |
| KernelSU-Next 3.4.0 | `pa3q-S938NKSUEDZL7-cve-2026-98260-ksun340` | `kernelsu/ksud-next-pa3q-S938NKSUEDZL7-340-kdp` | 4231776 | `5ad9d17ae47934551864ba5b3d82c8fe77b8752dee782ae5873c7b30ac583fc7` |
| KernelSU-Next 3.3.0 | `pa3q-S938NKSUEDZL7-cve-2026-98260-ksun330` | `kernelsu/ksud-next-pa3q-S938NKSUEDZL7-330-kdp` | 3858872 | `4366bf160a465577ff64ffd9dc2a933aff33dcd60b2a3000b2c197f79cc9a27c` |
| KernelSU-Next 3.4.2 | `pa3q-S938NKSUEDZL7-cve-2026-98260-ksun342` | `kernelsu/ksud-next-pa3q-S938NKSUEDZL7-342-kdp` | 4284584 | `9e10f8339967a0440e913548b41d3dee8cccb5152ac52720a3f6a4ab30eeb028` |
| BakaSU 1.0.0 | `pa3q-S938NKSUEDZL7-cve-2026-98260-rsksu` | `kernelsu/ksud-rsksu-pa3q-S938NKSUEDZL7-kdp` | 4588344 | `8d54797ffbebd0a37c533a3f71f0c6626bca531e80b83d7ba5deba07073b4768` |
| FinaSU 2.3.1 | `pa3q-S938NKSUEDZL7-cve-2026-98260-finasu` | `kernelsu/ksud-finasu-pa3q-S938NKSUEDZL7-kdp` | 6284672 | `01da290988020d02bbd8044ca0052167bc9412a056ad57af43963a4ca14a4e31` |
| KazeSU 1.0.2 | `pa3q-S938NKSUEDZL7-cve-2026-98260-kaze` | `kernelsu/ksud-kaze-pa3q-S938NKSUEDZL7-kdp` | 4850256 | `19efd32add76a0282a2f8b395250e7493c414650c3d63e91917e40abb22b474e` |
| FinaSU 2.3.2 | `pa3q-S938NKSUEDZL7-cve-2026-98260-finasu232` | `kernelsu/ksud-finasu232-pa3q-S938NKSUEDZL7-kdp` | 6292608 | `51a53df9ebb5d78add303405269635a84cf032ea90724677f921593ae3ad5fac` |

FinaSU 2.3.1 is a fresh build from LyraVoid/FinaSU `v2.3.1`
(`2348cf05`) with `kernelsu/patches/FinaSU-v2.3.1-samsung-kdp-rkp-defex.patch`
applied (the Samsung KDP/RKP/DEFEX delta), the module built with the EDZL7
kernel release header substituted (BTF included, 274 undefined symbols audited
against the EDZL7 vmlinux, zero missing) and embedded in its ksud
(`2.3.1 (uapi: 7)`). The module is built with `KSU_EXPECTED_SIZE2=0x2cc`,
`KSU_EXPECTED_HASH2=2d89b50aaf1db013c2b6738f973f48b62ea21a3a8d7216bfec3521065d448458`
and `KSU_SECOND_SIGNATURE_RELEASE=1`: that is the FinaSU manager's release
signing certificate (the DER of the v2 signature block of
`FinaSU_v2.3.1_33499-release.apk`, size 716 bytes), without which the kernel
does not recognise the installed FinaSU manager, never installs its driver fd,
and the manager reports "not installed".

FinaSU 2.3.2 is a fresh build from LyraVoid/FinaSU `v2.3.2` (`5ad680c3`) with
`kernelsu/patches/FinaSU-v2.3.2-samsung-kdp-rkp-defex.patch` applied (the same
Samsung KDP/RKP/DEFEX delta as the 2.3.1 patch, with the two changes the v2.3.2
tree needed: the tp_marker include moved above the changed include block, and
the `__nocfi`/execveat/setresuid-by-table-address hardening kept). The module
is built with the EDZL7 kernel release header (BTF included, 274 undefined
symbols audited against the EDZL7 vmlinux, zero missing), the same manager
certificate arguments as 2.3.1 (`KSU_EXPECTED_SIZE2=0x2cc`,
`KSU_EXPECTED_HASH2=2d89b50a…`, `KSU_SECOND_SIGNATURE_RELEASE=1`, the v2.3.2
APK signs with the same release key), and embedded in its ksud (`2.3.2 (uapi: 7)`).
It is a sibling of the 2.3.1 entry (`pa3q-…-finasu232`, version 2.3.2). Compiled
and symbol-audited against the EDZL7 vmlinux.

KazeSU 1.0.2 is a fresh build from KazeSU/KazeSU `v1.0.2`
(`6b9209f5`, a SukiSU Nova-derived tree) with
`kernelsu/patches/KazeSU-v1.0.2-samsung-kdp-rkp-defex.patch` applied (the Samsung
KDP/RKP/DEFEX delta reworked for that tree: KDP/DEFEX compat sources, KDP cred
release in tp_marker, the RKP kretprobe/kprobe fallbacks in syscall_hook_manager
with ksu_handle_setresuid(old, new), int-returning ksu_syscall_table_hook that
leaves the dispatcher disabled and the sys_enter tracepoint unarmed on refusal,
and the selinux_hide kprobe routes for write_op/status-open/setprocattr), the
module built with the EDZL7 kernel release header substituted (BTF included,
265 undefined symbols audited against the EDZL7 vmlinux, zero missing; KazeSU
version 35418 = 30000 + commits + 996) and embedded in its ksud
(`1.0.2 (uapi: 7)`). KazeSU's Kbuild already pins its manager certificate
(0x51c / `d91ed440…` for `com.kazesu.manager`) so no signature arguments are
passed. The pair is compiled and symbol-audited against the EDZL7 vmlinux.

The KernelSU and KernelSU-Next 3.4.2 daemons were made by extracting the module embedded in each pa3q ZL1
daemon, replacing the `S938BXXSEDZL1` vermagic substring with
`S938NKSUEDZL7` (same length), and recompressing the module into the same
asset slot. The KernelSU-Next 3.5.0 pair is a fresh build from KernelSU-Next
`v3.5.0` (`11c5ff88`) with `kernelsu/patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch`
applied, and the BakaSU 1.0.0 pair is a fresh build from Baka-SU/BakaSU
`fb554f3` with `kernelsu/patches/BakaSU-v1.0.0-samsung-kdp-rkp-defex.patch`
applied; both were built with the EDZL7 kernel release header substituted. The standalone modules are in `kernelsu/` as
`android15-6.6_kernelsu*-pa3q-S938NKSUEDZL7-kdp.ko`.

Audit against the recovered EDZL7 `vmlinux` (manual-relocation modules,
zero `__versions` entries):

```text
KernelSU:       248 undefined symbols, 0 missing from target, 0 CRC mismatches
KernelSU-Next:  254 undefined symbols, 0 missing from target, 0 CRC mismatches
BakaSU:         257 undefined symbols, 0 missing from target, 0 CRC mismatches
```

Offline validation passed, and the payload with all three KernelSU flavours
is device-tested on `SM-S938N` running `S938NKSUEDZL7`.

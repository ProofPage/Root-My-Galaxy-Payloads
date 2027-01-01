# Port report: pa3q-S938NKSUEDZL7 (CVE-2026-98260 / SamTimer)

## 1. Target identity

- Device: Samsung Galaxy S25 Ultra Korea (`SM-S938N`, codename `pa3q`)
- AP/PDA: `S938NKSUEDZL7`
- CSC: `S938NOKREDZL7`
- CP: `S938NKSUEDZL7_CP37778394`
- Display build: `CP2A.260605.016.S938NKSUEDZL7`
- Android: 17 (SDK 37), security patch `2026-12-05`
- System fingerprint: `samsung/pa3qksx/qssi_64:17/CP2A.260605.016/S938NKSUEDZL7:user/release-keys`
- Kernel release: `6.6.127-android15-8-p51d15ae-abogkiS938NKSUEDZL7-4k`

The boot image was decompressed from `boot.img.lz4` in the AP tar:

```text
boot.img size: 101122048
boot.img SHA-256: 9686afc3ff0330250c99852c0384b9156249e13e3f7be3fa653e3247c9cb4dc0
kernel size: 39115264
kernel SHA-256: e4532af0ab9b36962b1c39bc5288bb664301de34dd0279ff655a590b7aa3f0af
ARM64 Image text_offset: 0x0
ARM64 Image size: 0x27f0000
ARM64 Image flags: 0xa
```

## 2. Recovered symbols and BTF

`vmlinux-to-elf` recovered a symbolized AArch64 ELF with PT_LOAD base
`0xffffffc080000000` and 110942 symbols. The raw BTF blob was validated at
`[0x18aca6c, 0x1ecd6b6)` (6425674 bytes).

The target is built from the same `p51d15ae` kernel commit as the existing
pa3q profiles, so the key symbol offsets agree with the reference. Every
value below was nevertheless re-read from the EDZL7 ELF:

| Use | Symbol / derivation | Offset from `0xffffffc080000000` |
| --- | --- | ---: |
| `STATIC_TIMER_SITE` | `do_timer_create+0xa8`, return address after `bl kmem_cache_alloc` | `0x00196acc` |
| `CRED_SITE_STATIC` | `prepare_creds+0x20`, return address after `bl kmem_cache_alloc` | `0x000e49c8` |
| `TASK_SITE_STATIC` / `TASK_ALLOC_LOW21` | `copy_process+0xcf8`, return address after `bl kmem_cache_alloc_node` | `0x000acc74` |
| `SELINUX_STATE_STATIC` | `selinux_state` + `offsetof(selinux_state, enforcing)` (`0x0`) | `0x025a0810` |
| `ROOT_USER_STATIC` | `root_user` | `0x0235f220` |
| `INIT_USER_NS_STATIC` | `init_user_ns` | `0x0235ef90` |
| `INIT_GROUPS_STATIC` | `init_groups` | `0x02360780` |
| `INIT_UCOUNTS_STATIC` | `init_ucounts` | `0x02360d18` |
| `SYSTEM_UNBOUND_WQ_STATIC` | `system_unbound_wq` | `0x0233ac60` |
| `UMH_EXEC_WORK_STATIC` | `call_usermodehelper_exec_work` | `0x000d1a94` |
| `ANON_PIPE_BUF_OPS_STATIC` | `anon_pipe_buf_ops` | `0x01278148` |
| `PANIC_ON_WARN_STATIC` | `panic_on_warn` | `0x0233ac0c` |
| `KDP_ENABLE_STATIC` | `kdp_enable` | `0x01847fe0` |
| `CREDS_FAST_HASH_STATIC` | `creds_fast_hash` | `0x02624f80` |

Disassembly checks:

```text
do_timer_create  @ 0xffffffc080196a24
  +0xa4: bl kmem_cache_alloc
  +0xa8: cbz x0, ...            <- STATIC_TIMER_SITE = 0xffffffc080196acc

prepare_creds    @ 0xffffffc0800e49a8
  +0x1c: bl kmem_cache_alloc
  +0x20: mov x19, x0            <- CRED_SITE_STATIC = 0xffffffc0800e49c8

copy_process     @ 0xffffffc0800abf7c
  +0xcf4: bl kmem_cache_alloc_node
  +0xcf8: mov x19, x0           <- TASK_SITE_STATIC = 0xffffffc0800acc74
```

## 3. profile.h values (BTF v4 blob, 308 bytes)

| Field | Value | Source |
| --- | ---: | --- |
| `page_offset` | `0xffffff7f80000000` | pa3q linear-map base (P0 page offset) |
| `timer_link` | `0xffffffc080196acc` | `do_timer_create+0xa8` |
| `cred_link` | `0xffffffc0800e49c8` | `prepare_creds+0x20` |
| `selinux_link` | `0xffffffc0825a0810` | `selinux_state.enforcing` |
| `user_ns` | `0xffffffc08235ef90` | `init_user_ns` |
| `root_user` | `0xffffffc08235f220` | `root_user` |
| `groups` | `0xffffffc082360780` | `init_groups` |
| `ucounts` | `0xffffffc082360d18` | `init_ucounts` |
| `task_alloc_link` | `0xffffffc0800acc74` | `copy_process+0xcf8` |
| `task_cred` | `0x820` | BTF `task_struct.cred` |
| `task_struct_size` | `0x12c0` (4800) | BTF `sizeof(struct task_struct)` |
| `cred_uid` | `0x8` | BTF `cred.uid` |
| `kitimer_node` | `0x78` | BTF `k_itimer.it` union |
| `kitimer_size` | `0x108` | BTF `sizeof(struct k_itimer)` |
| `cred_size` | `0xb8` (184) | BTF `sizeof(struct cred)` |
| `cred_cap_inh/perm/eff/bset/amb` | `0x30/0x38/0x40/0x48/0x50` | BTF `struct cred` |
| `cred_off_security/user/user_ns/ucounts/groups` | `0x80/0x88/0x90/0x98/0xa0` | BTF `struct cred` |

The emitted v4 blob has flags `0x1` (`recommend_shizuku`) and matches the
reference pa3q blob outside the 128-byte release string.

## 4. Structure layouts verified from EDZL7 BTF

```text
sizeof(struct task_struct) = 0x12c0
task_struct.cred           = 0x820
task_struct.real_cred      = 0x818
task_struct.usage          = 0x40
task_struct.prio           = 0x84
task_struct.normal_prio    = 0x8c
task_struct.sched_task_group = 0x348
task_struct.pi_lock        = 0x90c
task_struct.pi_waiters     = 0x920
task_struct.pi_top_task    = 0x930
task_struct.pi_blocked_on  = 0x938

sizeof(struct cred)        = 0xb8
cred.uid                   = 0x8
cred.securebits            = 0x28
cred.security              = 0x80

sizeof(struct k_itimer)    = 0x108
k_itimer.it                = 0x78

sizeof(struct page)        = 0x40
sizeof(struct pipe_buffer) = 0x28
pipe_inode_info.bufs       = 0xa8
selinux_state.enforcing    = 0x0
```

The workqueue offsets used by the UMH injection path were also rechecked
against EDZL7 BTF: `workqueue_struct.dfl_pwq = 0xb0`,
`pool_workqueue.pool = 0x0`, `.wq = 0x8`, `.work_color = 0x10`,
`.refcnt = 0x18`, `.nr_in_flight = 0x1c`, `.nr_active = 0x5c`,
`.max_active = 0x60`, `worker_pool.worklist = 0x28`, `.nr_idle = 0x3c`,
and `work_struct.data/entry/func = 0x0/0x8/0x18`. `subprocess_info` is
112 bytes with the same layout the timer source expects.

## 5. Target-specific timer changes

The following are not merely copied from the DZL1 reference:

- `timer.c` header and build labels identify `SM-S938N` / `S938NKSUEDZL7`.
- The Samsung KDP read-only credential cache was re-derived from
  `kdp_cred_init` at `0xffffffc081f32d6c`. It creates `cred_jar_ro` with
  object size `0xd8` and `SLAB_HWCACHE_ALIGN`, so the `kmem_cache_alloc`
  tracepoint records `bytes_req = 0xd8` and `bytes_alloc = 0x100`.
  The DZL1 template's single `CRED_ALLOC_KDP = 0xd0` did not describe this
  cache; the EDZL7 source uses `CRED_REQ_KDP = 0xd8` and
  `CRED_ALLOC_KDP = 0x100` and matches both trace fields separately.
- For comparison, `cred_init` creates `cred_jar` with object size `0xb8`
  and the same HWCACHE_ALIGN flag (`bytes_req = 0xb8`, `bytes_alloc = 0xc0`),
  while `init_posix_timers` creates `posix_timers_cache` with size `0x108`
  and no HWCACHE_ALIGN (`bytes_req = bytes_alloc = 0x108`).

`prepare_ro_creds()` returns the `cred_jar_ro` object, and both
`commit_creds()` and `override_creds()` store that return value directly
into `task->cred` (`task_struct+0x820`). Preferring the `0xd8/0x100` KDP
allocation is therefore targeting the live credential on this build.

## 6. P0 fingerprint

`p0_fingerprint.h` was generated from the exact EDZL7 raw Image with probe
offset `0x1f0000` (32 rows, 256 qwords, read-back verified). One row differs
from the DZL1 table:

```text
slide 0x1a0000: DZL1 word0 = 0x912654219000baa1
                EDZL7 word0 = 0x91245c219000baa1
```

This is why the table is regenerated rather than reused.

## 7. Build

The payload was compiled with Android NDK r29 (`clang 21.0.0`), matching
the toolchain recorded in the existing pa3q artifacts:

```text
build/pa3q-S938NKSUEDZL7/cve-2026-98260-timer   2213624 bytes
build/pa3q-S938NKSUEDZL7/cve-2026-43499-app.so  4448408 bytes
artifacts/pa3q-S938NKSUEDZL7/cve-2026-98260-app.so  4448408 bytes
SHA-256: 3b1eefcc73431dab4f7b76b79081beedd39a4df8cb44b5b7b8a942b0d542138a
```

The embedded `uhexec` is byte-identical to the pa3q reference
(`0a9db96c219b19f758dbb62b4f036a3a0a6a63eb69545a75555a7d4d285c5be0`).

## 8. Validation status

Offline checks passed: ELF symbol/section validation, BTF layout checks,
tracepoint size derivation, P0 read-back, and a clean NDK build. The
payload and all three KernelSU flavours are device-tested on a physical
`SM-S938N` running EDZL7.

The app payload stages the SamTimer binary and `uhexec`, then expects a
KernelSU late-load helper at `/data/local/tmp/ksud-s25u-kdp` (normally
staged by Root My Galaxy). Three daemon artifacts for this release are
published beside the exploit:

- `kernelsu/ksud-pa3q-S938NKSUEDZL7-kdp` (KernelSU 3.3.2)
- `kernelsu/ksud-next-pa3q-S938NKSUEDZL7-kdp` (KernelSU-Next 3.4.2)
- `kernelsu/ksud-rsksu-pa3q-S938NKSUEDZL7-kdp` (BakaSU 4.2.0-rc3)

Each was made from the corresponding pa3q ZL1 daemon by replacing the
embedded module's `S938BXXSEDZL1` vermagic with `S938NKSUEDZL7` (same
length) and recompressing the module into the same asset slot. Static
audit against the EDZL7 `vmlinux` found zero missing symbols for all three
(248 / 233 / 230 undefined symbols respectively, zero `__versions`
entries, as required for the manual-relocation loader). Hardware load on
EDZL7 is device-tested.

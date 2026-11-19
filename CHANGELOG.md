# Changelog

## 1.0.0 - 2026-11-19

First release.  The whole 2026-11-13..11-19 development is squashed into
this single version - per convention there are no intermediate releases.

### Added

- **Fake-trophy data pipeline for SceShellUI (offline PSN console).**
  A dmap-only engine (no ptrace, no injected code in the host) that
  substitutes level/progress/tier and the pt/gd/sv/br counters of the
  trophy UI through four cooperating layers, all host-independent
  (module-relative rel/disp, one build arms every host):
  - **Merge cave (mf)** - `GetUserRecordLocalQuery.Execute` last-T2-store
    seam (TrophyAccessor `.text`) redirected into the RW padding page
    (0xFFC00): fake-or-copy enforcement of lvl/prog/tier + counts on
    EVERY query, race-free against cache churn, plus the slot-7 live
    accountId pointer (R23/R25 lessons).
  - **Single-tier producer cave (mf2)** - `sub_3ECD0` fresh-record seam
    (0xFFD00): records born for the trophy app/profile carry the fake
    immediately, klass teach via TA's own runtime slot.
  - **SH slot-hook** - the GetOrCreate funnel PLT slots (UserRecord
    0x104E98 / TitleRecord 0x104F18) redirected into stubs in the TA
    padding (0xFFB00/0xFFB78): records are born with the fake fields
    already applied (enable + fake image in the SH block, transparent
    passthrough on klass mismatch / enable=0).
  - **Cache fake (v5-b)** - the ticker walks the live ObjectCache ring
    and enforces the fake on the cached UserRecord objects themselves
    (learned klass, per-slot on/off/revert, learned-real store for
    restores).
- **First-call fake (early arm).**  The init marker ("ObjectCache
  populated") fires ON the first query, so marker-gated arming left the
  first response real.  mf/mf2 are now armed the moment the host is
  found - during the hold too (static .text seams, inert caves) - and
  the configured fake is mirrored into the block + the SH enables are
  raised during the hold: the FIRST UI query already returns the fake,
  and records born after the slot redirect carry it from birth.
  Hold-time install retries are capped (30) so a permanently mismatching
  seam cannot spam the log.
- **Cave watchdog (`wd_*`) - lost-X self-heal (live-confirmed).**
  VERDICT (2026-11-19): the arm-time kernel_mprotect(RWX) writes the X
  bit only into the leaf PTE; a page rebuild under memory pressure
  (page-out/page-in / laundry of clean pages / superpage demote) returns
  the page with the vm_map_entry prot - RO+NX - and the first fetch of a
  cave faults exactly at its E9 target (both pre-release SceShellUI
  SIGSEGVs hit IP = cave+0; the SH stub on the SAME page had been
  executed minutes earlier).  Confirmed live: `wd pid=59: mf page PTE
  lost X (pte=8000000888bb3465)` at t=42 - the same physical frame the
  arm-time baseline logged NX=0 at t=11 - healed within one 100 ms tick,
  the exact over-Apply repro passed without a crash.  `proc_getpte`
  (procio.h) returns the leaf PTE (present/RW/PS/NX; `proc_getpaddr` is
  a thin wrapper).  Every tick (hold included) the watchdog probes the
  TA cave page 0xFF000 and the NE cave page 0x94000 and re-asserts RWX
  when NX is back or the page is not resident, and byte-compares the mf
  cave, mf2 cave, SH stubs (clamped to their regions) and the NE
  tramp/body against arm-time reference copies, restoring verbatim on
  drift.  Rate-limited logging (first + every 100th run).  Arm-time
  baselines `leaf pte=... NX/RW/PS` are logged after every cave
  mprotect.
- **NE patch-on-decrypt** - libNativeExtensions decrypt-seam cave
  (0x94700/0x94780 + slot block): Hermes offline-gate signatures are
  located in the DECRYPTED RNPS bundle buffer and reported through slots;
  the payload applies the byte patches (P40025 level/tier gate,
  P40013) before Hermes ever executes the bundle.  JWFAST prober
  (100 ms) re-patches every fresh HBC copy (idempotent, header-sanity
  gated).
- **Hold / init-marker flow.**  Patchers wait for the primary-init
  marker (ObjectCache seen populated, or /rescan) with the marker tick
  running the install inline; SH stubs and (since this release) mf/mf2
  are armed during the hold.  10 Hz ticker: cheap chain probe per tick,
  full ring walk on change / desired-state move / 5 s safety interval.
- **ISA parity stub (Fix C)** - idempotent per-tick offline stub
  (`IsServerAvailable` -> `xor eax,eax; ret`) for
  libSceNpTrophy(2).sprx, matching kstuff's patch so both engines can
  coexist; re-arms on lib reload, host marked dead after 30 consecutive
  JWFAST failures (Fix B), engine-port liveness probe instead of the
  stale pidfile (Fix A).
- **Crash-catcher (500 ms)** - on the death of a previously-live armed
  host it captures the kernel log + fresh coredumps BEFORE the console
  reboots, with a command/write-age timeline; one capture per death
  (kill() liveness probe restores eligibility - the host table keeps
  dead pids, so membership-based purging re-captured the same death on
  every cooldown).
- **`/ccdump`** - full runtime snapshot for before/after diffs: cf
  state, per-host seams (live bytes), the cave-page leaf PTE + wd
  counters (`cave page pte=... NX/RW/PS wd_x=[..] wd_b=..`), the full
  ObjectCache ring with decoded keys, the whole TA RW page and the NE
  cave+slot block.
- **Web control** (`:5917` full / `:5919` auto): /set slots (clamped),
  //calc auto-level, //real learn, //restore, /rescan, /ccdump, /quit;
  config/real persisted in /data/TrophyInfo.

### Fixed

- **mf2 seam off-by-one** - the E9 displacement must be computed from
  seam+5 (where the CPU resumes), not seam+6 (jumped to cave-1 = zero
  page -> SIGSEGV on the first over-Apply fetch); the adopt path now
  verifies the target the way the CPU does and heals a stale 1.0.0-dev
  seam automatically.
- **Post-game SceShellUI SIGSEGV** - root cause was the lost-X PTE
  rebuild above (not byte corruption: capstone/IDA scans proved zero
  static references into the cave region, and the live watchdog session
  showed zero byte drifts); fixed by the wd self-heal.
- **acc slot7 guard** - the accountId pointer is only stored when the
  slot-7 pad is raised by a SUCCESSFUL live-key refresh; a stale pointer
  must never reach the cave (R25).

### Notes

- Console is offline (PSN never reachable, fw 11.20, never updated): all
  feature/config state is local; diagnostics assume no server.
- Builds are user-driven (Linux VM, `./build.sh`); `BUILD_VERSION` is
  pinned to 1.0.0 (single-release convention).

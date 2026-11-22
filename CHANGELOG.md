# Changelog

## 1.0.1 - 2026-11-22

### Fixed

- **Wrong-account trophy edits (GitHub issue #1)**: `ti_home_root()`
  no longer returns the first `/user/home/<uid>` with trophy data. It
  now asks libSceUserService for the user the payload session belongs
  to, in this order:
  1. `sceUserServiceGetForegroundUser` (NID `eNb53LQJmIM`) - the
     active UI session user; `/user/home/<uid>` (uid as `%08x`) is
     used when the directory exists. The service answer is
     authoritative: if the current user's directory has no
     `trophy2/nobackup`, the payload reports "no trophy data"
     instead of editing another account's directory.
  2. `sceUserServiceGetLoginUserIdList` (NID `fPhymKNvK-A`,
     `uint32_t ids[4]`, empty slots `0xffffffff` - verified by
     disassembling the 11.20 sprx export: vector copy + 0xffffffff
     padding, rc 0 ok / 0x80960002 not-initialized) - first valid id
     whose home dir exists.
  3. Service unavailable: exactly one home dir with trophy data ->
     used (`source=single_dir`); several candidates -> first one with
     a loud `WRONG-ACCOUNT RISK` log (`source=fallback`).
  Resolution is by NID via `kernel_dynlib_resolve` (system sprx
  dynsym names are NID strings); `sceUserServiceInitialize`
  (NID `j3YMu1MVNNo`, NULL param = default prio 700) is called and
  the query retried once when the service reports 0x80960002.
  Selection is logged on change:
  `trophy home /user/home/<uid> source=... uid=<uid>`.
- `GET /api/ti/debug-home` now reports the detection state:
  `userService: {resolved, fg, ids[4], idsValid, home, source,
  matches, rc}` - this is the evidence an issue #1 reporter needs
  (what the service sees vs which home the payload picked).

### Added

- **Risk disclaimer modal** in the web UI (`assets/trophy-info.html`):
  shown before anything else until acknowledged with a button (no
  close icon; backdrop clicks and Escape are ignored). The
  acknowledgment is stored in a cookie (`ti_risk_ack`, one year), so
  the dialog does not appear again after it was accepted once. Text:
  any trophy editing is at your own risk, backups are
  required (a .bak copy is created automatically before the first
  change and can be refreshed with the Backup button), a damaged
  trophy file may be impossible to repair. Localized in all eight UI
  languages (en, ru, de, fr, it, es, ar, zh).
- **Per-reason error codes** (`TI_ERR_*` in ti_trophy.h):
  `NO_HOME -2, NO_FILE -3, NO_RECORDS -4, CORRUPT -5, NO_RECORD -6,
  STATE -7, TS -8, GEOM -9, IO -10` + `ti_err_str()` for logs.
  All ti_trophy APIs (progress load, unlock/edit/lock, all/batch,
  backup/restore) now return the reason instead of a bare -1.
- **Per-reason logging at the rejection point**: title_open logs the
  exact structural failure (too small / bad magic / page geometry /
  digest page N / directory / stream-vs-pages), ti_progress_load
  logs npwr+reason+path, patch failures log which check rejected
  (payload extent / id changed under us / summary preflight), write
  paths log open/patch/flush separately with errno.
- **Distinct HTTP status per reason** (`api_send_ti_error` in
  ti_api.c): no-home/no-file/no-records/record-missing -> 404,
  corrupt -> 422, locked state -> 409, bad ts -> 400, geometry/io ->
  500; message includes the operation and rc. `/api/ti/game` keeps
  rendering an empty game page for no-file/no-records (hasData
  false) and only fails hard on corrupt (422) / no-home (404).
  Unlock/edit/lock/backup/restore/import-target all map their
  reason; the old single "record missing or read-only" 500 is gone.
- **Parity summary writer for TRPTITLE.DAT** (`src/ti_trophy.c`) - the
  system UI now recounts per-game unlocked totals after tool
  unlocks/edits. Reference: the console's own write ceremony (organic
  home* backup deltas, `pair_analysis.py`), cross-checked one-to-one
  against an independent reference writer - two independent
  sources, one semantics. Every `title_patch_record` call now runs:
  - **Canary (preflight, before any mutation)** - the summary bitmap
    bit (0x600 @+0x70) AND the group bitmap bit (0x700 @+0x30) must
    match the record's `state&1`; mismatch aborts the write with a
    log line. Files already damaged by the pre-parity writer (earned
    records without bitmap bits) will abort by design - restore
    `TRPTITLE.DAT.bak` to repair them.
  - **Apply (after the 0x800 payload patch)** - 0x600: OR the id into
    bm@+0x70, and into the OR-only ghost shadow bm@+0x170 on earn
    (ghost bits are never cleared, console parity); 0x700: group
    bitmap OR + per-group stamp; 0x800 progress blob @+0x30..0x40
    copied from the 0x500 def for non-platinum records only.
  - **Last-unlock stamps recomputed, not raised** - summary
    ts@+0x30/+0x60 and group ts@+0x10 are recomputed as max(ts1) over
    ALL earned records (zeros and out-of-range ticks ignored), the
    console invariant "ts = max over earned". Raise-only would break
    it on date edits: the Ragnarok before/after pair lowers the stamps
    on mass re-dating (2075-SRTC -> real dates) exactly this way.
  - **Earned platinum shape 0x11/0x2000** (state/flags) - console
    parity (NPWR20188/53259, 100% sets), deliberately NOT the
    legacy 0x01/0x0 quirk; the console accepts both shapes.
  - All three write paths (single unlock/edit, `ti_set_all`,
    `ti_unlock_batch_ts`) go through `title_patch_record`, so the
    parity pass covers them automatically; every touched range is
    re-digested (`title_redigest`).
  - Intentionally NOT written (the console refreshes them on its own
    writes; a reference writer skips them too, and the console accepts
    its files):
    journal 0x2, 0x600 service ts @+0x20/+0x28 and derived byte+7,
    static sections 0x400/0x500.
- **Reference pair check** (local tooling) - byte-level
  validation of the writer logic against reference before/after pairs
  (`1\`): Sackboy NPWR19950 (0->24) reproduces the AFTER file
  byte-for-byte on all writer-owned fields; Ragnarok NPWR22392
  (12->48, 12 existing-date updates) matches except the single
  documented platinum-shape EXPECTED-DEVIATION above (flagged in the
  audit output, not counted as a diff).

### Changed

- Internal tool codenames removed from code comments and docs
  (`src/ti_trophy.c`, `src/ti_trophy.h`, `src/ti_ps4.h`,
  `src/ti_fake_mono.c`, `CHANGELOG.md`, `docs/PLAN.md`); references
  now say "reference writer" / "console-verified" instead.

## 1.0.0 - 2026-11-19

First release.  The whole 2026-11-13..11-19 development is squashed into
this single version.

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
  pinned to the release being built (1.0.1).

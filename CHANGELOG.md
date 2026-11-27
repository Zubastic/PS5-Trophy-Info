# Changelog

## 1.0.2

### Added

- **Config kill-switches** (config.json + runtime GET): `"hooks"`
  (default on; 0 = pure observer - no new installs, caves, slot hooks
  or ISA stubs; already-armed hooks are NOT torn down;
  `GET /hooks?v=0|1`), `"wire"` (default on; 0 = patches apply but the
  kstuff remote mlock is skipped; `GET /wire?v=0|1`), `"sh"` (default
  off; the diagnostics-only SH pad/body detour; `GET /sh?v=1` re-arms
  it at runtime).  The startup line reads
  `isa=%d hooks=%d wire=%d sh=%d`.
- **SDK call serialization** (`src/sdk_lock.[ch]`): the
  ps5-payload-sdk `kernel_*` primitives are a multi-syscall pipe
  protocol with NO thread-safety - interleaved calls from the engine's
  threads corrupt the pipe state (readers consume each other's fill or
  block in SYS_read forever; the full payload hung on its first
  deployment).  Every top-level SDK call now goes through one leaf
  mutex (`ti_sdk_*` wrappers; lock order g_hosts_mtx -> g_pt_mtx ->
  ti_sdk_mtx).
- **Kstuff gateway gate**: the kekcall handler checks the CALLER's
  credential and the SMP-proven kstuff client runs under a different
  authid than this engine, so every kekcall (readiness probe, remote
  mlock) runs inside `kstuff_gate_enter/leave`: the authid is swapped
  to the SMP-proven value for ONE op and restored (caps deliberately
  untouched); retry cadence 15 s while the gateway is down, so a
  boot-time race with the kstuff daemon is no longer a life sentence.
- **Diagnosability hardening**: O_NONBLOCK payload console pipes,
  ti_log writes the file record first, 30 s client socket timeouts,
  launcher stage counter, watchdog heartbeat (one log line per
  minute).
- **Tile section setting** (`tile_section` in settings.json +
  `?tileSection=0|1` on `/api/ti/settings` + a Settings-dialog
  checkbox): the home-screen launcher tile registers in the Games
  section (default, `applicationCategoryType` 0) or in the Programs
  menu (65536 - the shape dump-forge tiles register with); a change
  with the tile installed forces a reinstall, and the choice survives
  payload restarts.

### Changed

- **Wire rework**: every page that hosts engine code/data or carries a
  seam is mlocked in the TARGET's address space (kstuff remote-syscall
  gateway) BEFORE any byte is written and stays wired for the host's
  lifetime (`host_wire_locked`/`host_wire_x_locked` at every install
  site).  A wired page cannot be dropped by the page daemon, so it can
  never re-fault with stock bytes or zeros, and a foreign read of it
  never faults under the non-sleeping mdbg mutex; failures leave the
  installer gated ("could not retain hook pages; hooks not
  installed").  While the gateway is down mf/mf2 arm UNWIRED once
  every hosting page passed its own dmap residency check
  (`proc_getpaddr` refuses non-resident pages, so nothing is ever
  written blind), the wd byte watches guard the pages meanwhile, the
  gateway DOWN probe runs every 2 s, and a wd upgrade pass mlocks them
  the moment the gateway rises ("boot arm upgraded" in the log) - the
  boot no longer renders real zeros until the gateway rises.
  `wire_cache_drop_locked` releases the wire-cache entry when a lib
  unloads, so a reload re-wires honestly.
- **Entry-detour hook (the UR/TR GetOrCreate funnel)**: the PLT slots
  are NEVER written again - `TA_SLOT_UR`/`TA_SLOT_TR` keep the stock
  loader-written body VAs forever.  The hook is a 5-byte E9 at each
  GetOrCreate body entry (UR 0x33040, TR 0x33BD0) pointing into the
  RX-tail caves (0x75D00/0x75D80 - the same hot .text page as the
  mf/mf2 caves, wired at install): [displaced prologue 11B][inc dword
  [rip+SH_CNT_*]][jmp rel32 -> orig+11].  Event-only: the old
  slot-redirect wrapper (fake-copy + real-capture at the slot) is
  retired - mf2 fakes every fresh record at its producer, mf the
  merges, the cf ticker re-asserts the cached objects, real.json works
  from the stored values.  Safety gates (a bad patch can never be
  written): thunk signature check, prologue gate
  `55 48 8b ec 48 81 ec` + body[11] in {0x48,0x4C}, cave write +
  read-back verify, E9 write + read-back verify with stock-byte
  rollback, adopt path recovers the prologue from the cave body.
  Older-generation slot/stub artifacts (RX-tail stubs, RW-padding
  stubs) are healed back to the stock body from the saved SH_ORIG_*
  slots (which the zeroing does not touch).  wd rework: the slot watch
  now WANTS the stock body (any drift restores stock), the cave bodies
  and entry E9s get byte watches; `sh_restore` swaps the E9 for the
  saved stock bytes and never touches the slots.
- **SH pad/body detour parked by default** (config `"sh"`, default
  false): the detour is diagnostics-only (activation counters - the
  fake values come from mf/mf2/cf/rn, which stay live), and the
  kstuff-gate mlock could not be proven to protect the pad page, so by
  default the pad page carries NO engine bytes at all.  The pad/body
  pin retries on EVERY pass until the wire cache holds the page (a
  fresh dmap read proves residency immediately before the mlock -
  never lock a cold page; the first defer is logged once as "pad pin
  pending - kstuff gate not ready").  A runtime park heals armed hosts
  back to stock (entry bytes + NOP pad, entry first - a restored entry
  makes the pad inert even if the pad write fails);
  `sh_park_stale_locked` heals a stale detour left by an engine
  restart without a console reboot; silent on stock or foreign entries
  (a compiler never opens a function with a backwards jmp).  The park
  gate runs BEFORE the "hooks" kill-switch: parking removes engine
  bytes (a heal), it installs nothing, so it works in pure-observer
  mode too.
- **Teardown dehook**: when the trophy UI closes, ShellUI unmaps the
  RNPS app's modules and munmap wins over WIRE (mlock does not survive
  a mapping teardown).  After a TWO-tick handle-gone confirmation the
  engine proves the TA mapping is still ours (a seam still reads our
  E9 or the stub page reads our body) and unwinds the seams (mf/mf2,
  the three ReactNative seams, UR/TR slots); when the mapping is
  already gone the armed state is dropped WITHOUT writes - a stale VA
  another module may now own is never written blind.  The wd rehook
  loop gained a `map_ta==0` branch that polls (~1 s) for the module
  reload and re-resolves handle+base; the TA/RN bases are FORGOTTEN
  because the reload re-randomises them.  wd integrity backstop: an
  armed slot unreadable for three consecutive ticks, or whose value is
  neither our stub, 0, nor a body inside the TA image, releases the
  hooks instead of being re-pointed blind.  T1-stub zeroing re-reads
  the object header after the burst and a klass mismatch ("vanished
  mid-zero") means the object is never touched again.
- **ISA guard**: every cf tick, for every live host and before the
  hooked/sane gate, the `sceNpTrophySystemIsServerAvailable` fn pages
  (libSceNpTrophy2 / libSceNpTrophy) are WIRED through the
  remote-mlock gateway as soon as the dynlib handle resolves - mlock
  faults the page in inside the kernel (sleeps legally, no borrow), so
  kstuff's later fault-in read always lands on a resident page.  The
  guard runs on the JWFAST tick (it must also run in fwd mode and
  during the primary-init hold) and is additionally gated by
  `"hooks"`; `isa_patch_host_locked` remains the parity backstop.
- **Canonical record shape**: `ti_record_edit_ts` promotes
  unlocked-no-ts (0x10) records to the canonical organic 11.20 shape
  (state 0x11, flags 0x2000, ts1=ts2=unlock moment) - the old shape
  rendered as NOT earned in the console UI.
- **Display-sync**: the web grid and the engine's
  `unlocked_count`/`last_unlock_ts` earn on state bit0 only
  (`(state & 1) != 0`), matching the console-canonical rule; 0x10
  touched-not-earned records no longer show unlocked in the payload
  while the console shows them locked.  The PS4 export view keeps its
  own v1 semantics (0 = locked, 0x100 = unlocked) untouched.
- **UI**: the trophy dialog's "show JSON" window now opens ABOVE the
  dialog (`#json-modal` z-index raised above the dialog backdrop);
  the other showJson callers (settings dump, game JSON) are
  unaffected.

### Fixed

- **The proxied-exception SIGSEGV class is closed.**  The kernel
  executes a foreign mdbg read memop by BORROWING a thread of the
  target process; the borrowed context must not sleep, so a read
  needing a lazy page-in (or a borrow hitting a nonsleeping lock) is
  answered with a proxied SIGSEGV delivered to that innocent host
  thread (rip = libkernel_sys+0x2a7c, banner `proxied exception`).
  The last three foreign mdbg read sites are gone: the ISA-parity
  fault-in on the not-yet-resident IsServerAvailable page (the stub
  now waits for a dmap-proven residency and applies on the next tick),
  host_sane's cross-check leg (replaced by the PTE gate + dmap walk +
  an all-zero/all-0xFF plausibility check - map_mono points at the
  START OF TEXT, not an ELF header), and the adopt blob probe's mdbg
  leg (dmap-only now).  With zero foreign memops the class is closed
  completely, not just throttled.  /mem is a dmap walk; the pdump
  region filter accepts `prot & 5` (X-only module-text regions were
  silently dropped).
- **wd byte-watch coverage**: the SH_ORIG body-pointer qwords (a stale
  value would send the stub into a foreign body) and the
  runtime-computed seam patches (mf/mf2/NE; the installed E9 bytes are
  stashed at arm time as the reference - a lost pin had silently
  unhooked the path with stock bytes back and nothing watching).

### Removed

- **Dead ptrace-inject primitives** (~300 lines) from
  `ptrace_inject.h`: `pt_call`, `pt_call2`, `pt_mmap`, `pt_munmap`,
  `pt_msync`, `pt_syscall`, `pt_copyout`, `pt_getregs`/`pt_setregs`,
  `pt_step`/`pt_continue`, `pt_private_entry_rsp`, the `struct reg`
  fallback block and the mmap/munmap/msync defines - all served the
  retired remote-inject scheme (the last callers were deleted by the
  entry-detour rework).  The surviving header is the runtime ctl-write
  trio (`pt_attach`/`pt_copyin`/`pt_detach` + `pt_wait_stop` +
  `PTRACE_AUTHID`) used by `ctl_write_pt`.
- **Dead inject-path code** in `ti_fake_mono.c` (`hook_patch_bytes`,
  `install_worker*`) and the retired slot-redirect wrapper machinery
  (SH home installer, `find_libkernel_syms`, the wrapper's
  enable/fake/hid stub logic that read those fields; the SH block
  fields themselves are kept and zeroed at arm time).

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

First release.  Covers the 2026-11-13..11-19 development.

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
  - **Cache fake** - the ticker walks the live ObjectCache ring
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
  verifies the target the way the CPU does and heals a stale pre-release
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
  pinned to the release being built.

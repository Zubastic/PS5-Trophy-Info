# PS5 Trophy Info

Standalone PS5 payload for browsing, editing, backing up, and importing
trophy data from a web UI, with an optional in-process fake-profile engine.

Trophy Info is made for day-to-day trophy work on a jailbroken console: open
the web UI, pick a title, and read or edit its trophy records without
touching the console's trophy service while a game is running. The payload
also hosts a resident fake engine that can present a custom profile (level,
progress, tier, trophy counts) inside the system UI while the real save data
stays untouched.

![Trophy Info web UI - Profile tab with the fake engine](img/screenshot.png)

## Main Features

- Lists every game with trophy sets (`trophy2/nobackup/conf/NPWR*`) with
  per-game and overall progress in the sidebar header. Trophy counts come
  from the set config even when no progress file exists (no "0 of 0" rows),
  the list sorts by progress and then by name, and the first game opens
  automatically at start.
- Shows all trophies of a game by merging progress records (`TRPTITLE.DAT`)
  with metadata (`tropconf.json` / `tropmeta_<lang>.json` inside
  `TROPHY.UCP`): names, descriptions, and icons in 24 languages, earned and
  locked filters, and search. Trophies group by DLC and grade into
  collapsible sections, with flat/grouped and tile/list view modes that are
  remembered.
- Trophy dialog in the Game Compressor style: large 168px icon, name, grade
  badge and earn date in the bottom row, the full description, and actions.
  Earned trophies get a golden frame and tile highlight, locked trophies are
  dimmed, hidden trophies carry a crossed-out-eye badge next to the name, and
  dates render as a single line. The dialog can also show the raw JSON of a
  trophy (metadata record from `TROPHY.UCP` plus the save record).
- Icon cache: icons and covers load in the background (3 parallel downloads,
  visible requests are prioritized) and are cached in memory and IndexedDB
  (ArrayBuffer through FileReader - the PS5's old WebKit has no
  `blob.arrayBuffer()`), so nothing is downloaded again after a page reload.
  Without IndexedDB the cache degrades to memory-only.
- Game card: a compact button (icon + name) to the left of the search line
  opens the NPWR card with the cover, set id, set version, trophy counts per
  grade with colored badges, DLC groups, progress, and buttons for
  `Get All`, `Delete All Earnings`, `Backup`, `Restore`, and `View JSON`
  (full set JSON with copy, export to file, and file upload).
- Clean record operations on the v2 progress format (page-aware
  read-modify-write, see Notes):
  - Add an unlock with a date (empty = now).
  - Edit the earn date of an unlocked trophy with a second-precision picker
    or a separate Unix-timestamp field (the two stay in sync; records
    without a date can be dated later) without touching state or flags.
  - Delete earnings, single or all, mirroring the console's `ClearTrophy`.
  - `Get all` / backup `.bak` / restore run as single-pass batch operations
    (one file load, one fsync).
- Write protection: the tool answers HTTP 409 while a game is running
  (`sceSystemServiceGetAppIdOfRunningBigApp`); add `&force=1` to override.
- PS4 export support (Trophy v1): scan
  `EXPORT/TROPHY/<uid>_<NPWRxxxxx_00>_<NPWRxxxxx_00>/TRPTITLE.DAT` folders
  on USB or copied to the console, inspect states and dates, and import or
  convert them into a PS5 game (see `docs/PS4_IMPORT.md`).
- Large readable UI (1.5x fonts, 44px buttons/search/tabs), light and dark
  themes, 24 PS5 languages plus RTL with automatic language detection.
  Language and theme are remembered.
- Installs a home-screen launcher tile (PSTI50001; the settings dialog
  picks the section - Games by default or the Programs menu) and exposes
  a shutdown API.

## Fake Profile Engine

Both payload binaries host the same fake engine. The engine runs as its own
payload process and reaches into the system UI process only through the
primitives below:

- Recon finds the processes hosting `libmonosgen-2.0.sprx` and
  `Sce.Vsh.Np.TrophyAccessor.dll.sprx` (the PS5 system UI), resolves the
  mono runtime, and reads the live trophy cache chain.
- A small freestanding worker (embedded in the ELF, injected with the
  ptrace/AUTHID scheme) runs on the live mono runtime inside the host, and
  the engine ticker rewrites the cached profile fields - trophy counts,
  level, progress, tier - so every downstream reader sees a consistent fake.
  Level, progress, and tier can be recomputed from the faked counts with the
  official 2020 curve (bronze 15 / silver 30 / gold 90 / platinum 300
  points).
- Slot-hook mode reroutes the TrophyAccessor cache-fill entry points (the
  GetOrCreate PLT funnels - one loader-filled BSS slot per record class
  covers every creation path) to self-contained stubs, so a fake is
  applied at the moment a record is created - no monitoring loop, no heap
  races. Every stub fails safe: gates are checked before any dereference,
  and a wrong mapping degrades to a passthrough, never to a write or a
  crash. An earlier design kept the stubs in the per-host cave home (an
  anonymous RWX mapping); its pages are dirty-pinned (leaf-PTE A|M) at
  arm time and re-pinned by the watchdog every tick, so the kernel cannot
  discard them as "clean" anon pages and refill them with zeros - the
  failure mode behind the ShellUI SIGSEGV #10, where the
  devkit Target Manager's own debug read hit the dropped home page
  (its sibling #9 was the NX variant of the same window). The file-backed
  .text seams need a different belt:
  the file-page launder ignores leaf-PTE A|M, so
  those pages are COW-armed - one identical-bytes PT_IO store turns them
  into private dirty anon copies - and a seam that still drops refaults
  stock bytes (a benign unhook) and is rehooked by the watchdog. A
  body-entry gate belt was investigated and dropped: the UR funnel's
  body has only 12 bytes of front padding while the gate needs 13.
- First-call fake: the seams and caves are static, self-contained, and inert
  until called, so they are armed the moment a host is found - during the
  init hold too - together with the current fake block and the record
  creation enables. The trophy stack's very first cache fill already carries
  the fake, so the first trophies screen after boot renders the fake profile
  (the old "fake applies every other open" behaviour is gone).
- Safety gates: the engine waits for the KStuff handshake before scanning.
  The ReactNative bundle patcher (patch-on-decrypt) stays held until the
  trophy stack has completed its first clean initialization (a populated
  trophy cache, or a manual `GET /rescan`), so the console's first trophy
  pass runs on native code where it matters. KStuff's own offline stub is
  left untouched by default (config `isa` off).
- Cave watchdog: every engine tick (10 Hz), including the idle window after
  a game closes, the watchdog re-reads the leaf PTE of every patched page,
  re-asserts RWX, and byte-compares all caves, stubs, seams, and body
  pointers against reference copies (re-pin of the leaf-PTE A|M bits
  included; the cave-home pages are re-pinned every tick). The cave home
  is additionally dirty-pinned at arm time, so memory pressure cannot
  drop it in the first place - the Target-Manager SIGSEGV
  (crash #10) died exactly on that race. Memory pressure
  after a game silently strips the execute bit from patched pages or
  discards dmap-modified "clean" file pages (see Reverse-Engineering
  Milestones); the watchdog heals that within one tick, before anything can
  fetch a faulted cave.
- Crash-catcher: a 500 ms poller watches every host with armed patches. If
  one dies, the engine captures the evidence before the console can reboot:
  log stamps with time-since-last-command/write, fresh coredumps copied from
  `/devlog/system/sce_coredumps.0` into `/data/TrophyInfo/crash/`, and the
  kernel log ring via the local :10101 POST service. `GET /ccdump` snapshots
  the full patch/runtime state for before/after diffs.
- Slot state persists in `/data/TrophyInfo/config.json` and is re-applied on
  every start, no matter whether the payload was launched manually or by an
  autoloader.

### Payloads

```text
trophy-info.elf       full app: web UI on :5911 + the engine
trophy-info-auto.elf  headless resident runner for autoload lists (no web UI)
```

`trophy-info-auto.elf` is meant for the autoload list: add it once and it
starts with the console, loads `/data/TrophyInfo/config.json`, and keeps the
fake alive for the whole session. Its engine log lives in
`/data/TrophyInfo/trophy-info-auto.log` and is also served at `:5919/`.

The two payloads can be resident at the same time: the auto
engine ALWAYS owns the host patches. The full payload detects a live auto
engine over `/data/TrophyInfo/engine-auto.pid`, demotes itself to forward
mode (its own patchers idle) and forwards every profile control call from
the web UI to the auto engine's control port, so the profile editor keeps
working against the engine that actually patches the host. When the auto
engine dies the full engine promotes itself back (fresh scan window, caves
adopted). Each variant keeps its own singleton pidfile (`engine.pid` for
the full build, `engine-auto.pid` for the auto build) plus a control-port
probe, so a second copy of the SAME variant still takes over or backs off.

### Slots

Set through the sliders in the web UI or `GET /set?slot=N&v=V` on the
control port (`v<0` turns a slot off):

| Slot | Field | Range |
|---|---|---|
| 0 | level | 0-9999 |
| 1 | progress, % | 0-100 |
| 2 | tier | 0-10 |
| 3 | platinum count | 0-100000 |
| 4 | gold count | 0-100000 |
| 5 | silver count | 0-100000 |
| 6 | bronze count | 0-100000 |
| 7 | account id flag | on/off |

`GET /calc?pt=&gd=&sv=&br=` computes level, progress, and tier from trophy
counts and keeps recomputing (auto recalc); `GET /calc?pts=N` fakes
level/progress/tier from raw points.

### Engine Control Port

The engine serves a small control and diagnostics HTTP API: the full build
on :5917 (fallback :5918), the auto build on :5919 (fallback :5920):

| Route | Purpose |
|---|---|
| `GET /` | engine log (recon + live worker log) |
| `GET /set?slot=N&v=V` | set a fake slot (slot 7 = account id flag) |
| `GET /real?slot=N` | turn slot N off |
| `GET /state` | full state JSON (slots + real + eff + fwd) |
| `GET /calc?pt=&gd=&sv=&br=` | recompute level/progress/tier and keep recomputing |
| `GET /auto?on=0\|1` | toggle the auto recalc ticker |
| `GET /persist?on=0\|1` | legacy worker write-through toggle |
| `GET /restore` | disarm: slots off + forget hosts |
| `GET /rescan` | resume host scanning for 2 minutes (force-arms past the init hold) |
| `GET /status` | counters/state summary into the log |
| `GET /quit` | stop the engine HTTP server |

Diagnostic routes (`/mem`, `/dmem`, `/vmmap`, `/cache`, `/ur`, `/mods`,
`/jmpatch`, `/rnpsdec`, `/thr`, `/dump`, `/scanheap`, `/rnarm`, `/rnunarm`,
`/ccdump`) are documented in the source header of `src/ti_fake_mono.c`.

## Reverse-Engineering Milestones

Findings from the live reverse engineering that shaped the engine. They are
documented here because most of them are load-bearing design constraints,
not trivia.

- Host model: the ReactNative trophy apps (NPXS40025 fullscreen, NPXS40063
  Welcome-Hub widget) are Hermes bundles executed inside `SceShellUI` itself;
  `NPXS40082` (SceShellCore) hosts only the trophy service IPC, not the UI.
  Patching the TrophyAccessor cache chain in ShellUI therefore paints both
  the hub widget and the fullscreen app at once. The NPXS40093 profile
  dialog talks to WebApi2 directly and has no offline data path - it is out
  of scope by design.
- One funnel per record class: TrophyAccessor (Sony AOT .NET) routes every
  inner-module call through lazy-PLT NID stubs whose targets are single
  loader-filled BSS slots. Eight `UserRecord` call sites converge on one
  slot and eight `TitleRecord` call sites on another, so overwriting the
  slot with a redirect to an own stub is one choke-point per record class -
  the foundation of the slot-hook mode.
- `MergeT1T2` (the official T1+T2 cache merge) sums the counters but never
  fills level, tier, or progress - that is why a fresh offline cache renders
  "level 0, 0%" and why the fake must be enforced at cache-fill time instead
  of being counted into the merge.
- Cave area: the TrophyAccessor RW padding page (`module + 0xFF000`) has
  zero static references (verified by capstone scan and IDA cross-check) -
  safe ground for every executable stub the engine plants.
- Jump seams: a mid-function `E9` reroute encodes its displacement from the
  instruction's end (seam + 5), not from seam + 6 - an easy off-by-one that
  would land the jump inside the next instruction.
- Write path: `mdbg` on fw 11.20 is read-only, so every engine write goes
  through a dmap mapping backed by a PTE-validated page walk (present bit
  checked before each access, device/MMIO apertures skipped). A faulting
  kernel copy panics the console, so nothing is ever written blind.
- The lost-X verdict: arm-time `kernel_mprotect(RWX)` sets the execute bit
  only in the leaf PTE. Under memory pressure the page gets rebuilt by the
  VM (page-out/in, clean-page laundry) and comes back RW+NX - the first cave
  fetch then faults exactly at the `E9` target. Live evidence: the watchdog
  caught the same frame losing X with zero bytes drifted, and the bundle
  page needed a re-arm roughly every 24 s (the laundry cadence). This is why
  the watchdog re-asserts RWX every tick instead of trusting the arm-time
  mprotect.
- First-call race: the TrophyAccessor "ObjectCache populated" init marker
  fires on the very first query, not at boot. Gating the merge-cave arm on
  the marker made the UI's first render show real data; arming the static,
  inert seams at host-found time (see First-call fake above) is the fix.
- Offline console: the console never reaches PSN (fw 11.20, never updated),
  so the whole fake is local by design - there are no server-driven feature
  flags or configs to consider.

## Requirements

- A PS5 homebrew environment capable of running payload ELFs.
- [KStuff Lite](https://github.com/EchoStretch/kstuff-lite) for the fake
  engine: the engine waits for the KStuff handshake before arming. The
  viewer and editor work without it.
- A browser - the PS5's built-in browser works; the UI targets its old
  WebKit.

This project assumes you already understand the risks of running PS5
homebrew payloads. Keep backups of important data (editing sessions create
`.bak` copies automatically) and test with non-critical titles first.

## Build

Linux or macOS with [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk):

```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
make
```

The build output is:

```text
trophy-info.elf
trophy-info-auto.elf
```

Assets are compiled into the binary at build time (`gen-asset-module.py`),
and the injected worker is built and embedded automatically
(`gen-blob-module.py`) - editing the HTML needs no manual regeneration.
`./build.sh` runs the same build with `BUILD_VERSION=1.0.2`.

Generated build outputs are intentionally ignored by git:

```text
build/
gen/
trophy-info.elf
trophy-info-auto.elf
```

## Deploy

Copy the built ELFs to your PS5 payload folder. A typical Payload Manager
path is:

```text
/data/pldmgr/payloads/trophy-info/trophy-info.elf
```

For the autoload variant, add `trophy-info-auto.elf` to your autoload list
(for example `/data/pldmgr/autoload.txt`) so it starts with the console.

## How To Use

1. Launch `trophy-info.elf` from Payload Manager or your payload loader.
2. Open the web UI:

```text
http://<PS5_IP>:5911/
```

3. Pick a game from the sidebar and browse its trophies.
4. Click a trophy to add, edit, or delete its record; use the NPWR card for
   `Get All` / `Delete All Earnings` / `Backup` / `Restore`.
5. Use the `PS4` tab to scan a PS4 trophy export and import it into a PS5
   game.
6. For the fake profile, run ONE of the two payloads (see Fake Profile
   Engine) and set the slots in the web UI or on the control port.
7. When you are done, use `Shutdown` - it removes the launcher tile (with
   `removeTile=1`) and stops the payload.

## HTTP API (web UI, :5911)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/status` | version, uptime, `gameRunning` |
| GET | `/api/ti/games` | games + progress + title (from `TROPHY.UCP`) |
| GET | `/api/ti/game?npwr=` | progress records |
| GET | `/api/ti/conf\|meta\|ucp-files?npwr=` | set metadata |
| GET | `/api/ti/icon?npwr=&name=` | png from the set; `name=icon0` - cover |
| POST | `/api/ti/unlock?npwr=&id=[&ts=unix]` | add (id=all - all) |
| POST | `/api/ti/edit?npwr=&id=&ts=unix` | change the earn date |
| POST | `/api/ti/lock?npwr=&id=` | delete (id=all - all) |
| POST | `/api/ti/backup?npwr=` / `restore?npwr=` | `.bak` copy |
| GET | `/api/ti/ps4/scan[?path=]` | find PS4 export sets |
| GET | `/api/ti/ps4/game?path=` | records of an export set |
| GET | `/api/ti/ps4/convert?path=&npwr=` | dry run of the import |
| POST | `/api/ti/ps4/import?path=&npwr=&keepTs=1` | apply |
| GET/POST | `/api/control/shutdown[?removeTile=1]` | stop the tool |

More about the formats: `docs/PS4_IMPORT.md`.

## Notes

- Close the game before unlock/lock/import: the daemon keeps the file
  context in memory and rewrites it on exit (the server returns 409 while a
  game is running).
- The trophy service caches state: changes become visible after a
  game/console restart or a trophy screen refresh.
- A `.bak` is created automatically before mass operations and imports,
  plus a manual `Backup` button.
- PSN sync does not work on a jailbroken console - records persist locally.
- PS4 import matches trophies by ID into the selected PS5 game - it is only
  meaningful for compatible sets (PS4 to PS5 versions of the same title and
  similar).
- Engine logs live under `/data/TrophyInfo/`
  (`trophy-info.log` / `trophy-info-auto.log`, crash evidence in `crash/`).

## Credits

Created by Zubastic.

Modeled on and styled after PS5 Game Compressor.

## Disclaimer

This is homebrew software for experimental PS5 workflows. Use it at your own
risk. The project is not affiliated with Sony, PlayStation, or any game
publisher.

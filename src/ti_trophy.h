/*
 * Trophy Info - trophy data core.
 *
 * Parses the PS5 trophy2 layout:
 *
 *   /user/trophy2/nobackup/conf/<NPWRxxxxx_00>/TROPHY.UCP   (global, no uid)
 *   /user/home/<uid>/trophy2/nobackup/data/<NPWRxxxxx_00>/TRPTITLE.DAT
 *
 * TROPHY.UCP is an NpTrophy v2 container (raw-stored entries):
 *   header 0x40: u32 LE magic 0x0AC628B2, u32 BE version, u32 BE 0,
 *                u32 BE file size, u32 BE TOC entry count,
 *                u32 BE TOC entry size (0x40), 20 bytes SHA-1 payload
 *   TOC @0x60:   entry 0x40 = name[32] + u64 BE offset + u64 BE size
 *   data  @0x60 + count*0x40
 *
 * TRPTITLE.DAT is big-endian. The layout below is verified against
 * ShellCore 11.20 (SecurePageDataFile + np_trophy title data, IDB) and
 * 40 console dumps / 636 pages / 3732 records with zero mismatches
 * (see CHANGELOG 0.4.3):
 *
 *   Physical file = 0x40 header + H pages of 0x420 bytes.
 *   The 0x40 header is two page-meta records:
 *     @0x00 {magic "T2PD" u32be, version 0x10000 u32be, page size
 *            u64be (low u32 @0x0C = 0x420), 0}
 *     @0x20 {0 u32be, page count H u64be}
 *   Every physical page = [0x400 data bytes][0x20 SHA-256 digest];
 *   the digest covers exactly the 0x400 data bytes of the same page.
 *   A page with a wrong digest (that is not all-zero) makes the
 *   console reject the whole file with 2153105681 - any patch must
 *   recompute the digests of the touched pages.
 *
 *   The logical content is a virtual byte stream laid out back to
 *   back across the data areas of the pages:
 *     virtual -> physical: phys = 0x40 + v + 0x20 * (v / 0x400)
 *     v = 0x00: T2TD header 0x30 {magic "T2TD" u32be (phys 0x40),
 *               version u32be (0x44), entry count u32be (0x48)}
 *     v = 0x30: directory, count x 0x20 {u32be tag, u32be size,
 *               u32be ver, u32be count, u64be offset, u64be pad}
 *     then:     records packed tightly (no gaps between them)
 *   A record = {u32be tag, u32be size, 8 zero bytes} + payload of
 *   `size` bytes + zero pad to the next 16-byte boundary;
 *   stride = 0x10 + size + pad16(size). Copy ci of a record lives at
 *   the virtual offset entry.offset + ci * stride (RecordWrite_impl
 *   sub_D952E0), H = ceil(virtual_end / 0x400).
 *
 *   Record tag 0x800 = trophy state, payload 0x50, one canonical
 *   form. (The "hash-prefixed" / "PSN receipt" shapes seen in earlier
 *   revisions were artifacts of reading the file physically, across
 *   page-digest gaps.) Payload-relative offsets:
 *     +0x00 id u32be, +0x04 state (0 / 0x10 / 0x11), +0x08 flags
 *     (0x2000 = account-bound), +0x0C zero, +0x10 ts1 (RtcTick:
 *     us since 0001-01-01), +0x18 ts2 (0 in every dump),
 *     zone +0x20..+0x50 = {+0x20 copy of ts1, +0x28 zero,
 *     +0x30 receipt {tag 0x55, size 8, u64 counter} on live records}.
 *   The console reader (ReadTrophyRecord sub_D9D840) consumes only
 *   the first 0x20 payload bytes; the zone is sync-layer bookkeeping.
 *
 *   Alongside the records the file keeps earned-state summaries that
 *   the console rewrites in lockstep on every unlock (the parity pass
 *   in ti_trophy.c mirrors this; verified against organic 11.20
 *   before/after backups and an independent reference writer):
 *     0x600 summary, one record: earned bitmap @+0x70, OR-only ghost
 *          shadow @+0x170, last-unlock ts @+0x30 and @+0x60;
 *     0x700 per group: last-unlock ts @+0x10, earned bitmap @+0x30;
 *     0x400 group defs: membership bitmap @+0x10 (trophy -> group);
 *     0x500 defs: grade @+4, progress blob @+0x30..0x40 copied into
 *          the record blob of non-platinum trophies.
 *   Bitmap bits are LSB-first within a byte, bit number = trophy id.
 *   Stale summaries are why the system UI showed wrong per-game
 *   unlocked counts after tool writes.
 *
 * Empirical state/flags over 3732 dump records: locked 0/0 (1369),
 * unlocked-no-ts 0x10/0 (20), unlocked 0x11/0x2000 (303 with tick,
 * 110 with ts=0 on broken-SRTC consoles, plus 1930 in other dumps).
 * Unlock semantics mirror np_trophy SetTrophyFlag (sub_D9E840):
 * state=0x11, flags=(old & 0xF000) | 0x2000, ts1=now, ts2=0, zone
 * ts-copy=ts; the receipt block is preserved. Lock mirrors
 * ClearTrophy: everything except the id is zeroed. Writes here
 * recompute the SHA-256 digest of every touched page and verify the
 * whole file before loading it.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define TI_MAX_RECORDS 256

/* Valid trophy record states (lower 16 bits). */
#define TI_STATE_LOCKED   0x0000
#define TI_STATE_UNLOCKED_NO_TS 0x0010
#define TI_STATE_UNLOCKED 0x0011

/* Record flags (+0x08). */
#define TI_FLAG_ACCOUNT 0x2000

/* Offset between the Unix epoch and 0001-01-01 in seconds. */
#define TI_RTC_EPOCH_OFFSET_SECONDS 62135596800ULL

/*
 * Failure reasons returned by the ti_trophy APIs. 0 = success, positive
 * counts (games/records changed) = success, negative = the reason:
 *
 *   TI_ERR_NO_HOME    no /user/home/<uid> with trophy data for the
 *                     current user (or UserService is unavailable and
 *                     no home dir qualifies)
 *   TI_ERR_NO_FILE    TRPTITLE.DAT does not exist (game has no trophy
 *                     data yet)
 *   TI_ERR_NO_RECORDS file exists but contains no trophy records
 *   TI_ERR_CORRUPT    magic/page geometry/digest verification failed
 *   TI_ERR_NO_RECORD  the requested trophy id is not in the file
 *   TI_ERR_STATE      operation not valid for the record state (editing
 *                     a locked trophy)
 *   TI_ERR_TS         invalid timestamp value (would corrupt the file)
 *   TI_ERR_GEOM       record layout/summary canary rejected the patch
 *   TI_ERR_IO         fopen/read/write/rename failed (see errno log)
 */
#define TI_ERR_GENERIC    -1
#define TI_ERR_NO_HOME    -2
#define TI_ERR_NO_FILE    -3
#define TI_ERR_NO_RECORDS -4
#define TI_ERR_CORRUPT    -5
#define TI_ERR_NO_RECORD  -6
#define TI_ERR_STATE      -7
#define TI_ERR_TS         -8
#define TI_ERR_GEOM       -9
#define TI_ERR_IO         -10

/* Short symbolic name of a failure reason, for logs ("no-file", ...). */
const char *ti_err_str(int rc);

typedef struct ti_record {
  uint32_t id;
  uint32_t state;
  uint32_t flags;
  uint64_t ts1;    /* first timestamp slot (+0x10), RtcTick us, 0 = none */
  uint64_t ts2;    /* second timestamp slot (+0x18), 0 in every dump */
  size_t   offset; /* virtual offset of the record header in the file */
  size_t   size;   /* payload size in bytes (0x50 for tag 0x800) */
} ti_record_t;

typedef struct ti_progress {
  int          ok;                 /* TRPTITLE.DAT exists and was parsed */
  int          record_count;       /* accepted records */
  int          unlocked_count;     /* records with state != 0 */
  uint64_t     last_unlock_ts;     /* max valid timestamp across records */
  ti_record_t  records[TI_MAX_RECORDS];
} ti_progress_t;

typedef struct ti_ucp_entry {
  char     name[33];
  uint64_t offset;
  uint64_t size;
} ti_ucp_entry_t;

typedef struct ti_ucp {
  uint8_t       *data;
  size_t         size;
  int            count;
  ti_ucp_entry_t entries[TI_MAX_RECORDS];
} ti_ucp_t;

/*
 * Resolve the trophy home root for the CURRENT user (GitHub issue #1):
 * 1. libSceUserService GetForegroundUser / GetLoginUserIdList -> the
 *    logged-in user id(s); "/user/home/<uid>" (uid formatted %08x) is
 *    used when the directory exists. The user service answer is
 *    authoritative: no fallback to another account's directory.
 * 2. Service unavailable: if exactly one /user/home dir has
 *    trophy2/nobackup, it is used (single_dir).
 * 3. Several candidate dirs: the first one, with a loud log
 *    (wrong-account risk).
 * Returns 0 and fills out, or TI_ERR_NO_HOME when nothing qualifies.
 */
int ti_home_root(char *out, size_t out_size);

/* Home selection diagnostics for /api/ti/debug-home. */
typedef struct ti_home_diag {
  char        home[256]; /* selected home dir or "" */
  const char *source;    /* "user_service_foreground" |
                          * "user_service_login_list" | "single_dir" |
                          * "fallback" | "none" */
  int         service_state;   /* -1 unavailable, 1 resolved */
  uint32_t    fg_id;           /* GetForegroundUser result, 0xffffffff none */
  uint32_t    ids[4];          /* GetLoginUserIdList raw slots */
  int         ids_valid;       /* slots != 0xffffffff */
  int         matches;         /* fallback candidate dir count */
} ti_home_diag_t;
int ti_home_diag(ti_home_diag_t *out);

/* Current time as an RtcTick (us since 0001-01-01). */
uint64_t ti_rtc_now(void);

/* Basic NPWR id validation: "NPWR" + 5 digits + "_00" + NUL. */
int ti_npwr_valid(const char *npwr);

/*
 * Scan conf/<NPWR*> directories. For each game calls cb(npwr, arg).
 * Returns the number of games visited or -1 on directory error.
 */
typedef int (*ti_game_cb_t)(const char *npwr, void *arg);
int ti_games_scan(ti_game_cb_t cb, void *arg);

/*
 * Parse TRPTITLE.DAT progress for one game (page/digest-verified).
 * Missing file -> TI_ERR_NO_FILE (out is zeroed, ok=0); corrupt file
 * (bad header or digest) -> TI_ERR_CORRUPT; no trophy data home ->
 * TI_ERR_NO_HOME. 0 = parsed (ok may still be 0 when the file holds no
 * trophy records).
 */
int ti_progress_load(const char *npwr, ti_progress_t *out);

/* Update a single record in place: unlock (state=1) or lock (state=0). */
int ti_record_unlock(const char *npwr, int trophy_id);
int ti_record_lock(const char *npwr, int trophy_id);

/*
 * Unlock with an explicit RtcTick timestamp (us since 0001-01-01).
 * ts_us == 0 means "now". Upsert semantics: an already unlocked trophy
 * gets its timestamps refreshed, state/flags are rewritten.
 */
int ti_record_unlock_ts(const char *npwr, int trophy_id, uint64_t ts_us);

/*
 * Change the unlock timestamps of an already unlocked trophy without
 * touching state or flags. Fails on locked trophies.
 */
int ti_record_edit_ts(const char *npwr, int trophy_id, uint64_t ts_us);

/* Unlock every locked record of the game. Returns updated count. */
int ti_unlock_all(const char *npwr);

/* Lock every unlocked record of the game. Returns updated count. */
int ti_lock_all(const char *npwr);

/* One batched unlock request. */
typedef struct ti_unlock_req {
  int      id;    /* trophy id */
  uint64_t ts_us; /* RtcTick unlock time, 0 = now */
} ti_unlock_req_t;

/*
 * Unlock several locked records in ONE load/patch/flush cycle (a
 * single write of the file). Records already unlocked or absent are
 * skipped. Returns 0 and stores the number of newly unlocked records
 * in *out_added; a negative TI_ERR_* code on errors (on a failed write
 * nothing is changed).
 */
int ti_unlock_batch_ts(const char *npwr, const ti_unlock_req_t *reqs,
                       int nreqs, int *out_added);

/* Exported RtcTick sanity check (ti_ps4.c sanitizes import timestamps). */
int ti_tick_valid(uint64_t t);

/* Copy TRPTITLE.DAT to TRPTITLE.DAT.bak / restore back. */
int ti_backup(const char *npwr);
int ti_restore(const char *npwr);

/*
 * Walk every trophy home (/user/home/<uid>/trophy2/nobackup/data/<NPWR>/)
 * and count - or, when do_delete != 0, delete - the TRPTITLE.DAT.bak
 * backups. Returns 0 and fills *out_count (files seen) and *out_bytes
 * (their total size); either out pointer may be NULL. -1 when /user/home
 * is unreadable or an unlink failed (files seen so far are still
 * reported).
 */
int ti_bak_collect(int do_delete, int *out_count, long *out_bytes);

/* Open a TROPHY.UCP container and locate an entry by name. */
int ti_ucp_open(const char *npwr, ti_ucp_t *ucp);
int ti_ucp_find(const ti_ucp_t *ucp, const char *name,
                const uint8_t **data, size_t *size);
void ti_ucp_close(ti_ucp_t *ucp);

/*
 * Game title from tropmeta inside TROPHY.UCP (defaultLanguage meta),
 * extracted without loading the whole container and cached in memory.
 * Returns 0 and fills out (NUL-terminated, possibly truncated) on
 * success, -1 when the title is unavailable.
 */
int ti_game_title(const char *npwr, char *out, size_t out_size);

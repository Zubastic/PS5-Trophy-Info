/*
 * Trophy Info - PS4 trophy export reader (Trophy v1 "EXPORT" layout).
 *
 * The PS4->PS5 data-transfer export stores one folder per trophy set:
 *
 *   EXPORT/TROPHY/<uid8hex>_<NPWRxxxxx_00>_<NPWRxxxxx_00>/TRPTITLE.DAT
 *                                           /TRPTRANS.DAT (transaction log)
 *
 * TRPTITLE.DAT (Trophy v1, big-endian, unencrypted):
 *   +0x000 u32 magic 0x8D1F8D08 ("TRPTITLE" file tag, matches SceShellCore
 *          ctor_DataFile_TRPTITLE_v1 @0xd9cdb7), +0x004 u32 version 0x10000
 *   +0x030 directory: 10 entries x 0x20 {u32 tag, u32 size, u32 ver,
 *          u32 count, u64 offset}
 *   tags: 1, 2, 0x100..0x700 (groups / metadata), 0x800 = trophy records
 *   tag 0x800: count entries, stride 0x60:
 *     {u32 tag=0x800, u32 size=0x50, 8 zero bytes} + payload 0x50:
 *       +0x00 u32 id, +0x04 u32 state (0 = locked, 0x100 = unlocked),
 *       +0x10 u64 ts1, +0x18 u64 ts2 (RtcTick: us since 0001-01-01 -
 *       the same epoch used by PS5 v2 records).
 *
 * Verified against 16 real PS4 export sets: state==0x100 <=> ts!=0 held
 * for 100% of records. See docs/PHU_ANALYSIS.md section 5.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define TI_PS4_MAX_RECORDS 256

/* v1 on-disk record states. */
#define TI_PS4_STATE_LOCKED   0x0000u
#define TI_PS4_STATE_UNLOCKED 0x0100u

typedef struct ti_ps4_record {
  uint32_t id;
  uint32_t state; /* 0 = locked, 0x100 = unlocked */
  uint64_t ts1;   /* RtcTick us, 0 = none */
  uint64_t ts2;
} ti_ps4_record_t;

typedef struct ti_ps4_set {
  char dir[512]; /* folder containing TRPTITLE.DAT */
  char uid[16];  /* owner account id from the folder name */
  char npwr[16]; /* NPWR id from the folder name */
  int  ok;       /* TRPTITLE.DAT present and parsed */
  int  record_count;
  int  unlocked_count;
  uint64_t last_unlock_ts;
  ti_ps4_record_t records[TI_PS4_MAX_RECORDS];
} ti_ps4_set_t;

/*
 * Basic safety check for a user-supplied scan path: absolute, no "..",
 * no control characters, sane length. Returns 1 when acceptable.
 */
int ti_ps4_path_valid(const char *path);

/*
 * Parse one export set folder (the directory that contains TRPTITLE.DAT).
 * Returns 0 on success (set->ok == 1 when records were read), -1 on
 * file/parse errors. A missing TRPTITLE.DAT yields -1.
 */
int ti_ps4_set_parse(const char *dir, ti_ps4_set_t *out);

/*
 * Scan `root` for export sets. `root` may be the EXPORT folder itself
 * (a TROPHY subfolder is descended automatically) or the folder holding
 * the per-set directories. cb is invoked per parsed set; stop early when
 * cb returns non-zero. Returns the number of sets visited or -1 when the
 * root cannot be opened.
 */
typedef int (*ti_ps4_set_cb_t)(const ti_ps4_set_t *set, void *arg);
int ti_ps4_scan(const char *root, ti_ps4_set_cb_t cb, void *arg);

/*
 * Fill `roots` with common USB/data mount points to probe when the user
 * supplies no explicit path. Returns the number of roots written.
 */
int ti_ps4_default_roots(char roots[][256], int max_roots);

typedef struct ti_ps4_import_result {
  int added;   /* target records newly unlocked */
  int already; /* already unlocked in the target, left untouched */
  int missing; /* unlocked in the export but absent in the target set */
} ti_ps4_import_result_t;

/*
 * Import unlocked trophies from a parsed PS4 export set into a PS5 v2
 * game (matched by trophy id). Records are only ever added: locked
 * target trophies with an unlocked export counterpart are written;
 * unlocked ones are left alone. When keep_ts is non-zero the original
 * export timestamps are preserved (0 -> current time). A .bak backup of
 * the target TRPTITLE.DAT is written before the first change.
 * Returns 0 on success, -1 on errors (target missing / IO failure).
 */
int ti_ps4_import(const char *npwr, const ti_ps4_set_t *src, int keep_ts,
                  ti_ps4_import_result_t *res);

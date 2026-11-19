/*
 * Trophy Info - PS4 trophy export reader implementation.
 */

#include "ti_ps4.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ti_trophy.h"

#define TI_PS4_TITLE_MAGIC   0x8D1F8D08u /* bytes 8D 1F 8D 08 on disk */
#define TI_PS4_VERSION       0x00010000u
#define TI_PS4_DIR_OFFSET    0x030
#define TI_PS4_DIR_ENTRIES   10
#define TI_PS4_DIR_ENTRY     0x20
#define TI_PS4_RECORD_TAG    0x800
#define TI_PS4_RECORD_STRIDE 0x60
#define TI_PS4_MIN_SIZE      0x150

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static uint32_t
be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t
be64(const uint8_t *p) {
  return ((uint64_t)be32(p) << 32) | be32(p + 4);
}

int
ti_ps4_path_valid(const char *path) {
  if(!path || !path[0]) return 0;
  size_t n = strlen(path);
  if(n < 2 || n > 500) return 0;
  if(path[0] != '/') return 0;
  if(strstr(path, "..")) return 0;
  for(size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)path[i];
    if(c < 0x20 || c == 0x7f) return 0;
  }
  return 1;
}

/* ------------------------------------------------------------------ */
/* set parsing                                                         */
/* ------------------------------------------------------------------ */

/* "1e7e880b_NPWR05212_00_NPWR05212_00" -> uid + npwr */
static void
parse_set_name(const char *name, char *uid, size_t uid_size,
               char *npwr, size_t npwr_size) {
  if(uid_size) uid[0] = 0;
  if(npwr_size) npwr[0] = 0;
  const char *us1 = strchr(name, '_');
  if(!us1) return;
  const char *us2 = strchr(us1 + 1, '_');
  if(!us2) return;
  size_t uid_len = (size_t)(us1 - name);
  /* the npwr segment runs up to the "_00_" separator between the two
   * duplicated NPWR parts; cutting at the next '_' would yield a
   * 9-char "NPWRxxxxx" instead of the 12-char "NPWRxxxxx_00" */
  const char *rest = us1 + 1;
  const char *sep = strstr(rest, "_00_");
  size_t npwr_len = sep ? (size_t)(sep - rest) + 3
                        : (size_t)(us2 - us1 - 1);
  if(uid_len >= uid_size) uid_len = uid_size - 1;
  if(npwr_len >= npwr_size) npwr_len = npwr_size - 1;
  memcpy(uid, name, uid_len);
  uid[uid_len] = 0;
  memcpy(npwr, rest, npwr_len);
  npwr[npwr_len] = 0;
}

int
ti_ps4_set_parse(const char *dir, ti_ps4_set_t *out) {
  char path[1024];
  if(!dir || !out) return -1;
  memset(out, 0, sizeof(*out));
  if(!ti_ps4_path_valid(dir)) return -1;

  int n = snprintf(path, sizeof(path), "%s/TRPTITLE.DAT", dir);
  if(n < 0 || (size_t)n >= sizeof(path)) return -1;
  snprintf(out->dir, sizeof(out->dir), "%s", dir);

  const char *base = strrchr(dir, '/');
  parse_set_name(base ? base + 1 : dir, out->uid, sizeof(out->uid),
                 out->npwr, sizeof(out->npwr));

  FILE *file = fopen(path, "rb");
  if(!file) return -1;
  fseek(file, 0, SEEK_END);
  long size = ftell(file);
  fseek(file, 0, SEEK_SET);
  if(size < TI_PS4_MIN_SIZE) {
    fclose(file);
    return -1;
  }
  uint8_t *buf = malloc((size_t)size);
  if(!buf) {
    fclose(file);
    return -1;
  }
  if(fread(buf, 1, (size_t)size, file) != (size_t)size) {
    free(buf);
    fclose(file);
    return -1;
  }
  fclose(file);

  int rc = -1;
  do {
    if(be32(buf) != TI_PS4_TITLE_MAGIC || be32(buf + 4) < TI_PS4_VERSION) {
      break;
    }

    /* locate the 0x800 directory entry */
    uint32_t count = 0;
    uint64_t off = 0;
    for(int i = 0; i < TI_PS4_DIR_ENTRIES; i++) {
      const uint8_t *e = buf + TI_PS4_DIR_OFFSET + (size_t)i * TI_PS4_DIR_ENTRY;
      if(be32(e) == TI_PS4_RECORD_TAG) {
        count = be32(e + 12);
        off = be64(e + 16);
        break;
      }
    }
    if(count == 0 || off == 0 || count > TI_PS4_MAX_RECORDS) break;

    if(off + (uint64_t)count * TI_PS4_RECORD_STRIDE > (uint64_t)size) break;

    ti_ps4_record_t *r = out->records;
    for(uint32_t i = 0; i < count; i++) {
      const uint8_t *block = buf + off + (size_t)i * TI_PS4_RECORD_STRIDE;
      if(be32(block) != TI_PS4_RECORD_TAG) continue;
      const uint8_t *p = block + 0x10; /* payload after {tag,size,zeros} */
      r->id    = be32(p);
      r->state = be32(p + 4);
      r->ts1   = be64(p + 0x10);
      r->ts2   = be64(p + 0x18);
      /* sanitize: garbage timestamps must never reach the PS5 file
       * (keep_ts imports pass them straight into ti_record writes) */
      if(r->ts1 && !ti_tick_valid(r->ts1)) r->ts1 = 0;
      if(r->ts2 && !ti_tick_valid(r->ts2)) r->ts2 = 0;
      if(r->id >= TI_PS4_MAX_RECORDS) continue; /* not a trophy payload */
      out->unlocked_count += (r->state == TI_PS4_STATE_UNLOCKED) ? 1 : 0;
      uint64_t ts = r->ts1 ? r->ts1 : r->ts2;
      if(ts > out->last_unlock_ts) out->last_unlock_ts = ts;
      r++;
      if(r - out->records >= TI_PS4_MAX_RECORDS) break;
    }
    out->record_count = (int)(r - out->records);
    out->ok = out->record_count > 0;
    rc = 0;
  } while(0);

  free(buf);
  return rc;
}

/* ------------------------------------------------------------------ */
/* scanning                                                            */
/* ------------------------------------------------------------------ */

static int
dir_has_trptitle(const char *dir, char *path_out, size_t path_out_size) {
  int n = snprintf(path_out, path_out_size, "%s/TRPTITLE.DAT", dir);
  if(n < 0 || (size_t)n >= path_out_size) return 0;
  FILE *f = fopen(path_out, "rb");
  if(!f) return 0;
  uint8_t head[4];
  int ok = fread(head, 1, 4, f) == 4 && be32(head) == TI_PS4_TITLE_MAGIC;
  fclose(f);
  return ok;
}

static int
scan_children(const char *root, ti_ps4_set_cb_t cb, void *arg) {
  DIR *dir = opendir(root);
  if(!dir) return -1;
  int visited = 0;
  struct dirent *de;
  while((de = readdir(dir)) != NULL) {
    if(de->d_name[0] == '.') continue;
    char sub[512];
    int n = snprintf(sub, sizeof(sub), "%s/%s", root, de->d_name);
    if(n < 0 || (size_t)n >= sizeof(sub)) continue;
    char probe[600];
    if(!dir_has_trptitle(sub, probe, sizeof(probe))) continue;
    ti_ps4_set_t set;
    if(ti_ps4_set_parse(sub, &set) != 0 || !set.ok) continue;
    visited++;
    if(cb(&set, arg) != 0) break;
  }
  closedir(dir);
  return visited;
}

int
ti_ps4_scan(const char *root, ti_ps4_set_cb_t cb, void *arg) {
  if(!root || !cb || !ti_ps4_path_valid(root)) return -1;

  /* the root itself may already be a set folder */
  char probe[600];
  if(dir_has_trptitle(root, probe, sizeof(probe))) {
    ti_ps4_set_t set;
    if(ti_ps4_set_parse(root, &set) != 0 || !set.ok) return -1;
    cb(&set, arg);
    return 1;
  }

  /* EXPORT root: descend into TROPHY when present */
  char sub[512];
  int n = snprintf(sub, sizeof(sub), "%s/TROPHY", root);
  if(n > 0 && (size_t)n < sizeof(sub)) {
    DIR *d = opendir(sub);
    if(d) {
      closedir(d);
      int visited = scan_children(sub, cb, arg);
      return visited >= 0 ? visited : -1;
    }
  }

  int visited = scan_children(root, cb, arg);
  return visited;
}

int
ti_ps4_default_roots(char roots[][256], int max_roots) {
  static const char *candidates[] = {
    "/mnt/usb0", "/mnt/usb1", "/mnt/usb2", "/usb0", "/usb1",
    "/data", "/data/fakepkg", "/user/data", "/home", "/host"
  };
  int written = 0;
  for(size_t i = 0;
      i < sizeof(candidates) / sizeof(candidates[0]) && written < max_roots;
      i++) {
    DIR *d = opendir(candidates[i]);
    if(!d) continue;
    closedir(d);
    snprintf(roots[written], 256, "%s", candidates[i]);
    written++;
  }
  return written;
}

/* ------------------------------------------------------------------ */
/* import into a PS5 v2 game                                           */
/* ------------------------------------------------------------------ */

int
ti_ps4_import(const char *npwr, const ti_ps4_set_t *src, int keep_ts,
              ti_ps4_import_result_t *res) {
  ti_progress_t target;
  if(res) memset(res, 0, sizeof(*res));
  if(!npwr || !src || !src->ok || !res) return -1;
  if(ti_progress_load(npwr, &target) != 0 || !target.ok) return -1;

  /* collect the batch first: locked target records with an unlocked
   * export counterpart. One load/patch/flush cycle below rewrites the
   * file once instead of once per trophy. */
  ti_unlock_req_t reqs[TI_PS4_MAX_RECORDS];
  int nreqs = 0;
  for(int i = 0; i < target.record_count; i++) {
    uint32_t id = target.records[i].id;
    const ti_ps4_record_t *s = NULL;
    for(int j = 0; j < src->record_count; j++) {
      if(src->records[j].id == id) {
        s = &src->records[j];
        break;
      }
    }
    if(!s || s->state != TI_PS4_STATE_UNLOCKED) continue;

    if(target.records[i].state != 0) {
      res->already++;
      continue;
    }
    reqs[nreqs].id = (int)id;
    reqs[nreqs].ts_us = keep_ts ? (s->ts1 ? s->ts1 : s->ts2) : 0;
    nreqs++;
  }

  if(nreqs > 0 && ti_backup(npwr) != 0) return -1;

  if(nreqs > 0) {
    int added = 0;
    if(ti_unlock_batch_ts(npwr, reqs, nreqs, &added) != 0) return -1;
    res->added = added;
  }

  /* count export unlocks that have no counterpart in the target set */
  for(int j = 0; j < src->record_count; j++) {
    if(src->records[j].state != TI_PS4_STATE_UNLOCKED) continue;
    int found = 0;
    for(int i = 0; i < target.record_count; i++) {
      if((uint32_t)target.records[i].id == src->records[j].id) {
        found = 1;
        break;
      }
    }
    if(!found) res->missing++;
  }
  return 0;
}

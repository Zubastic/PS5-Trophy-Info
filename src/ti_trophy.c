/*
 * Trophy Info - trophy data core implementation.
 */

#include "ti_trophy.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ti_diag.h"

#define TI_HOME_ROOT      "/user/home"
#define TI_TROPHY2_SUBDIR "trophy2/nobackup"
/* per-set configuration is stored globally (no uid component) */
#define TI_GLOBAL_CONF    "/user/trophy2/nobackup/conf"
/* per-user progress data: .../trophy2/nobackup/data/<NPWR>/TRPTITLE.DAT */
#define TI_DATA_EXT       "/TRPTITLE.DAT"
#define TI_BACKUP_EXT     "/TRPTITLE.DAT.bak"

/* TRPTITLE.DAT page model (see ti_trophy.h). */
#define TI_T2PD_DATA_SIZE  0x400  /* hashed data area of a page */
#define TI_T2PD_DIGEST     0x20   /* SHA-256 trailing the data */
#define TI_T2PD_PAGE_SIZE  (TI_T2PD_DATA_SIZE + TI_T2PD_DIGEST)
#define TI_T2TD_VHDR       0x30   /* T2TD header, virtual stream */
#define TI_T2PD_ENT        0x20   /* directory entry size */

#define TI_RECORD_TAG      0x800
#define TI_RECORD_SIZE     0x50

/* Plausible RtcTick range (us since 0001-01-01), ~years 1583..2200.
 * Anything outside is treated as no timestamp. */
#define TI_TICK_MIN 50000000000000000ULL
#define TI_TICK_MAX 70000000000000000ULL

static pthread_mutex_t g_ti_file_lock = PTHREAD_MUTEX_INITIALIZER;

static uint32_t
read_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t
read_be64(const uint8_t *p) {
  return ((uint64_t)read_be32(p) << 32) | read_be32(p + 4);
}

static void
write_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void
write_be64(uint8_t *p, uint64_t v) {
  write_be32(p, (uint32_t)(v >> 32));
  write_be32(p + 4, (uint32_t)v);
}

/* RtcTick sanity: never expose out-of-range values as timestamps. */
static int
tick_valid(uint64_t t) {
  return t > TI_TICK_MIN && t < TI_TICK_MAX;
}

/* ---------------- SHA-256 (TRPTITLE.DAT page digests) ---------------- */

typedef struct ti_sha256 {
  uint32_t h[8];
  uint64_t len;     /* total bytes processed */
  uint8_t  buf[64];
  size_t   fill;
} ti_sha256_ctx;

static const uint32_t ti_sha256_k[64] = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
  0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
  0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t
sha_ror32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32 - n));
}

static void
sha256_compress(ti_sha256_ctx *c, const uint8_t *p) {
  uint32_t w[64];
  uint32_t a, b, cc, d, e, f, g, h;

  for(int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
           ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
  }
  for(int i = 16; i < 64; i++) {
    uint32_t s0 = sha_ror32(w[i - 15], 7) ^ sha_ror32(w[i - 15], 18) ^
                  (w[i - 15] >> 3);
    uint32_t s1 = sha_ror32(w[i - 2], 17) ^ sha_ror32(w[i - 2], 19) ^
                  (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
  e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
  for(int i = 0; i < 64; i++) {
    uint32_t s1 = sha_ror32(e, 6) ^ sha_ror32(e, 11) ^ sha_ror32(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = h + s1 + ch + ti_sha256_k[i] + w[i];
    uint32_t s0 = sha_ror32(a, 2) ^ sha_ror32(a, 13) ^ sha_ror32(a, 22);
    uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
    uint32_t t2 = s0 + mj;
    h = g; g = f; f = e; e = d + t1;
    d = cc; cc = b; b = a; a = t1 + t2;
  }
  c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
  c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void
ti_sha256_init(ti_sha256_ctx *c) {
  static const uint32_t iv[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  };
  memcpy(c->h, iv, sizeof(iv));
  c->len = 0;
  c->fill = 0;
}

static void
ti_sha256_update(ti_sha256_ctx *c, const void *data, size_t n) {
  const uint8_t *p = data;
  c->len += n;
  while(n > 0) {
    size_t take = 64 - c->fill;
    if(take > n) take = n;
    memcpy(c->buf + c->fill, p, take);
    c->fill += take;
    p += take;
    n -= take;
    if(c->fill == 64) {
      sha256_compress(c, c->buf);
      c->fill = 0;
    }
  }
}

static void
ti_sha256_final(ti_sha256_ctx *c, uint8_t out[32]) {
  uint64_t bits = c->len * 8;
  uint8_t pad[72];
  size_t padlen = c->fill < 56 ? 56 - c->fill : 120 - c->fill;

  memset(pad, 0, sizeof(pad));
  pad[0] = 0x80;
  for(int i = 0; i < 8; i++) {
    pad[padlen + i] = (uint8_t)(bits >> (56 - i * 8));
  }
  ti_sha256_update(c, pad, padlen + 8);
  for(int i = 0; i < 8; i++) {
    out[i * 4] = (uint8_t)(c->h[i] >> 24);
    out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
    out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
    out[i * 4 + 3] = (uint8_t)c->h[i];
  }
}

static void
ti_sha256(const void *data, size_t n, uint8_t out[32]) {
  ti_sha256_ctx c;
  ti_sha256_init(&c);
  ti_sha256_update(&c, data, n);
  ti_sha256_final(&c, out);
}

/* ------------------------ page/file container ------------------------ */

typedef struct ti_title_ent {
  uint32_t tag;
  uint32_t size;
  uint32_t ver;
  uint32_t count;
  uint64_t off;   /* virtual offset of the first copy */
} ti_title_ent_t;

typedef struct ti_title_file {
  FILE           *file;      /* open handle ("rb" or "r+b") */
  char            path[512]; /* original file path (flush uses <path>.tmp) */
  uint8_t        *buf;       /* whole physical file */
  size_t          size;
  uint32_t        pages;     /* H (u64be @0x20) */
  uint32_t        ent_count; /* directory entries (u32be @0x48) */
  uint64_t        v_end;     /* end of the virtual stream */
  ti_title_ent_t *ents;      /* ent_count entries */
} ti_title_file_t;

/* Virtual byte v -> physical file offset: each full 0x400 of virtual
 * data is followed by a 0x20 digest gap (verified on 40 dumps). */
static size_t
title_phys(size_t v) {
  return 0x40 + v + (v / TI_T2PD_DATA_SIZE) * TI_T2PD_DIGEST;
}

/*
 * Virtual-stream accessors. Payload bytes run back to back across the
 * page data areas, so a field may straddle a page-digest gap and must
 * never be addressed as one physical span.
 */
static void
title_vread(const uint8_t *buf, size_t v, uint8_t *dst, size_t n) {
  while(n > 0) {
    size_t take = TI_T2PD_DATA_SIZE - v % TI_T2PD_DATA_SIZE;
    if(take > n) take = n;
    memcpy(dst, buf + title_phys(v), take);
    dst += take;
    v += take;
    n -= take;
  }
}

static void
title_vwrite(uint8_t *buf, size_t v, const uint8_t *src, size_t n) {
  while(n > 0) {
    size_t take = TI_T2PD_DATA_SIZE - v % TI_T2PD_DATA_SIZE;
    if(take > n) take = n;
    memcpy(buf + title_phys(v), src, take);
    src += take;
    v += take;
    n -= take;
  }
}

static uint32_t
title_vread32(const uint8_t *buf, size_t v) {
  uint8_t t[4];
  title_vread(buf, v, t, sizeof(t));
  return read_be32(t);
}

static void
title_vwrite32(uint8_t *buf, size_t v, uint32_t x) {
  uint8_t t[4];
  write_be32(t, x);
  title_vwrite(buf, v, t, sizeof(t));
}

static void
title_vwrite64(uint8_t *buf, size_t v, uint64_t x) {
  uint8_t t[8];
  write_be64(t, x);
  title_vwrite(buf, v, t, sizeof(t));
}

static void
title_vfill(uint8_t *buf, size_t v, size_t n, uint8_t val) {
  uint8_t tmp[64];
  memset(tmp, val, sizeof(tmp));
  while(n > 0) {
    size_t take = n < sizeof(tmp) ? n : sizeof(tmp);
    title_vwrite(buf, v, tmp, take);
    v += take;
    n -= take;
  }
}

/* Recompute the SHA-256 digest of the pages holding virtual
 * range [v0, v1). */
static void
title_redigest(uint8_t *buf, size_t size, size_t v0, size_t v1) {
  if(v1 <= v0) return;
  uint32_t k0 = (uint32_t)(v0 / TI_T2PD_DATA_SIZE);
  uint32_t k1 = (uint32_t)((v1 - 1) / TI_T2PD_DATA_SIZE);
  for(uint32_t k = k0; k <= k1; k++) {
    size_t off = 0x40 + (size_t)k * TI_T2PD_PAGE_SIZE;
    if(off + TI_T2PD_PAGE_SIZE > size) break;
    ti_sha256(buf + off, TI_T2PD_DATA_SIZE, buf + off + TI_T2PD_DATA_SIZE);
  }
}

/*
 * Open and fully validate a TRPTITLE.DAT: header geometry, page count
 * and every page digest. Returns 0 on success, 1 when the file is
 * absent (read mode only), -1 on any structural or digest error.
 */
static int
title_open(const char *path, const char *mode, ti_title_file_t *tf) {
  int rc = -1;

  memset(tf, 0, sizeof(*tf));
  tf->file = fopen(path, mode);
  if(!tf->file) {
    /* "rb" absent = no progress file yet; any other mode = error */
    return (mode[0] == 'r' && mode[1] == 'b') ? 1 : -1;
  }
  snprintf(tf->path, sizeof(tf->path), "%s", path);

  if(fseek(tf->file, 0, SEEK_END) != 0) goto fail;
  long fsize = ftell(tf->file);
  if(fsize < 0x40 + TI_T2TD_VHDR) goto fail;
  if(fseek(tf->file, 0, SEEK_SET) != 0) goto fail;
  tf->buf = malloc((size_t)fsize);
  if(!tf->buf) goto fail;
  if(fread(tf->buf, 1, (size_t)fsize, tf->file) != (size_t)fsize) goto fail;
  tf->size = (size_t)fsize;

  const uint8_t *b = tf->buf;
  if(memcmp(b, "T2PD", 4) != 0 || memcmp(b + 0x40, "T2TD", 4) != 0 ||
     read_be32(b + 0xC) != TI_T2PD_PAGE_SIZE) {
    goto fail;
  }
  uint64_t pages = read_be64(b + 0x20);
  if(pages == 0 || pages > 0x100000 ||
     tf->size != 0x40 + (size_t)pages * TI_T2PD_PAGE_SIZE) {
    goto fail;
  }
  tf->pages = (uint32_t)pages;
  uint64_t vmax = pages * TI_T2PD_DATA_SIZE;

  /* digest check: every page must match its SHA-256 */
  for(uint32_t k = 0; k < tf->pages; k++) {
    const uint8_t *page = b + 0x40 + (size_t)k * TI_T2PD_PAGE_SIZE;
    uint8_t dig[32];
    ti_sha256(page, TI_T2PD_DATA_SIZE, dig);
    if(memcmp(dig, page + TI_T2PD_DATA_SIZE, 32) != 0) {
      ti_log("TRPTITLE.DAT digest mismatch page %u %s", k, path);
      goto fail;
    }
  }

  /* directory (virtual stream, right after the T2TD header) */
  uint32_t count = read_be32(b + 0x48);
  if(count > 0x10000) goto fail;
  uint64_t dir_end = TI_T2TD_VHDR + (uint64_t)count * TI_T2PD_ENT;
  if(dir_end > vmax) goto fail;

  uint64_t v_end = dir_end;
  if(count > 0) {
    tf->ents = malloc(sizeof(ti_title_ent_t) * count);
    if(!tf->ents) goto fail;
    for(uint32_t i = 0; i < count; i++) {
      uint8_t eb[TI_T2PD_ENT];
      /* a directory entry may straddle a page gap - read virtually */
      title_vread(b, TI_T2TD_VHDR + (size_t)i * TI_T2PD_ENT,
                  eb, sizeof(eb));
      ti_title_ent_t *d = &tf->ents[i];
      d->tag = read_be32(eb);
      d->size = read_be32(eb + 4);
      d->ver = read_be32(eb + 8);
      d->count = read_be32(eb + 12);
      d->off = read_be64(eb + 16);
      if(d->count) {
        uint64_t stride = 0x10 + (uint64_t)d->size + ((0u - d->size) & 15u);
        if(stride > (uint64_t)-1 / d->count) goto fail;
        uint64_t end = d->off + stride * d->count;
        if(end < d->off || end > vmax) goto fail;
        if(end > v_end) v_end = end;
      } else if(d->off > vmax) {
        goto fail;
      }
    }
  }

  /* page count must cover the stream exactly (H = ceil(v_end/0x400)) */
  if((v_end + TI_T2PD_DATA_SIZE - 1) / TI_T2PD_DATA_SIZE != pages) {
    goto fail;
  }
  tf->ent_count = count;
  tf->v_end = v_end;
  return 0;

fail:
  free(tf->buf);
  tf->buf = NULL;
  free(tf->ents);
  tf->ents = NULL;
  fclose(tf->file);
  tf->file = NULL;
  tf->size = 0;
  return rc;
}

static void
title_close(ti_title_file_t *tf) {
  if(tf->file) fclose(tf->file);
  free(tf->buf);
  free(tf->ents);
  memset(tf, 0, sizeof(*tf));
}

/* Write the (patched) buffer to <path>.tmp, fsync it and rename over
 * the original. Rewriting the file in place is not crash-safe: a power
 * loss mid-write leaves a page whose data and digest disagree and the
 * console then rejects the whole TRPTITLE.DAT (2153105681). With
 * tmp+rename the target is always either the complete old or the
 * complete new file. */
static int
title_flush(ti_title_file_t *tf) {
  if(!tf->buf || !tf->path[0]) return -1;

  char tmp[560];
  snprintf(tmp, sizeof(tmp), "%s.tmp", tf->path);
  FILE *out = fopen(tmp, "wb");
  if(!out) return -1;

  int rc = 0;
  if(fwrite(tf->buf, 1, tf->size, out) != tf->size) rc = -1;
  if(rc == 0 && fflush(out) != 0) rc = -1;
  if(rc == 0) {
    int fd = fileno(out);
    if(fd < 0 || fsync(fd) != 0) rc = -1;
  }
  if(fclose(out) != 0) rc = -1;
  if(rc != 0) {
    unlink(tmp);
    return -1;
  }
  if(rename(tmp, tf->path) != 0) {
    unlink(tmp);
    return -1;
  }
  return 0;
}

uint64_t
ti_rtc_now(void) {
  return ((uint64_t)time(NULL) + TI_RTC_EPOCH_OFFSET_SECONDS) * 1000000ULL;
}

/* Exported RtcTick sanity check (ti_ps4.c sanitizes import timestamps). */
int
ti_tick_valid(uint64_t t) {
  return tick_valid(t);
}

int
ti_npwr_valid(const char *npwr) {
  if(!npwr || strlen(npwr) != 12) return 0;
  if(strncmp(npwr, "NPWR", 4)) return 0;
  for(int i = 4; i < 9; i++) {
    if(!isdigit((unsigned char)npwr[i])) return 0;
  }
  if(strncmp(npwr + 9, "_00", 3)) return 0;
  return 1;
}

int
ti_home_root(char *out, size_t out_size) {
  if(!out || out_size == 0) return -1;
  out[0] = 0;

  DIR *dir = opendir(TI_HOME_ROOT);
  if(!dir) return -1;

  struct dirent *de;
  char path[512];
  int found = -1;
  while((de = readdir(dir)) != NULL) {
    if(de->d_name[0] == '.') continue;
    int n = snprintf(path, sizeof(path), TI_HOME_ROOT "/%s/" TI_TROPHY2_SUBDIR,
                     de->d_name);
    if(n < 0 || (size_t)n >= sizeof(path)) continue;
    DIR *probe = opendir(path);
    if(probe) {
      closedir(probe);
      snprintf(out, out_size, TI_HOME_ROOT "/%s", de->d_name);
      found = 0;
      break;
    }
  }
  closedir(dir);
  return found;
}

static void
ti_data_path(char *out, size_t out_size, const char *home,
             const char *npwr, const char *suffix) {
  /* home/trophy2/nobackup/data/<NPWR>/TRPTITLE.DAT */
  snprintf(out, out_size, "%s/" TI_TROPHY2_SUBDIR "/data/%s%s",
           home, npwr, suffix);
}

int
ti_games_scan(ti_game_cb_t cb, void *arg) {
  char home[256];
  char conf_path[512];
  int visited = 0;

  if(!cb) return -1;
  if(ti_home_root(home, sizeof(home)) != 0) return -1;
  /* primary: global config store /user/trophy2/nobackup/conf
   * (conf = per-set configuration, data = per-user progress) */
  DIR *dir = opendir(TI_GLOBAL_CONF);
  if(dir) {
    struct dirent *de;
    while((de = readdir(dir)) != NULL) {
      if(strncmp(de->d_name, "NPWR", 4)) continue;
      if(!ti_npwr_valid(de->d_name)) continue;
      visited++;
      if(cb(de->d_name, arg) != 0) break;
    }
    closedir(dir);
  }
  if(visited > 0) return visited;

  /* fallback: per-user conf (older firmware layout) */
  int n = snprintf(conf_path, sizeof(conf_path),
                   "%s/" TI_TROPHY2_SUBDIR "/conf", home);
  if(n < 0 || (size_t)n >= sizeof(conf_path)) return -1;
  dir = opendir(conf_path);
  if(!dir) return -1;

  struct dirent *de;
  while((de = readdir(dir)) != NULL) {
    if(strncmp(de->d_name, "NPWR", 4)) continue;
    if(!ti_npwr_valid(de->d_name)) continue;
    visited++;
    if(cb(de->d_name, arg) != 0) break;
  }
  closedir(dir);
  return visited;
}

static int
record_state_cmp(const void *a, const void *b) {
  const ti_record_t *ra = a;
  const ti_record_t *rb = b;
  return ra->id < rb->id ? -1 : ra->id > rb->id ? 1 : 0;
}

int
ti_progress_load(const char *npwr, ti_progress_t *out) {
  char home[256];
  char path[512];

  if(!npwr || !out || !ti_npwr_valid(npwr)) return -1;
  memset(out, 0, sizeof(*out));
  if(ti_home_root(home, sizeof(home)) != 0) return -1;

  ti_data_path(path, sizeof(path), home, npwr, TI_DATA_EXT);
  ti_title_file_t tf;
  int rc = title_open(path, "rb", &tf);
  if(rc == 1) return 0;  /* no progress file: game installed, no data yet */
  if(rc != 0) return -1; /* corrupt: header, geometry or page digest */

  /* Record copies come from the directory: entry tag 0x800, copy ci
   * at entry.off + ci * stride (RecordWrite_impl sub_D952E0). Every
   * copy header {tag,size} is verified before the payload is used. */
  size_t max_records = sizeof(out->records) / sizeof(out->records[0]);
  int nrec = 0;
  for(uint32_t i = 0; i < tf.ent_count && nrec < (int)max_records; i++) {
    const ti_title_ent_t *e = &tf.ents[i];
    if(e->tag != TI_RECORD_TAG || e->size < 0x20) continue;
    size_t stride = 0x10 + (size_t)e->size + ((0u - e->size) & 15u);
    for(uint32_t ci = 0; ci < e->count && nrec < (int)max_records; ci++) {
      size_t v = (size_t)e->off + (size_t)ci * stride;
      if(v + 0x10 + e->size > tf.v_end) break;
      if(title_vread32(tf.buf, v) != e->tag ||
         title_vread32(tf.buf, v + 4) != e->size) {
        break;
      }
      uint8_t pay[0x20];
      title_vread(tf.buf, v + 0x10, pay, sizeof(pay));
      ti_record_t r;
      r.id = read_be32(pay);
      if(r.id >= TI_MAX_RECORDS) continue;
      r.state = read_be32(pay + 4);
      r.flags = read_be32(pay + 8);
      r.ts1 = read_be64(pay + 0x10);
      r.ts2 = read_be64(pay + 0x18);
      r.offset = v;
      r.size = e->size;
      /* defensive: one entry per id, later occurrences win */
      int found = -1;
      for(int j = 0; j < nrec; j++) {
        if(out->records[j].id == r.id) { found = j; break; }
      }
      if(found >= 0) out->records[found] = r;
      else out->records[nrec++] = r;
    }
  }
  title_close(&tf);

  qsort(out->records, (size_t)nrec, sizeof(ti_record_t), record_state_cmp);
  out->record_count = nrec;
  out->ok = nrec > 0;

  for(int i = 0; i < nrec; i++) {
    ti_record_t *r = &out->records[i];
    /* never expose out-of-range values as timestamps */
    if(r->ts1 && !tick_valid(r->ts1)) r->ts1 = 0;
    if(r->ts2 && !tick_valid(r->ts2)) r->ts2 = 0;
    if(r->state != TI_STATE_LOCKED) {
      out->unlocked_count++;
      uint64_t ts = r->ts1 ? r->ts1 : r->ts2;
      if(ts && tick_valid(ts) && ts > out->last_unlock_ts) {
        out->last_unlock_ts = ts;
      }
    }
  }
  return 0;
}

/*
 * Core record patcher (buffer-based). The caller holds g_ti_file_lock
 * and `tf` is a fully verified TRPTITLE.DAT. Rewrites the fields this
 * tool owns and leaves the rest of the record untouched:
 *   update (unlock/edit): {id, state, flags, 0@+0xC, ts@+0x10,
 *     0@+0x18 (ts2), ts@+0x20 (zone copy of ts1), 0@+0x28}; the
 *     receipt block +0x30..end is preserved (PSN sync bookkeeping
 *     maintained by ShellCore);
 *   clear (lock): {id, 0, 0, ...} - mirrors np_trophy ClearTrophy,
 *     which zeroes the payload except the id.
 * The SHA-256 digest of every page touched by the patch is
 * recomputed - the console verifies page digests on open
 * (sub_AADF30) and rejects the file with 2153105681 otherwise.
 */
static int
title_patch_record(ti_title_file_t *tf, const ti_record_t *target,
                   uint32_t state, uint32_t flags, uint64_t ts_us,
                   int clear_all) {
  size_t psz = target->size;
  size_t pv = target->offset + 0x10; /* payload, virtual */

  if(psz < 0x20 || target->offset + 0x10 + psz > tf->v_end) return -1;
  if(!clear_all && psz < 0x30) return -1; /* fields would not fit */

  /* the record must still be the one scanned by ti_progress_load() */
  if(title_vread32(tf->buf, pv) != target->id) return -1;

  size_t v0, v1;
  if(clear_all) {
    title_vfill(tf->buf, pv + 4, psz - 4, 0);
    v0 = pv + 4;
    v1 = pv + psz;
  } else {
    title_vwrite32(tf->buf, pv + 4, state);
    title_vwrite32(tf->buf, pv + 8, flags);
    title_vwrite32(tf->buf, pv + 0xC, 0);
    title_vwrite64(tf->buf, pv + 0x10, ts_us);
    title_vwrite64(tf->buf, pv + 0x18, 0);      /* ts2: 0 in every dump */
    title_vwrite64(tf->buf, pv + 0x20, ts_us);  /* zone ts copy of ts1 */
    title_vwrite64(tf->buf, pv + 0x28, 0);
    v0 = pv + 4;
    v1 = pv + 0x30;
  }
  title_redigest(tf->buf, tf->size, v0, v1);
  return 0;
}

/*
 * Single-record write: reloads progress, finds the record, patches it
 * in a fully re-verified buffer (all page digests checked before any
 * modification) and fsyncs. Batch operations use ti_set_all().
 */
static int copy_file(const char *src, const char *dst);

/* One-time safety net: before the first in-session modification of a
 * TRPTITLE.DAT make sure a .bak copy exists. An explicit /api/ti/backup
 * still refreshes it on demand. */
static void
ensure_backup_once(const char *path) {
  char bak[560];
  struct stat sb;

  snprintf(bak, sizeof(bak), "%s.bak", path);
  if(stat(bak, &sb) == 0) return;  /* backup already present */
  if(stat(path, &sb) != 0) return; /* nothing to back up yet */
  if(copy_file(path, bak) != 0) {
    ti_log("auto-backup failed %s errno=%d", bak, errno);
  }
}

static int
ti_record_write(const char *npwr, int trophy_id, uint32_t state,
                uint32_t flags, uint64_t ts_us, int clear_all) {
  char home[256];
  char path[512];
  ti_progress_t progress;
  int rc = -1;

  if(!ti_npwr_valid(npwr) || trophy_id < 0 || trophy_id >= TI_MAX_RECORDS) {
    return -1;
  }
  if(ti_home_root(home, sizeof(home)) != 0) return -1;
  if(ti_progress_load(npwr, &progress) != 0 || !progress.ok) return -1;

  const ti_record_t *target = NULL;
  for(int i = 0; i < progress.record_count; i++) {
    if((int)progress.records[i].id == trophy_id) {
      target = &progress.records[i];
      break;
    }
  }
  if(!target) return -1;

  ti_data_path(path, sizeof(path), home, npwr, TI_DATA_EXT);

  pthread_mutex_lock(&g_ti_file_lock);
  ensure_backup_once(path);
  ti_title_file_t tf;
  if(title_open(path, "r+b", &tf) != 0) {
    pthread_mutex_unlock(&g_ti_file_lock);
    ti_log("record open failed npwr=%s id=%d errno=%d", npwr, trophy_id,
           errno);
    return -1;
  }
  if(title_patch_record(&tf, target, state, flags, ts_us, clear_all) == 0 &&
     title_flush(&tf) == 0) {
    rc = 0;
  } else {
    ti_log("record write failed npwr=%s id=%d errno=%d", npwr, trophy_id,
           errno);
  }
  title_close(&tf);
  pthread_mutex_unlock(&g_ti_file_lock);
  return rc;
}

/* Unlock flags mirror np_trophy SetTrophyFlag (ShellCore 11.20):
 * account-bound bit plus the preserved group mask nibble. */
static uint32_t
unlock_flags_for(const ti_record_t *target) {
  return TI_FLAG_ACCOUNT | (target->flags & 0xF000u);
}

int
ti_record_unlock_ts(const char *npwr, int trophy_id, uint64_t ts_us) {
  char home[256];
  ti_progress_t progress;

  if(!ti_npwr_valid(npwr) || trophy_id < 0 || trophy_id >= TI_MAX_RECORDS) {
    return -1;
  }
  if(ti_home_root(home, sizeof(home)) != 0) return -1;
  if(ti_progress_load(npwr, &progress) != 0 || !progress.ok) return -1;

  const ti_record_t *target = NULL;
  for(int i = 0; i < progress.record_count; i++) {
    if((int)progress.records[i].id == trophy_id) {
      target = &progress.records[i];
      break;
    }
  }
  if(!target) return -1;

  if(ts_us == 0) {
    ts_us = ti_rtc_now();
  } else if(!tick_valid(ts_us)) {
    return -1; /* garbage timestamps must never reach the file */
  }
  return ti_record_write(npwr, trophy_id, TI_STATE_UNLOCKED,
                         unlock_flags_for(target), ts_us, 0);
}

int
ti_record_edit_ts(const char *npwr, int trophy_id, uint64_t ts_us) {
  char home[256];
  ti_progress_t progress;

  if(!ti_npwr_valid(npwr) || trophy_id < 0 || trophy_id >= TI_MAX_RECORDS) {
    return -1;
  }
  if(ti_home_root(home, sizeof(home)) != 0) return -1;
  if(ti_progress_load(npwr, &progress) != 0 || !progress.ok) return -1;

  const ti_record_t *target = NULL;
  for(int i = 0; i < progress.record_count; i++) {
    if((int)progress.records[i].id == trophy_id) {
      target = &progress.records[i];
      break;
    }
  }
  if(!target) return -1;
  if(target->state == TI_STATE_LOCKED) return -1; /* nothing to edit */
  if(ts_us == 0 || !tick_valid(ts_us)) return -1; /* explicit valid date */

  return ti_record_write(npwr, trophy_id, target->state, target->flags,
                         ts_us, 0);
}

static int
ti_record_set_state(const char *npwr, int trophy_id, int unlock) {
  char home[256];
  ti_progress_t progress;

  if(!ti_npwr_valid(npwr) || trophy_id < 0 || trophy_id >= TI_MAX_RECORDS) {
    return -1;
  }
  if(ti_home_root(home, sizeof(home)) != 0) return -1;
  if(ti_progress_load(npwr, &progress) != 0 || !progress.ok) return -1;

  const ti_record_t *target = NULL;
  for(int i = 0; i < progress.record_count; i++) {
    if((int)progress.records[i].id == trophy_id) {
      target = &progress.records[i];
      break;
    }
  }
  if(!target) return -1;
  if(!unlock && target->state == TI_STATE_LOCKED) return 0;
  if(unlock && target->state != TI_STATE_LOCKED) return 0;

  if(unlock) {
    return ti_record_write(npwr, trophy_id, TI_STATE_UNLOCKED,
                           unlock_flags_for(target), ti_rtc_now(), 0);
  }
  return ti_record_write(npwr, trophy_id, TI_STATE_LOCKED, 0, 0, 1);
}

int
ti_record_unlock(const char *npwr, int trophy_id) {
  return ti_record_set_state(npwr, trophy_id, 1);
}

int
ti_record_lock(const char *npwr, int trophy_id) {
  return ti_record_set_state(npwr, trophy_id, 0);
}

/*
 * Batch unlock/lock in one pass: progress is loaded once, the file is
 * re-verified in one buffer, every matching record is patched and all
 * touched page digests are recomputed, followed by a single write and
 * fsync. Returns the number of updated records or -1.
 */
static int
ti_set_all(const char *npwr, int unlock) {
  char home[256];
  char path[512];
  ti_progress_t progress;
  int changed = 0;

  if(!ti_npwr_valid(npwr)) return -1;
  if(ti_home_root(home, sizeof(home)) != 0) return -1;
  if(ti_progress_load(npwr, &progress) != 0 || !progress.ok) return -1;

  ti_data_path(path, sizeof(path), home, npwr, TI_DATA_EXT);
  uint64_t ts = unlock ? ti_rtc_now() : 0;

  pthread_mutex_lock(&g_ti_file_lock);
  ensure_backup_once(path);
  ti_title_file_t tf;
  if(title_open(path, "r+b", &tf) != 0) {
    pthread_mutex_unlock(&g_ti_file_lock);
    ti_log("batch open failed npwr=%s errno=%d", npwr, errno);
    return -1;
  }
  for(int i = 0; i < progress.record_count; i++) {
    const ti_record_t *r = &progress.records[i];
    if(unlock ? (r->state != TI_STATE_LOCKED) : (r->state == TI_STATE_LOCKED)) {
      continue;
    }
    if(title_patch_record(&tf, r,
                          unlock ? TI_STATE_UNLOCKED : TI_STATE_LOCKED,
                          unlock ? unlock_flags_for(r) : 0u,
                          ts, unlock ? 0 : 1) == 0) {
      changed++;
    } else {
      ti_log("batch %s failed npwr=%s id=%u",
             unlock ? "unlock" : "lock", npwr, r->id);
    }
  }
  if(changed > 0) {
    if(title_flush(&tf) != 0) changed = -1;
  }
  title_close(&tf);
  pthread_mutex_unlock(&g_ti_file_lock);
  return changed;
}

int
ti_unlock_all(const char *npwr) {
  return ti_set_all(npwr, 1);
}

int
ti_lock_all(const char *npwr) {
  return ti_set_all(npwr, 0);
}

/*
 * Batch unlock with explicit timestamps in one load/patch/flush cycle:
 * the file is read and verified once, every applicable record is
 * patched in the buffer, and a single tmp+rename write covers them all
 * (a per-record loop would rewrite the whole file once per trophy).
 * Absent ids and already-unlocked records are skipped - they are the
 * caller's "missing"/"already" buckets.
 */
int
ti_unlock_batch_ts(const char *npwr, const ti_unlock_req_t *reqs, int nreqs,
                   int *out_added) {
  char home[256];
  char path[512];
  ti_progress_t progress;
  int added = 0;

  if(out_added) *out_added = 0;
  if(!npwr || !reqs || nreqs <= 0 || nreqs > TI_MAX_RECORDS) return -1;
  if(!ti_npwr_valid(npwr) || ti_home_root(home, sizeof(home)) != 0) return -1;
  if(ti_progress_load(npwr, &progress) != 0 || !progress.ok) return -1;

  ti_data_path(path, sizeof(path), home, npwr, TI_DATA_EXT);
  ensure_backup_once(path);

  pthread_mutex_lock(&g_ti_file_lock);
  ti_title_file_t tf;
  if(title_open(path, "r+b", &tf) != 0) {
    pthread_mutex_unlock(&g_ti_file_lock);
    ti_log("batch unlock open failed npwr=%s errno=%d", npwr, errno);
    return -1;
  }
  for(int j = 0; j < nreqs; j++) {
    if(reqs[j].id < 0 || reqs[j].id >= TI_MAX_RECORDS) continue;
    uint64_t ts = reqs[j].ts_us;
    if(ts == 0) {
      ts = ti_rtc_now();
    } else if(!tick_valid(ts)) {
      continue; /* never write garbage timestamps */
    }
    const ti_record_t *target = NULL;
    for(int i = 0; i < progress.record_count; i++) {
      if((int)progress.records[i].id == reqs[j].id) {
        target = &progress.records[i];
        break;
      }
    }
    if(!target || target->state != TI_STATE_LOCKED) continue;
    if(title_patch_record(&tf, target, TI_STATE_UNLOCKED,
                          unlock_flags_for(target), ts, 0) == 0) {
      added++;
    } else {
      ti_log("batch unlock patch failed npwr=%s id=%d", npwr, reqs[j].id);
    }
  }
  if(added > 0) {
    if(title_flush(&tf) != 0) added = -1; /* nothing durable was written */
  }
  title_close(&tf);
  pthread_mutex_unlock(&g_ti_file_lock);
  if(added < 0) return -1;
  if(out_added) *out_added = added;
  return 0;
}

static int
copy_file(const char *src, const char *dst) {
  FILE *in = fopen(src, "rb");
  if(!in) return -1;
  FILE *out = fopen(dst, "wb");
  if(!out) {
    fclose(in);
    return -1;
  }

  char buf[65536];
  size_t n;
  int rc = 0;
  while((n = fread(buf, 1, sizeof(buf), in)) > 0) {
    if(fwrite(buf, 1, n, out) != n) {
      rc = -1;
      break;
    }
  }
  if(rc == 0 && ferror(in)) rc = -1;
  fclose(in);
  if(rc == 0) {
    fflush(out);
    int fd = fileno(out);
    if(fd < 0 || fsync(fd) != 0) rc = -1;
  }
  if(fclose(out) != 0) rc = -1;
  return rc;
}

int
ti_backup(const char *npwr) {
  char home[256];
  char src[512];
  char dst[512];
  if(!ti_npwr_valid(npwr) || ti_home_root(home, sizeof(home)) != 0) return -1;
  ti_data_path(src, sizeof(src), home, npwr, TI_DATA_EXT);
  ti_data_path(dst, sizeof(dst), home, npwr, TI_BACKUP_EXT);
  return copy_file(src, dst);
}

int
ti_restore(const char *npwr) {
  char home[256];
  char src[512];
  char dst[512];
  if(!ti_npwr_valid(npwr) || ti_home_root(home, sizeof(home)) != 0) return -1;
  ti_data_path(src, sizeof(src), home, npwr, TI_BACKUP_EXT);
  ti_data_path(dst, sizeof(dst), home, npwr, TI_DATA_EXT);
  return copy_file(src, dst);
}

/*
 * Walk every trophy home (/user/home/<uid>/trophy2/nobackup/data/<NPWR>/)
 * and count - or, when do_delete != 0, delete - the TRPTITLE.DAT.bak
 * backups. Only NPWR* directories are considered - the same layout
 * ti_backup/ti_restore write. Returns 0 and fills *out_count (files
 * seen) and *out_bytes (their total size); either out pointer may be
 * NULL. -1 when /user/home is unreadable or an unlink failed (files
 * seen so far are still reported).
 */
int
ti_bak_collect(int do_delete, int *out_count, long *out_bytes) {
  if(out_count) *out_count = 0;
  if(out_bytes) *out_bytes = 0;

  DIR *home = opendir(TI_HOME_ROOT);
  if(!home) return -1;

  struct dirent *de;
  int rc = 0;
  while((de = readdir(home)) != NULL) {
    if(de->d_name[0] == '.') continue;
    char dpath[512];
    int n = snprintf(dpath, sizeof(dpath),
                     TI_HOME_ROOT "/%s/" TI_TROPHY2_SUBDIR "/data",
                     de->d_name);
    if(n < 0 || (size_t)n >= sizeof(dpath)) continue;
    DIR *dd = opendir(dpath);
    if(!dd) continue;
    struct dirent *ge;
    while((ge = readdir(dd)) != NULL) {
      if(ge->d_name[0] == '.') continue;
      if(strncmp(ge->d_name, "NPWR", 4) != 0) continue;
      char bak[640];
      int m = snprintf(bak, sizeof(bak), "%s/%s" TI_BACKUP_EXT,
                       dpath, ge->d_name);
      if(m < 0 || (size_t)m >= sizeof(bak)) continue;
      struct stat sb;
      if(stat(bak, &sb) != 0) continue;
      if(out_count) (*out_count)++;
      if(out_bytes) *out_bytes += (long)sb.st_size;
      if(do_delete && unlink(bak) != 0) rc = -1;
    }
    closedir(dd);
  }
  closedir(home);
  return rc;
}

int
ti_ucp_open(const char *npwr, ti_ucp_t *ucp) {
  char home[256];
  char path[512];

  if(!npwr || !ucp || !ti_npwr_valid(npwr)) return -1;
  memset(ucp, 0, sizeof(*ucp));
  if(ti_home_root(home, sizeof(home)) != 0) return -1;

  /* primary: global config store /user/trophy2/nobackup/conf/<NPWR> */
  snprintf(path, sizeof(path), TI_GLOBAL_CONF "/%s/TROPHY.UCP", npwr);
  FILE *file = fopen(path, "rb");
  if(!file) {
    /* fallback: per-user conf (older firmware layout) */
    snprintf(path, sizeof(path), "%s/" TI_TROPHY2_SUBDIR "/conf/%s/TROPHY.UCP",
             home, npwr);
    file = fopen(path, "rb");
  }
  if(!file) return -1;

  fseek(file, 0, SEEK_END);
  long size = ftell(file);
  fseek(file, 0, SEEK_SET);
  if(size < 0x60) {
    fclose(file);
    return -1;
  }

  ucp->data = malloc((size_t)size);
  if(!ucp->data) {
    fclose(file);
    return -1;
  }
  if(fread(ucp->data, 1, (size_t)size, file) != (size_t)size) {
    free(ucp->data);
    ucp->data = NULL;
    fclose(file);
    return -1;
  }
  fclose(file);
  ucp->size = (size_t)size;

  uint32_t magic = read_be32(ucp->data); /* magic is stored LE; BE read of
                                            0x0AC628B2 bytes gives 0xB228C60A */
  if(magic != 0xB228C60A) {
    free(ucp->data);
    ucp->data = NULL;
    return -1;
  }

  int count = (int)read_be32(ucp->data + 0x10);
  uint32_t toc_entry = read_be32(ucp->data + 0x14);
  /* toc_entry must be exactly 0x40 (the on-disk format); a larger value
   * would walk the entry loop past the buffer before the per-entry
   * range check could run. The whole TOC must also fit in the file. */
  if(count < 0 || count > TI_MAX_RECORDS || toc_entry != 0x40 ||
     0x60 + (size_t)count * 0x40 > ucp->size) {
    free(ucp->data);
    ucp->data = NULL;
    return -1;
  }
  ucp->count = count;

  for(int i = 0; i < count; i++) {
    const uint8_t *e = ucp->data + 0x60 + (size_t)i * toc_entry;
    ti_ucp_entry_t *dst = &ucp->entries[i];
    memcpy(dst->name, e, 32);
    dst->name[32] = 0;
    dst->offset = read_be64(e + 32);
    dst->size = read_be64(e + 40);
    if(dst->offset > ucp->size || dst->size > ucp->size - dst->offset) {
      dst->size = 0; /* out of range entry: neutralize */
    }
  }
  return 0;
}

int
ti_ucp_find(const ti_ucp_t *ucp, const char *name,
            const uint8_t **data, size_t *size) {
  if(!ucp || !name || !data || !size) return -1;
  *data = NULL;
  *size = 0;
  for(int i = 0; i < ucp->count; i++) {
    if(!strcmp(ucp->entries[i].name, name)) {
      if(ucp->entries[i].size == 0) return -1;
      *data = ucp->data + ucp->entries[i].offset;
      *size = (size_t)ucp->entries[i].size;
      return 0;
    }
  }
  return -1;
}

void
ti_ucp_close(ti_ucp_t *ucp) {
  if(!ucp) return;
  free(ucp->data);
  memset(ucp, 0, sizeof(*ucp));
}

/* ------------------- game title lookup (lightweight) ------------------- */

#define TI_TITLE_MAX       128
#define TI_TITLE_CACHE_MAX 64
#define TI_TITLE_BLOB_MAX  (256 * 1024)

typedef struct title_cache {
  char npwr[16];
  int  ok;
  char title[TI_TITLE_MAX];
} title_cache_t;

static pthread_mutex_t g_title_lock = PTHREAD_MUTEX_INITIALIZER;
static title_cache_t   g_title_cache[TI_TITLE_CACHE_MAX];
static int             g_title_cache_n = 0;

static FILE *
title_ucp_open(const char *npwr) {
  char home[256];
  char path[512];
  if(ti_home_root(home, sizeof(home)) != 0) return NULL;
  snprintf(path, sizeof(path), TI_GLOBAL_CONF "/%s/TROPHY.UCP", npwr);
  FILE *file = fopen(path, "rb");
  if(!file) {
    snprintf(path, sizeof(path),
             "%s/" TI_TROPHY2_SUBDIR "/conf/%s/TROPHY.UCP", home, npwr);
    file = fopen(path, "rb");
  }
  return file;
}

/* Read one TOC entry. Returns 0 on success. */
static int
title_toc_entry(FILE *file, uint32_t toc_size, int index,
                char *name, size_t name_size,
                uint64_t *offset, uint64_t *size) {
  uint8_t e[0x40];
  if(toc_size < 0x40 || toc_size > sizeof(e)) return -1;
  long pos = 0x60 + (long)index * (long)toc_size;
  if(fseek(file, pos, SEEK_SET) != 0) return -1;
  if(fread(e, 1, 0x40, file) != 0x40) return -1;
  snprintf(name, name_size, "%.32s", (const char *)e);
  *offset = read_be64(e + 32);
  *size = read_be64(e + 40);
  return 0;
}

/* Read a container entry into a NUL-terminated malloc'd buffer. */
static uint8_t *
title_read_entry(FILE *file, uint64_t offset, uint64_t size, size_t *out_n) {
  if(size == 0 || size > TI_TITLE_BLOB_MAX) return NULL;
  uint8_t *buf = malloc((size_t)size + 1);
  if(!buf) return NULL;
  if(fseek(file, (long)offset, SEEK_SET) != 0 ||
     fread(buf, 1, (size_t)size, file) != (size_t)size) {
    free(buf);
    return NULL;
  }
  buf[size] = 0;
  if(out_n) *out_n = (size_t)size;
  return buf;
}

/* Index of the `"key"` occurrence at or after `from`, or (size_t)-1. */
static size_t
json_find_key(const uint8_t *blob, size_t n, size_t from, const char *key) {
  size_t klen = strlen(key);
  for(size_t i = from; i + klen + 2 <= n; i++) {
    if(blob[i] != '"' || blob[i + klen + 1] != '"') continue;
    if(!memcmp(blob + i + 1, key, klen)) return i;
  }
  return (size_t)-1;
}

/*
 * Value of `"key": "..."` searched from `from`. The search starts at a
 * position where the key `"titleMetadata"` etc. was already located, so
 * the first match after it is the wanted one. Returns the pointer just
 * past the opening quote and the raw (still escaped) length.
 */
static const uint8_t *
json_string_value(const uint8_t *blob, size_t n, size_t from,
                  const char *key, size_t *out_len) {
  size_t klen = strlen(key);
  for(size_t i = from; i + klen + 2 <= n; i++) {
    if(blob[i] != '"' || blob[i + klen + 1] != '"') continue;
    if(memcmp(blob + i + 1, key, klen)) continue;
    size_t j = i + klen + 2;
    while(j < n && (blob[j] == ' ' || blob[j] == '\t' ||
                    blob[j] == '\r' || blob[j] == '\n')) j++;
    if(j >= n || blob[j] != ':') continue;
    j++;
    while(j < n && (blob[j] == ' ' || blob[j] == '\t' ||
                    blob[j] == '\r' || blob[j] == '\n')) j++;
    if(j >= n || blob[j] != '"') continue;
    j++;
    const uint8_t *start = blob + j;
    while(j < n) {
      if(blob[j] == '\\') { j += 2; continue; }
      if(blob[j] == '"') {
        *out_len = (size_t)(blob + j - start);
        return start;
      }
      j++;
    }
    return NULL;
  }
  return NULL;
}

static int
hex_digit(char c) {
  if(c >= '0' && c <= '9') return c - '0';
  if(c >= 'a' && c <= 'f') return c - 'a' + 10;
  if(c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Decode a JSON string (with \uXXXX -> UTF-8) into out. */
static void
json_unescape(const uint8_t *src, size_t len, char *out, size_t out_size) {
  size_t o = 0;
  for(size_t i = 0; i < len && o + 1 < out_size; i++) {
    unsigned char c = src[i];
    if(c != '\\') { out[o++] = (char)c; continue; }
    if(++i >= len) break;
    c = src[i];
    if(c == '"' || c == '\\' || c == '/') out[o++] = (char)c;
    else if(c == 'n') out[o++] = '\n';
    else if(c == 'r') out[o++] = '\r';
    else if(c == 't') out[o++] = '\t';
    else if(c == 'b') out[o++] = '\b';
    else if(c == 'f') out[o++] = '\f';
    else if(c == 'u') {
      if(i + 4 >= len) break;
      unsigned cp = 0;
      int bad = 0;
      for(int k = 1; k <= 4; k++) {
        int d = hex_digit((char)src[i + k]);
        if(d < 0) { bad = 1; break; }
        cp = cp * 16 + (unsigned)d;
      }
      if(bad) { i += 4; continue; }
      i += 4;
      /* surrogate pair */
      if(cp >= 0xD800 && cp <= 0xDBFF && i + 6 < len &&
         src[i + 1] == '\\' && src[i + 2] == 'u') {
        unsigned lo = 0;
        int ok = 1;
        for(int k = 3; k <= 6; k++) {
          int d = hex_digit((char)src[i + k]);
          if(d < 0) { ok = 0; break; }
          lo = lo * 16 + (unsigned)d;
        }
        if(ok && lo >= 0xDC00 && lo <= 0xDFFF) {
          cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
          i += 6;
        }
      }
      if(o + 4 >= out_size) break;
      if(cp < 0x80) out[o++] = (char)cp;
      else if(cp < 0x800) {
        out[o++] = (char)(0xC0 | (cp >> 6));
        out[o++] = (char)(0x80 | (cp & 0x3F));
      } else if(cp < 0x10000) {
        out[o++] = (char)(0xE0 | (cp >> 12));
        out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[o++] = (char)(0x80 | (cp & 0x3F));
      } else {
        out[o++] = (char)(0xF0 | (cp >> 18));
        out[o++] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[o++] = (char)(0x80 | (cp & 0x3F));
      }
    } else out[o++] = (char)c;
  }
  out[o] = 0;
}

/*
 * Game title from tropmeta inside TROPHY.UCP without loading the whole
 * container: reads header + TOC + only the meta entry (a few KB).
 * The language is taken from tropconf.json defaultLanguage, falling back
 * to en-US and then to the first tropmeta_*.json entry. Results are
 * cached in memory per NPWR. Returns 0 on success.
 */
int
ti_game_title(const char *npwr, char *out, size_t out_size) {
  if(!npwr || !out || out_size == 0 || !ti_npwr_valid(npwr)) return -1;
  out[0] = 0;

  pthread_mutex_lock(&g_title_lock);
  for(int i = 0; i < g_title_cache_n; i++) {
    if(strcmp(g_title_cache[i].npwr, npwr)) continue;
    int ok = g_title_cache[i].ok;
    if(ok) snprintf(out, out_size, "%s", g_title_cache[i].title);
    pthread_mutex_unlock(&g_title_lock);
    return ok ? 0 : -1;
  }
  pthread_mutex_unlock(&g_title_lock);

  int ok = -1;
  char title[TI_TITLE_MAX] = "";
  FILE *file = title_ucp_open(npwr);
  if(file) {
    uint8_t hdr[0x60];
    if(fread(hdr, 1, 0x60, file) == 0x60 &&
       read_be32(hdr) == 0xB228C60A) {
      int count = (int)read_be32(hdr + 0x10);
      uint32_t toc_size = read_be32(hdr + 0x14);
      if(count > 0 && count <= TI_MAX_RECORDS &&
         toc_size >= 0x40 && toc_size <= 0x100) {
        char lang[32] = "";
        char meta_name[40] = "";
        char fallback[40] = "";
        /* scan TOC: pick the meta entry for the default language */
        for(int i = 0; i < count && !meta_name[0]; i++) {
          char name[40];
          uint64_t off, size;
          if(title_toc_entry(file, toc_size, i, name, sizeof(name),
                             &off, &size)) break;
          if(!strncmp(name, "tropmeta_", 9) && strlen(name) > 9) {
            if(!fallback[0]) snprintf(fallback, sizeof(fallback), "%s", name);
            continue;
          }
          if(!strcmp(name, "tropconf.json")) {
            size_t n = 0;
            uint8_t *blob = title_read_entry(file, off, size, &n);
            if(!blob) continue;
            size_t vl = 0;
            const uint8_t *v = json_string_value(blob, n, 0,
                "defaultLanguage", &vl);
            if(v && vl > 0 && vl < sizeof(lang)) {
              int bad = 0;
              for(size_t k = 0; k < vl; k++) {
                char c = (char)v[k];
                if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     c == '-')) { bad = 1; break; }
              }
              if(!bad) { memcpy(lang, v, vl); lang[vl] = 0; }
            }
            free(blob);
          }
        }
        if(lang[0]) {
          /* second TOC pass: exact match on tropmeta_<lang>.json */
          char want[48];
          snprintf(want, sizeof(want), "tropmeta_%.31s.json", lang);
          for(int i = 0; i < count; i++) {
            char name[40];
            uint64_t off, size;
            if(title_toc_entry(file, toc_size, i, name, sizeof(name),
                               &off, &size)) break;
            if(!strcmp(name, want)) {
              snprintf(meta_name, sizeof(meta_name), "%s", name);
              break;
            }
          }
        }
        if(!meta_name[0] && fallback[0]) {
          snprintf(meta_name, sizeof(meta_name), "%s", fallback);
        }
        if(meta_name[0]) {
          for(int i = 0; i < count; i++) {
            char name[40];
            uint64_t off, size;
            if(title_toc_entry(file, toc_size, i, name, sizeof(name),
                               &off, &size)) break;
            if(strcmp(name, meta_name)) continue;
            size_t n = 0;
            uint8_t *blob = title_read_entry(file, off, size, &n);
            if(!blob) break;
            size_t tm = json_find_key(blob, n, 0, "titleMetadata");
            if(tm != (size_t)-1) {
              size_t vl = 0;
              const uint8_t *v = json_string_value(blob, n, tm, "name", &vl);
              if(v && vl) json_unescape(v, vl, title, sizeof(title));
            }
            free(blob);
            break;
          }
        }
      }
    }
    fclose(file);
    if(title[0]) ok = 0;
  }

  pthread_mutex_lock(&g_title_lock);
  if(g_title_cache_n < TI_TITLE_CACHE_MAX) {
    title_cache_t *slot = &g_title_cache[g_title_cache_n++];
    snprintf(slot->npwr, sizeof(slot->npwr), "%s", npwr);
    slot->ok = ok == 0;
    snprintf(slot->title, sizeof(slot->title), "%s", title);
  }
  pthread_mutex_unlock(&g_title_lock);
  if(ok == 0) snprintf(out, out_size, "%s", title);
  return ok;
}

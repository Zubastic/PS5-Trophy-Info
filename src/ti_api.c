/*
 * Trophy Info - JSON API endpoints.
 *
 *  GET  /api/ti/games                list games with progress summary
 *  GET  /api/ti/game?npwr=NPWR...    progress records of one game
 *  GET  /api/ti/conf?npwr=NPWR...    raw tropconf.json from TROPHY.UCP
 *  GET  /api/ti/meta?npwr=&lang=     raw tropmeta_<lang>.json (fallback en-US)
 *  GET  /api/ti/icon?npwr=&name=     png entry from TROPHY.UCP
 *  GET  /api/ti/ucp-files?npwr=      entry names of TROPHY.UCP
 *  POST /api/ti/unlock?npwr=&id=     unlock one trophy (id=all -> all),
 *                                    optional &ts=<unix seconds> date
 *  POST /api/ti/edit?npwr=&id=&ts=   change unlock date of an unlocked
 *                                    trophy (ts required, unix seconds)
 *  POST /api/ti/lock?npwr=&id=       revert one trophy (id=all -> all)
 *  POST /api/ti/backup?npwr=         copy TRPTITLE.DAT -> .bak
 *  POST /api/ti/restore?npwr=        copy .bak -> TRPTITLE.DAT
 *  GET  /api/ti/ps4/scan?path=       find PS4 trophy export sets
 *                                    (path optional: common mounts probed)
 *  GET  /api/ti/ps4/game?path=       records of one export set folder
 *  GET  /api/ti/ps4/convert?path=&npwr=  dry-run import preview
 *  POST /api/ti/ps4/import?path=&npwr=&keepTs=1  apply export -> PS5 game
 *
 *  Trophy fake engine (in-process, ti_fake_mono.c):
 *  GET  /api/ti/trophy/state         engine snapshot for the Profile panel
 *  POST /api/ti/trophy/set?slot=&v=  fake slot on (v<0 = off);
 *                                    0 lvl 1 prog 2 tier 3 pt 4 gd 5 sv
 *                                    6 br 7 accountId flag (on/off)
 *  POST /api/ti/trophy/real?slot=    stop enforcing slot
 *  POST /api/ti/trophy/calc?pt=&gd=&sv=&br=  counts -> level (auto on)
 *  POST /api/ti/trophy/calc?pts=     raw points -> fixed level
 *  POST /api/ti/trophy/auto?on=0|1   auto recalc toggle
 *  POST /api/ti/trophy/restore       disarm everything
 *
 *  App settings / .bak cleanup (in-process, ti_app_installer.c +
 *  ti_trophy.c):
 *  GET  /api/ti/settings             tile preference + installed state
 *                                    + .bak stats
 *  POST /api/ti/settings?tile=0|1    save the tile preference and apply
 *                                    it (1 installs the launcher,
 *                                    0 removes the installed tile)
 *  POST ...?tileLang=0|1             switch the tile title language
 *                                    (a change with the tile installed
 *                                    forces a reinstall)
 *  POST ...?tileSection=0|1          move the tile between the Games
 *                                    section (0) and the programs menu
 *                                    (1; forces a reinstall too)
 *  POST /api/ti/bakclean             delete every TRPTITLE.DAT.bak
 *                                    across all trophy homes
 *  POST /api/ti/uninstall            remove the home-screen tile and
 *                                    persist tile=0
 *  GET  /api/ti/eng?path=/dmem&...   read-only proxy to the engine
 *                                    control port (diagnostics)
 */

#include "ti_api.h"

#include <stdio.h>
#include <string.h>

#include "ti_app_installer.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "ti_diag.h"
#include "ti_fake.h"
#include "ti_json_escape.h"
#include "ti_notify.h"
#include "ti_ps4.h"
#include "ti_trophy.h"
#include "websrv.h"

/* Running big-app detection (same pattern as Game Compressor's
 * gc_api_sm.c): sceSystemServiceGetAppIdOfRunningBigApp returns >= 0
 * when any game/big app is currently running. Modifying TRPTITLE.DAT
 * while the trophy daemon holds the context in memory would be
 * overwritten when the game closes. */
extern int sceSystemServiceGetAppIdOfRunningBigApp(void) __attribute__((weak));

static int
ti_big_app_running(void) {
  if(!sceSystemServiceGetAppIdOfRunningBigApp) return 0;
  return sceSystemServiceGetAppIdOfRunningBigApp() >= 0;
}

static int
ti_write_blocked(const http_request_t *req) {
  char force[8];
  int forced = websrv_get_query_arg(req, "force", force, sizeof(force)) &&
               (!strcmp(force, "1") || !strcasecmp(force, "true"));
  if(forced) return 0;
  if(!ti_big_app_running()) return 0;
  websrv_send_error_json(req->fd, 409,
                         "game is running; close it before modifying trophies");
  return 1;
}

/* Map a TI_ERR_* code from the ti_trophy core to a distinct HTTP status
 * and message, log the reason and send the response. `op` names the
 * failing operation ("unlock", "edit", "lock", "backup", ...). */
static int
api_send_ti_error(const http_request_t *req, int rc, const char *op) {
  int status;
  const char *msg;

  switch(rc) {
  case TI_ERR_NO_HOME:
    status = 404;
    msg = "trophy home not found (no trophy data for the current user)";
    break;
  case TI_ERR_NO_FILE:
    status = 404;
    msg = "TRPTITLE.DAT not found (game has no trophy data yet)";
    break;
  case TI_ERR_NO_RECORDS:
    status = 404;
    msg = "TRPTITLE.DAT has no trophy records";
    break;
  case TI_ERR_CORRUPT:
    status = 422;
    msg = "TRPTITLE.DAT corrupt (page digest or geometry check failed)";
    break;
  case TI_ERR_NO_RECORD:
    status = 404;
    msg = "trophy record missing";
    break;
  case TI_ERR_STATE:
    status = 409;
    msg = "trophy record is locked";
    break;
  case TI_ERR_TS:
    status = 400;
    msg = "invalid timestamp";
    break;
  case TI_ERR_GEOM:
    status = 500;
    msg = "record layout rejected (file changed during operation?)";
    break;
  case TI_ERR_IO:
    status = 500;
    msg = "trophy file I/O error";
    break;
  default:
    status = 500;
    msg = "operation failed";
    break;
  }
  char body[192];
  snprintf(body, sizeof(body), "%s: %s (rc=%d)", op, msg, rc);
  ti_log("api %s rc=%d (%s)", op, rc, ti_err_str(rc));
  return websrv_send_error_json(req->fd, status, body);
}

/* Growable text buffer for JSON responses. */
typedef struct strbuf {
  char  *data;
  size_t len;
  size_t cap;
} strbuf_t;

static int
strbuf_init(strbuf_t *sb, size_t cap) {
  sb->data = malloc(cap);
  if(!sb->data) return -1;
  sb->data[0] = 0;
  sb->len = 0;
  sb->cap = cap;
  return 0;
}

static int
strbuf_append(strbuf_t *sb, const char *text, size_t n) {
  if(sb->len + n + 1 > sb->cap) {
    size_t new_cap = sb->cap * 2;
    while(sb->len + n + 1 > new_cap) new_cap *= 2;
    char *p = realloc(sb->data, new_cap);
    if(!p) return -1;
    sb->data = p;
    sb->cap = new_cap;
  }
  memcpy(sb->data + sb->len, text, n);
  sb->len += n;
  sb->data[sb->len] = 0;
  return 0;
}

static int
strbuf_append_str(strbuf_t *sb, const char *text) {
  return strbuf_append(sb, text, strlen(text));
}

/* Append a JSON-escaped string, adding surrounding quotes. */
static int
strbuf_append_json_str(strbuf_t *sb, const char *text) {
  size_t n = strlen(text ? text : "");
  /* worst case: every char escaped as \uXXXX */
  char *tmp = malloc(n * 6 + 3);
  if(!tmp) return -1;
  size_t pos = 0;
  tmp[pos++] = '"';
  for(const unsigned char *p = (const unsigned char *)(text ? text : "");
      *p && pos + 7 < n * 6 + 3; p++) {
    if(*p == '"' || *p == '\\') {
      tmp[pos++] = '\\';
      tmp[pos++] = (char)*p;
    } else if(*p == '\n') {
      tmp[pos++] = '\\';
      tmp[pos++] = 'n';
    } else if(*p == '\r') {
      tmp[pos++] = '\\';
      tmp[pos++] = 'r';
    } else if(*p == '\t') {
      tmp[pos++] = '\\';
      tmp[pos++] = 't';
    } else if(*p < 0x20) {
      int w = snprintf(tmp + pos, 8, "\\u%04x", *p);
      if(w < 0) break;
      pos += (size_t)w;
    } else {
      tmp[pos++] = (char)*p;
    }
  }
  tmp[pos++] = '"';
  tmp[pos] = 0;
  int rc = strbuf_append(sb, tmp, pos);
  free(tmp);
  return rc;
}

/* Append raw bytes as a JSON string value (no JSON structure inside). */
static int
strbuf_append_json_blob(strbuf_t *sb, const char *blob, size_t size) {
  if(strbuf_append(sb, "\"", 1) != 0) return -1;
  for(size_t i = 0; i < size; i++) {
    unsigned char c = (unsigned char)blob[i];
    char esc[8];
    if(c == '"' || c == '\\') {
      esc[0] = '\\';
      esc[1] = (char)c;
      if(strbuf_append(sb, esc, 2) != 0) return -1;
    } else if(c == '\n') {
      if(strbuf_append(sb, "\\n", 2) != 0) return -1;
    } else if(c == '\r') {
      if(strbuf_append(sb, "\\r", 2) != 0) return -1;
    } else if(c == '\t') {
      if(strbuf_append(sb, "\\t", 2) != 0) return -1;
    } else if(c < 0x20) {
      int w = snprintf(esc, sizeof(esc), "\\u%04x", c);
      if(w < 0 || strbuf_append(sb, esc, (size_t)w) != 0) return -1;
    } else {
      if(strbuf_append(sb, (const char *)&blob[i], 1) != 0) return -1;
    }
  }
  return strbuf_append(sb, "\"", 1);
}

typedef struct games_scan_ctx {
  strbuf_t *sb;
  int       first;
} games_scan_ctx_t;

static int
games_scan_cb(const char *npwr, void *arg) {
  games_scan_ctx_t *ctx = arg;
  ti_progress_t progress;
  ti_progress_load(npwr, &progress);

  char title[192];
  int have_title = ti_game_title(npwr, title, sizeof(title)) == 0;

  char head[64];
  if(!ctx->first) strbuf_append_str(ctx->sb, ",");
  ctx->first = 0;
  snprintf(head, sizeof(head), "{\"npwr\":");
  strbuf_append_str(ctx->sb, head);
  strbuf_append_json_str(ctx->sb, npwr);
  if(have_title) {
    strbuf_append_str(ctx->sb, ",\"title\":");
    strbuf_append_json_str(ctx->sb, title);
  }
  char tail[192];
  snprintf(tail, sizeof(tail),
           ",\"records\":%d,\"unlocked\":%d,\"hasData\":%s,"
           "\"lastUnlock\":%llu}",
           progress.record_count, progress.unlocked_count,
           progress.ok ? "true" : "false",
           (unsigned long long)progress.last_unlock_ts);
  strbuf_append_str(ctx->sb, tail);
  return 0;
}

static int
games_request(const http_request_t *req) {
  strbuf_t sb;
  if(strbuf_init(&sb, 16384) != 0) {
    return websrv_send_error_json(req->fd, 500, "out of memory");
  }
  strbuf_append_str(&sb, "{\"ok\":true,\"games\":[");
  games_scan_ctx_t ctx = { &sb, 1 };
  int rc = ti_games_scan(games_scan_cb, &ctx);
  strbuf_append_str(&sb, "]}");
  if(rc < 0) {
    free(sb.data);
    return api_send_ti_error(req, rc, "games scan");
  }
  int out = websrv_send(req->fd, 200, "application/json", sb.data, sb.len);
  free(sb.data);
  return out;
}

static int
game_request(const http_request_t *req) {
  char npwr[32];
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }

  ti_progress_t progress;
  int prc = ti_progress_load(npwr, &progress);
  /* no file / no records still renders an empty game page */
  if(prc != 0 && prc != TI_ERR_NO_FILE && prc != TI_ERR_NO_RECORDS) {
    return api_send_ti_error(req, prc, "game progress");
  }

  strbuf_t sb;
  if(strbuf_init(&sb, 16384) != 0) {
    return websrv_send_error_json(req->fd, 500, "out of memory");
  }
  char head[128];
  snprintf(head, sizeof(head),
           "{\"ok\":true,\"npwr\":");
  strbuf_append_str(&sb, head);
  strbuf_append_json_str(&sb, npwr);
  snprintf(head, sizeof(head), ",\"records\":%d,\"unlocked\":%d,\"list\":[",
           progress.record_count, progress.unlocked_count);
  strbuf_append_str(&sb, head);
  for(int i = 0; i < progress.record_count; i++) {
    const ti_record_t *r = &progress.records[i];
    char row[256];
    snprintf(row, sizeof(row),
             "%s{\"id\":%u,\"state\":%u,\"flags\":%u,"
             "\"ts1\":%llu,\"ts2\":%llu}",
             i ? "," : "", r->id, r->state, r->flags,
             (unsigned long long)r->ts1, (unsigned long long)r->ts2);
    strbuf_append_str(&sb, row);
  }
  strbuf_append_str(&sb, "]}");
  int out = websrv_send(req->fd, 200, "application/json", sb.data, sb.len);
  free(sb.data);
  return out;
}

/* Find a raw json/png entry inside TROPHY.UCP and send it.
 * Returns the HTTP status code that was sent (200/404/...). */
static int
ucp_blob_request(const http_request_t *req, const char *entry_name,
                 const char *mime) {
  char npwr[32];
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    websrv_send_error_json(req->fd, 400, "bad npwr");
    return 400;
  }

  ti_ucp_t ucp;
  if(ti_ucp_open(npwr, &ucp) != 0) {
    websrv_send_error_json(req->fd, 404, "trophy set not found");
    return 404;
  }

  const uint8_t *data = NULL;
  size_t size = 0;
  int rc = ti_ucp_find(&ucp, entry_name, &data, &size);
  if(rc != 0) {
    ti_ucp_close(&ucp);
    websrv_send_error_json(req->fd, 404, "entry not found");
    return 404;
  }

  if(mime) {
    /* raw passthrough (icons): UCP content is immutable, cache a week
     * (the UI also keeps its own IndexedDB copy) */
    int out = websrv_send_cached(req->fd, 200, mime, data, size, 604800);
    ti_ucp_close(&ucp);
    return out == 0 ? 200 : 500;
  }

  /* json: wrap into {"ok":true,"name":"...","data":"<escaped json>"} */
  strbuf_t sb;
  if(strbuf_init(&sb, size * 2 + 256) != 0) {
    ti_ucp_close(&ucp);
    websrv_send_error_json(req->fd, 500, "out of memory");
    return 500;
  }
  strbuf_append_str(&sb, "{\"ok\":true,\"name\":");
  strbuf_append_json_str(&sb, entry_name);
  strbuf_append_str(&sb, ",\"data\":");
  strbuf_append_json_blob(&sb, (const char *)data, size);  strbuf_append_str(&sb, "}");
  ti_ucp_close(&ucp);
  int out = websrv_send(req->fd, 200, "application/json", sb.data, sb.len);
  free(sb.data);
  return out == 0 ? 200 : 500;
}

static int
conf_request(const http_request_t *req) {
  return ucp_blob_request(req, "tropconf.json", NULL);
}

static int
meta_request(const http_request_t *req) {
  char lang[32];
  char entry[64];
  if(!websrv_get_query_arg(req, "lang", lang, sizeof(lang)) || !lang[0]) {
    snprintf(lang, sizeof(lang), "%s", "ru-RU");
  }
  /* allow only safe characters */
  for(char *p = lang; *p; p++) {
    if(!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
         *p == '-')) {
      return websrv_send_error_json(req->fd, 400, "bad lang");
    }
  }
  snprintf(entry, sizeof(entry), "tropmeta_%.32s.json", lang);
  int status = ucp_blob_request(req, entry, NULL);
  if(status == 404) {
    /* fall back to en-US, then to any tropmeta_*.json */
    snprintf(entry, sizeof(entry), "tropmeta_en-US.json");
    status = ucp_blob_request(req, entry, NULL);
    if(status != 404) return status;
    /* brute-force a few common languages */
    static const char *fallbacks[] = {
      "en-US", "ru-RU", "de-DE", "fr-FR", "es-ES", "it-IT", "ja-JP",
      "ko-KR", "zh-Hans", "zh-Hant", "pt-BR", "pl-PL", "cs-CZ", "hu-HU",
      "da-DK", "sv-SE", "no-NO", "fi-FI", "nl-NL", "el-GR", "ro-RO",
      "tr-TR", "ar-AE", "th-TH"
    };
    for(size_t i = 0; i < sizeof(fallbacks) / sizeof(fallbacks[0]); i++) {
      snprintf(entry, sizeof(entry), "tropmeta_%s.json", fallbacks[i]);
      status = ucp_blob_request(req, entry, NULL);
      if(status != 404) return status;
    }
  }
  return status;
}

static int
icon_name_valid(const char *name) {
  size_t n = strlen(name ? name : "");
  if(n < 5 || n > 32) return 0;
  if(strcmp(name + n - 4, ".png")) return 0;
  for(size_t i = 0; i < n; i++) {
    char c = name[i];
    if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) {
      return 0;
    }
  }
  return 1;
}

/*
 * GET /api/ti/icon?npwr=&name=icon0 — set cover without knowing the
 * exact localized entry name: sends the first icon0*.png entry.
 */
static int
ucp_icon0_request(const http_request_t *req) {
  char npwr[32];
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }
  ti_ucp_t ucp;
  if(ti_ucp_open(npwr, &ucp) != 0) {
    return websrv_send_error_json(req->fd, 404, "trophy set not found");
  }
  int found = -1;
  for(int i = 0; i < ucp.count; i++) {
    const char *name = ucp.entries[i].name;
    size_t n = strlen(name);
    /* icon0.png is exactly 9 chars; localized icon0_<lang>.png longer */
    if(n >= 9 && !strncmp(name, "icon0", 5) && !strcasecmp(name + n - 4, ".png")
       && ucp.entries[i].size > 0) {
      found = i;
      break;
    }
  }
  if(found < 0) {
    ti_ucp_close(&ucp);
    return websrv_send_error_json(req->fd, 404, "icon not found");
  }
  int out = websrv_send_cached(req->fd, 200, "image/png",
                               ucp.data + ucp.entries[found].offset,
                               (size_t)ucp.entries[found].size, 300);
  ti_ucp_close(&ucp);
  return out == 0 ? 200 : 500;
}

static int
icon_request(const http_request_t *req) {
  char name[64];
  if(!websrv_get_query_arg(req, "name", name, sizeof(name))) {
    return websrv_send_error_json(req->fd, 400, "bad icon name");
  }
  /* alias before the .png check: "icon0" is not a literal entry name */
  if(!strcmp(name, "icon0")) return ucp_icon0_request(req);
  if(!icon_name_valid(name)) {
    return websrv_send_error_json(req->fd, 400, "bad icon name");
  }
  return ucp_blob_request(req, name, "image/png");
}

static int
ucp_files_request(const http_request_t *req) {
  char npwr[32];
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }
  ti_ucp_t ucp;
  if(ti_ucp_open(npwr, &ucp) != 0) {
    return websrv_send_error_json(req->fd, 404, "trophy set not found");
  }
  strbuf_t sb;
  if(strbuf_init(&sb, 4096) != 0) {
    ti_ucp_close(&ucp);
    return websrv_send_error_json(req->fd, 500, "out of memory");
  }
  strbuf_append_str(&sb, "{\"ok\":true,\"files\":[");
  for(int i = 0; i < ucp.count; i++) {
    if(i) strbuf_append_str(&sb, ",");
    strbuf_append_json_str(&sb, ucp.entries[i].name);
  }
  strbuf_append_str(&sb, "]}");
  ti_ucp_close(&ucp);
  int out = websrv_send(req->fd, 200, "application/json", sb.data, sb.len);
  free(sb.data);
  return out;
}

static int
parse_trophy_id(const char *value, int *out_id, int *out_all) {
  if(!value || !out_id || !out_all) return -1;
  *out_id = 0;
  *out_all = 0;
  if(!strcmp(value, "all")) {
    *out_all = 1;
    return 0;
  }
  char *end = NULL;
  long id = strtol(value, &end, 10);
  if(end == value || id < 0 || id >= TI_MAX_RECORDS) return -1;
  *out_id = (int)id;
  return 0;
}

/* Optional &ts=<unix seconds> -> RtcTick us. Returns 1 on parse error. */
static int
parse_unix_ts(const char *value, uint64_t *out_ts_us) {
  if(!value || !out_ts_us) return -1;
  if(!value[0]) return -1;
  char *end = NULL;
  unsigned long long secs = strtoull(value, &end, 10);
  if(end == value || *end != 0) return -1;
  if(secs < 1000000000ULL || secs > 4102444800ULL) return -1; /* 2001..2100 */
  *out_ts_us = (secs + TI_RTC_EPOCH_OFFSET_SECONDS) * 1000000ULL;
  return 0;
}

static int
unlock_request(const http_request_t *req) {
  char npwr[32];
  char id[16];
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }
  int trophy_id = 0;
  int all = 0;
  if(!websrv_get_query_arg(req, "id", id, sizeof(id)) ||
     parse_trophy_id(id, &trophy_id, &all) != 0) {
    return websrv_send_error_json(req->fd, 400, "bad trophy id");
  }
  uint64_t ts_us = 0; /* 0 = now */
  char ts[32];
  if(websrv_get_query_arg(req, "ts", ts, sizeof(ts)) &&
     parse_unix_ts(ts, &ts_us) != 0) {
    return websrv_send_error_json(req->fd, 400, "bad ts");
  }
  if(ti_write_blocked(req)) return 409;

  if(all) {
    if(ts_us != 0) {
      return websrv_send_error_json(req->fd, 400, "ts not allowed with id=all");
    }
    int changed = ti_unlock_all(npwr);
    if(changed < 0) {
      return api_send_ti_error(req, changed, "unlock-all");
    }
    char body[128];
    int n = snprintf(body, sizeof(body),
                     "{\"ok\":true,\"changed\":%d}", changed);
    if(changed > 0) ti_notify_message("Trophies unlocked", npwr);
    return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
  }

  int urc = ti_record_unlock_ts(npwr, trophy_id, ts_us);
  if(urc != 0) {
    return api_send_ti_error(req, urc, "unlock");
  }
  char body[128];
  int n = snprintf(body, sizeof(body),
                   "{\"ok\":true,\"id\":%d,\"state\":%d}", trophy_id,
                   TI_STATE_UNLOCKED);
  ti_notify_message("Trophy unlocked", npwr);
  return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
}

static int
edit_request(const http_request_t *req) {
  char npwr[32];
  char id[16];
  char ts[32];
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }
  int trophy_id = 0;
  int all = 0;
  if(!websrv_get_query_arg(req, "id", id, sizeof(id)) ||
     parse_trophy_id(id, &trophy_id, &all) != 0 || all) {
    return websrv_send_error_json(req->fd, 400, "bad trophy id");
  }
  uint64_t ts_us = 0;
  if(!websrv_get_query_arg(req, "ts", ts, sizeof(ts)) ||
     parse_unix_ts(ts, &ts_us) != 0) {
    return websrv_send_error_json(req->fd, 400, "ts required");
  }
  if(ti_write_blocked(req)) return 409;
  int erc = ti_record_edit_ts(npwr, trophy_id, ts_us);
  if(erc != 0) {
    return api_send_ti_error(req, erc, "edit");
  }
  char body[128];
  int n = snprintf(body, sizeof(body), "{\"ok\":true,\"id\":%d,\"edited\":true}",
                   trophy_id);
  return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
}

static int
lock_request(const http_request_t *req) {
  char npwr[32];
  char id[16];
  int trophy_id = 0;
  int all = 0;
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }
  if(!websrv_get_query_arg(req, "id", id, sizeof(id)) ||
     parse_trophy_id(id, &trophy_id, &all) != 0) {
    return websrv_send_error_json(req->fd, 400, "bad trophy id");
  }
  if(ti_write_blocked(req)) return 409;

  if(all) {
    int changed = ti_lock_all(npwr);
    if(changed < 0) {
      return api_send_ti_error(req, changed, "lock-all");
    }
    char body[128];
    int n = snprintf(body, sizeof(body), "{\"ok\":true,\"changed\":%d}",
                     changed);
    return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
  }

  int lrc = ti_record_lock(npwr, trophy_id);
  if(lrc != 0) {
    return api_send_ti_error(req, lrc, "lock");
  }
  char body[96];
  int n = snprintf(body, sizeof(body),
                   "{\"ok\":true,\"id\":%d,\"state\":0}", trophy_id);
  return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
}

static int
backup_request(const http_request_t *req) {
  char npwr[32];
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }
  int brc = ti_backup(npwr);
  if(brc != 0) {
    return api_send_ti_error(req, brc, "backup");
  }
  return websrv_send(req->fd, 200, "application/json",
                     "{\"ok\":true,\"backup\":true}", 24);
}

/* ------------------------- PS4 export (v1) ------------------------- */

static int
ps4_path_arg(const http_request_t *req, char *path, size_t path_size) {
  if(!websrv_get_query_arg(req, "path", path, path_size) || !path[0]) {
    return 0;
  }
  return ti_ps4_path_valid(path);
}

typedef struct ps4_scan_ctx {
  strbuf_t *sb;
  int       first;
  int       limit;
} ps4_scan_ctx_t;

static int
ps4_scan_cb(const ti_ps4_set_t *set, void *arg) {
  ps4_scan_ctx_t *ctx = arg;
  if(ctx->limit <= 0) return 1; /* stop */
  ctx->limit--;
  if(!ctx->first) strbuf_append_str(ctx->sb, ",");
  ctx->first = 0;
  strbuf_append_str(ctx->sb, "{\"dir\":");
  strbuf_append_json_str(ctx->sb, set->dir);
  strbuf_append_str(ctx->sb, ",\"uid\":");
  strbuf_append_json_str(ctx->sb, set->uid);
  strbuf_append_str(ctx->sb, ",\"npwr\":");
  strbuf_append_json_str(ctx->sb, set->npwr);
  char tail[128];
  snprintf(tail, sizeof(tail), ",\"records\":%d,\"unlocked\":%d}",
           set->record_count, set->unlocked_count);
  strbuf_append_str(ctx->sb, tail);
  return 0;
}

static int
ps4_scan_request(const http_request_t *req) {
  char path[512];
  char roots[8][256];
  strbuf_t sb;
  int total = 0;

  if(strbuf_init(&sb, 4096) != 0) {
    return websrv_send_error_json(req->fd, 500, "out of memory");
  }
  strbuf_append_str(&sb, "{\"ok\":true,\"sets\":[");

  if(ps4_path_arg(req, path, sizeof(path))) {
    ps4_scan_ctx_t ctx = { &sb, 1, 64 };
    int rc = ti_ps4_scan(path, ps4_scan_cb, &ctx);
    if(rc < 0) {
      free(sb.data);
      return websrv_send_error_json(req->fd, 404,
                                    "path not found or no export sets");
    }
    total = rc;
  } else {
    int roots_n = ti_ps4_default_roots(roots, 8);
    ps4_scan_ctx_t ctx = { &sb, 1, 64 };
    for(int i = 0; i < roots_n; i++) {
      int rc = ti_ps4_scan(roots[i], ps4_scan_cb, &ctx);
      if(rc > 0) total += rc;
    }
  }

  strbuf_append_str(&sb, "],\"count\":");
  char tail[32];
  snprintf(tail, sizeof(tail), "%d}", total);
  strbuf_append_str(&sb, tail);
  int out = websrv_send(req->fd, 200, "application/json", sb.data, sb.len);
  free(sb.data);
  return out;
}

static int
ps4_game_request(const http_request_t *req) {
  char path[512];
  if(!ps4_path_arg(req, path, sizeof(path))) {
    return websrv_send_error_json(req->fd, 400, "bad path");
  }
  ti_ps4_set_t set;
  if(ti_ps4_set_parse(path, &set) != 0 || !set.ok) {
    return websrv_send_error_json(req->fd, 404,
                                  "no v1 TRPTITLE.DAT in this folder");
  }
  strbuf_t sb;
  if(strbuf_init(&sb, 8192) != 0) {
    return websrv_send_error_json(req->fd, 500, "out of memory");
  }
  strbuf_append_str(&sb, "{\"ok\":true,\"dir\":");
  strbuf_append_json_str(&sb, set.dir);
  strbuf_append_str(&sb, ",\"uid\":");
  strbuf_append_json_str(&sb, set.uid);
  strbuf_append_str(&sb, ",\"npwr\":");
  strbuf_append_json_str(&sb, set.npwr);
  char head[128];
  snprintf(head, sizeof(head), ",\"records\":%d,\"unlocked\":%d,\"list\":[",
           set.record_count, set.unlocked_count);
  strbuf_append_str(&sb, head);
  for(int i = 0; i < set.record_count; i++) {
    const ti_ps4_record_t *r = &set.records[i];
    char row[160];
    snprintf(row, sizeof(row),
             "%s{\"id\":%u,\"state\":%u,\"ts1\":%llu,\"ts2\":%llu}",
             i ? "," : "", r->id, r->state,
             (unsigned long long)r->ts1, (unsigned long long)r->ts2);
    strbuf_append_str(&sb, row);
  }
  strbuf_append_str(&sb, "]}");
  int out = websrv_send(req->fd, 200, "application/json", sb.data, sb.len);
  free(sb.data);
  return out;
}

/* Shared body of convert (dry-run) and import (apply). */
static int
ps4_import_common(const http_request_t *req, int apply) {
  char path[512];
  char npwr[32];
  char keepts[16];
  if(!ps4_path_arg(req, path, sizeof(path))) {
    return websrv_send_error_json(req->fd, 400, "bad path");
  }
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }
  int keep_ts = 1;
  if(websrv_get_query_arg(req, "keepTs", keepts, sizeof(keepts)) &&
     (!strcmp(keepts, "0") || !strcasecmp(keepts, "false"))) {
    keep_ts = 0;
  }

  ti_ps4_set_t set;
  if(ti_ps4_set_parse(path, &set) != 0 || !set.ok) {
    return websrv_send_error_json(req->fd, 404,
                                  "no v1 TRPTITLE.DAT in this folder");
  }

  ti_progress_t target;
  int trc = ti_progress_load(npwr, &target);
  if(trc != 0 && trc != TI_ERR_NO_FILE && trc != TI_ERR_NO_RECORDS) {
    return api_send_ti_error(req, trc, "import target");
  }
  if(!target.ok) {
    return websrv_send_error_json(req->fd, 404,
                                  "target game has no progress file");
  }

  /* mapping preview: identical for dry-run and apply */
  int would = 0, already = 0, missing = 0;
  for(int i = 0; i < target.record_count; i++) {
    const ti_ps4_record_t *s = NULL;
    for(int j = 0; j < set.record_count; j++) {
      if(set.records[j].id == target.records[i].id) {
        s = &set.records[j];
        break;
      }
    }
    if(!s || s->state != TI_PS4_STATE_UNLOCKED) continue;
    if(target.records[i].state != 0) already++;
    else would++;
  }
  for(int j = 0; j < set.record_count; j++) {
    if(set.records[j].state != TI_PS4_STATE_UNLOCKED) continue;
    int found = 0;
    for(int i = 0; i < target.record_count; i++) {
      if((uint32_t)target.records[i].id == set.records[j].id) {
        found = 1;
        break;
      }
    }
    if(!found) missing++;
  }

  if(!apply) {
    char body[192];
    int n = snprintf(body, sizeof(body),
                     "{\"ok\":true,\"would\":%d,\"already\":%d,"
                     "\"missing\":%d,\"targetRecords\":%d}",
                     would, already, missing, target.record_count);
    return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
  }

  if(ti_write_blocked(req)) return 409;

  ti_ps4_import_result_t res;
  if(ti_ps4_import(npwr, &set, keep_ts, &res) != 0) {
    return websrv_send_error_json(req->fd, 500, "import failed");
  }
  if(res.added > 0) ti_notify_message("PS4 trophies imported", npwr);
  char body[192];
  int n = snprintf(body, sizeof(body),
                   "{\"ok\":true,\"added\":%d,\"already\":%d,\"missing\":%d,"
                   "\"backup\":true}",
                   res.added, res.already, res.missing);
  return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
}

static int
ps4_convert_request(const http_request_t *req) {
  return ps4_import_common(req, 0);
}

static int
ps4_import_request(const http_request_t *req) {
  return ps4_import_common(req, 1);
}

static int
restore_request(const http_request_t *req) {
  char npwr[32];
  if(!websrv_get_query_arg(req, "npwr", npwr, sizeof(npwr)) ||
     !ti_npwr_valid(npwr)) {
    return websrv_send_error_json(req->fd, 400, "bad npwr");
  }
  if(ti_write_blocked(req)) return 409;
  int rrc = ti_restore(npwr);
  if(rrc != 0) {
    return api_send_ti_error(req, rrc, "restore");
  }
  return websrv_send(req->fd, 200, "application/json",
                     "{\"ok\":true,\"restored\":true}", 26);
}

/*
 * GET /api/ti/debug-home - diagnostics for "trophy home not found".
 * Reports which parts of /user/home/<uid>/trophy2... are visible to this
 * process and the errno of the first failing opendir. Read-only.
 */
static int
debug_home_request(const http_request_t *req) {
  strbuf_t sb;
  if(strbuf_init(&sb, 2048) != 0) {
    return websrv_send_error_json(req->fd, 500, "out of memory");
  }
  strbuf_append_str(&sb, "{\"ok\":true,\"homeOpen\":");
  DIR *dir = opendir("/user/home");
  if(!dir) {
    char tail[96];
    snprintf(tail, sizeof(tail), "false,\"errno\":%d,\"users\":[],"
             "\"userCount\":0}", errno);
    strbuf_append_str(&sb, tail);
    int out = websrv_send(req->fd, 200, "application/json", sb.data, sb.len);
    free(sb.data);
    return out;
  }
  strbuf_append_str(&sb, "true,\"users\":[");
  struct dirent *de;
  int first = 1;
  int users = 0;
  while((de = readdir(dir)) != NULL) {
    if(de->d_name[0] == '.') continue;
    users++;
    const char *trophy = "no";
    const char *nobackup = "no";
    const char *conf = "no";
    const char *data = "no";
    char path[512];
    int n = snprintf(path, sizeof(path), "/user/home/%s/trophy2", de->d_name);
    if(n > 0 && (size_t)n < sizeof(path)) {
      DIR *p = opendir(path);
      if(p) { closedir(p); trophy = "yes"; }
    }
    snprintf(path, sizeof(path), "/user/home/%s/trophy2/nobackup",
             de->d_name);
    DIR *p = opendir(path);
    if(p) { closedir(p); nobackup = "yes"; }
    snprintf(path, sizeof(path), "/user/home/%s/trophy2/nobackup/conf",
             de->d_name);
    p = opendir(path);
    if(p) { closedir(p); conf = "yes"; }
    snprintf(path, sizeof(path), "/user/home/%s/trophy2/nobackup/data",
             de->d_name);
    p = opendir(path);
    if(p) { closedir(p); data = "yes"; }
    char row[192];
    snprintf(row, sizeof(row),
             ",\"trophy2\":\"%s\",\"nobackup\":\"%s\","
             "\"conf\":\"%s\",\"data\":\"%s\"}",
             trophy, nobackup, conf, data);
    if(!first) strbuf_append_str(&sb, ",");
    strbuf_append_str(&sb, "{\"uid\":");
    strbuf_append_json_str(&sb, de->d_name); /* raw fs name: escape it */
    strbuf_append_str(&sb, row);
    first = 0;
  }
  closedir(dir);
  /* current-user detection diagnostics (GitHub issue #1): what the
   * user service reports and which home the payload picks */
  ti_home_diag_t diag;
  int drc = ti_home_diag(&diag);
  char dhead[384];
  snprintf(dhead, sizeof(dhead),
           ",\"userService\":{\"resolved\":%s,\"fg\":\"%08x\","
           "\"ids\":[\"%08x\",\"%08x\",\"%08x\",\"%08x\"],\"idsValid\":%d,"
           "\"home\":",
           diag.service_state == 1 ? "true" : "false", diag.fg_id,
           diag.ids[0], diag.ids[1], diag.ids[2], diag.ids[3],
           diag.ids_valid);
  strbuf_append_str(&sb, dhead);
  strbuf_append_json_str(&sb, diag.home);
  strbuf_append_str(&sb, ",\"source\":");
  strbuf_append_json_str(&sb, diag.source);
  snprintf(dhead, sizeof(dhead), ",\"matches\":%d,\"rc\":%d}",
           diag.matches, drc);
  strbuf_append_str(&sb, dhead);
  /* global config path (no uid) — where per-set conf may live instead */
  const char *gconf = "no";
  DIR *g = opendir("/user/trophy2/nobackup/conf");
  if(g) { closedir(g); gconf = "yes"; }
  char tail[96];
  snprintf(tail, sizeof(tail), "],\"userCount\":%d,\"globalConf\":\"%s\"}",
           users, gconf);
  strbuf_append_str(&sb, tail);
  int out = websrv_send(req->fd, 200, "application/json", sb.data, sb.len);
  free(sb.data);
  return out;
}

/*
 * Fake engine control - the trophy fake lives in-process (ti_fake_mono.c).
 *
 *  GET  /api/ti/trophy/state               snapshot for the Profile panel
 *  POST /api/ti/trophy/set?slot=N&v=V      fake slot on (v<0 = off)
 *                                          0 lvl 1 prog 2 tier 3 pt 4 gd
 *                                          5 sv 6 br 7 accountId flag
 *  POST /api/ti/trophy/real?slot=N         stop enforcing slot N
 *  POST /api/ti/trophy/calc?pt=&gd=&sv=&br=  counts -> level (auto on)
 *  POST /api/ti/trophy/calc?pts=N          raw points -> fixed level
 *  POST /api/ti/trophy/auto?on=0|1         auto recalc toggle
 *  POST /api/ti/trophy/restore             disarm everything
 */
static long
trophy_long_arg(const http_request_t *req, const char *name, long def) {
  char v[16];
  if(!websrv_get_query_arg(req, name, v, sizeof(v))) return def;
  return strtol(v, NULL, 10);
}

/* coexistence forwarding helpers - bodies live below, next to the eng
 * proxies: when the auto engine owns the host, profile
 * control calls are sent to its control server instead of being
 * applied in this process */
static int trophy_forward_request(const http_request_t *req, const char *route);
static int trophy_forward_state(const http_request_t *req);

static int
trophy_ok(const http_request_t *req) {
  return websrv_send(req->fd, 200, "application/json", "{\"ok\":true}",
                     strlen("{\"ok\":true}"));
}

static int
trophy_state_request(const http_request_t *req) {
  if(ti_fake_forwarding())
    return trophy_forward_state(req);
  char buf[2048];
  ti_fake_state_json(buf, sizeof(buf));
  return websrv_send(req->fd, 200, "application/json", buf, strlen(buf));
}

static int
trophy_set_request(const http_request_t *req) {
  long slot = trophy_long_arg(req, "slot", -1);
  long val = trophy_long_arg(req, "v", 0);
  if(slot < 0 || slot > 7) {
    return websrv_send_error_json(req->fd, 400, "slot must be 0..7");
  }
  if(ti_fake_forwarding())
    return trophy_forward_request(req, "/set");
  ti_fake_set(slot, val);
  return trophy_ok(req);
}

static int
trophy_real_request(const http_request_t *req) {
  long slot = trophy_long_arg(req, "slot", -1);
  if(slot < 0 || slot > 7) {
    return websrv_send_error_json(req->fd, 400, "slot must be 0..7");
  }
  if(ti_fake_forwarding())
    return trophy_forward_request(req, "/real");
  ti_fake_real(slot);
  return trophy_ok(req);
}

static int
trophy_calc_request(const http_request_t *req) {
  if(ti_fake_forwarding())
    return trophy_forward_request(req, "/calc");
  char has[8];
  if(websrv_get_query_arg(req, "pts", has, sizeof(has))) {
    long pts = trophy_long_arg(req, "pts", -1);
    if(ti_fake_calc_pts(pts) != 0) {
      return websrv_send_error_json(req->fd, 400, "pts must be >= 0");
    }
    return trophy_ok(req);
  }
  long pt = trophy_long_arg(req, "pt", -1);
  long gd = trophy_long_arg(req, "gd", -1);
  long sv = trophy_long_arg(req, "sv", -1);
  long br = trophy_long_arg(req, "br", -1);
  if(ti_fake_calc_counts(pt, gd, sv, br) != 0) {
    return websrv_send_error_json(req->fd, 400,
                                  "counts must be >= 0");
  }
  return trophy_ok(req);
}

static int
trophy_auto_request(const http_request_t *req) {
  if(ti_fake_forwarding())
    return trophy_forward_request(req, "/auto");
  long on = trophy_long_arg(req, "on", 1);
  ti_fake_auto(on);
  return trophy_ok(req);
}

/* ------------------------- app settings / .bak ------------------------- */

/*
 * GET  /api/ti/settings       tile preference + installed state + .bak
 *                             stats for the Settings dialog
 * POST /api/ti/settings?tile=0|1   save the tile preference and apply
 *                             it right away (1 installs the launcher,
 *                             0 removes the installed tile)
 * POST ...?tileLang=0|1       switch the tile title language
 * POST ...?tileSection=0|1    move the tile between the Games section
 *                             and the programs menu
 */
static int
settings_request(const http_request_t *req) {
  if(!strcmp(req->method, "POST")) {
    char tile[8];
    char tile_lang[8];
    int removed = 0;
    /* ?tileLang=0|1 switches the tile title language; a change
     * with the tile installed forces a reinstall */
    if(websrv_get_query_arg(req, "tileLang", tile_lang, sizeof(tile_lang))) {
      int en = (!strcmp(tile_lang, "1") || !strcasecmp(tile_lang, "true") ||
               !strcasecmp(tile_lang, "on"));
      int reinstalled = 0;
      if(ti_settings_set_tile_lang(en, &reinstalled) != 0) {
        return websrv_send_error_json(req->fd, 500, "tile reinstall failed");
      }
      char body[192];
      int n = snprintf(body, sizeof(body),
                       "{\"ok\":true,\"tile\":%d,\"tileLang\":%d,"
                       "\"tileSection\":%d,\"installed\":%s,"
                       "\"reinstalled\":%s}",
                       ti_settings_tile(), ti_settings_tile_lang(),
                       ti_settings_tile_section(),
                       ti_launcher_installed() ? "true" : "false",
                       reinstalled ? "true" : "false");
      return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
    }
    char tile_section[8];
    /* ?tileSection=0|1 moves the tile between the Games section
     * (0) and the programs menu (1); a change with the tile
     * installed forces a reinstall */
    if(websrv_get_query_arg(req, "tileSection", tile_section,
                            sizeof(tile_section))) {
      int apps = (!strcmp(tile_section, "1") ||
                  !strcasecmp(tile_section, "true") ||
                  !strcasecmp(tile_section, "on"));
      int reinstalled = 0;
      if(ti_settings_set_tile_section(apps, &reinstalled) != 0) {
        return websrv_send_error_json(req->fd, 500, "tile reinstall failed");
      }
      char body[192];
      int n = snprintf(body, sizeof(body),
                       "{\"ok\":true,\"tile\":%d,\"tileLang\":%d,"
                       "\"tileSection\":%d,\"installed\":%s,"
                       "\"reinstalled\":%s}",
                       ti_settings_tile(), ti_settings_tile_lang(),
                       ti_settings_tile_section(),
                       ti_launcher_installed() ? "true" : "false",
                       reinstalled ? "true" : "false");
      return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
    }
    if(!websrv_get_query_arg(req, "tile", tile, sizeof(tile))) {
      return websrv_send_error_json(req->fd, 400, "tile required");
    }
    int on = (!strcmp(tile, "1") || !strcasecmp(tile, "true") ||
             !strcasecmp(tile, "on"));
    ti_settings_set_tile(on, &removed);
    char body[160];
    int n = snprintf(body, sizeof(body),
                     "{\"ok\":true,\"tile\":%d,\"tileLang\":%d,"
                     "\"tileSection\":%d,\"installed\":%s,\"removed\":%s}",
                     ti_settings_tile(), ti_settings_tile_lang(),
                     ti_settings_tile_section(),
                     ti_launcher_installed() ? "true" : "false",
                     removed ? "true" : "false");
    return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
  }

  ti_settings_load(); /* re-read: hand edits show up at once */
  int count = 0;
  long bytes = 0;
  ti_bak_collect(0, &count, &bytes);
  char body[224];
  int n = snprintf(body, sizeof(body),
                   "{\"ok\":true,\"tile\":%d,\"tileLang\":%d,"
                   "\"tileSection\":%d,\"installed\":%s,\"baks\":%d,"
                   "\"bakBytes\":%ld}",
                   ti_settings_tile(), ti_settings_tile_lang(),
                   ti_settings_tile_section(),
                   ti_launcher_installed() ? "true" : "false",
                   count, bytes);
  return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
}

/*
 * POST /api/ti/bakclean - delete every TRPTITLE.DAT.bak across all
 * trophy homes. Unlike the record writes this does not touch
 * TRPTITLE.DAT itself, so no 409 game guard.
 */
static int
bakclean_request(const http_request_t *req) {
  int count = 0;
  long bytes = 0;
  if(ti_bak_collect(1, &count, &bytes) != 0) {
    return websrv_send_error_json(req->fd, 500, "delete failed");
  }
  char body[128];
  int n = snprintf(body, sizeof(body),
                   "{\"ok\":true,\"removed\":%d,\"bytes\":%ld}",
                   count, bytes);
  return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
}

/*
 * POST /api/ti/uninstall - remove the home-screen launcher tile AND
 * persist tile=0 (otherwise the payload would reinstall the tile on
 * the next start; ti_main honors the saved setting).
 */
static int
uninstall_request(const http_request_t *req) {
  int removed = 0;
  ti_settings_set_tile(0, &removed);
  char body[96];
  int n = snprintf(body, sizeof(body),
                   "{\"ok\":true,\"removed\":%s,\"installed\":%s}",
                   removed ? "true" : "false",
                   ti_launcher_installed() ? "true" : "false");
  return websrv_send(req->fd, 200, "application/json", body, (size_t)n);
}

/* ------------------- engine diagnostics proxy -------------------------- */

/*
 * GET /api/ti/eng?path=/dmem&addr=HEX&len=N
 * GET /api/ti/eng?path=/pdump            start a full process memory dump
 * GET /api/ti/eng?path=/pdump&stat=1     process-dump progress (JSON)
 * GET /api/ti/engauto?path=...           the same against the AUTO engine
 *
 * Forwards a whitelisted read-only diagnostics GET to an engine control
 * server over loopback HTTP and returns its plain-text body.  The full
 * engine listens on 127.0.0.1:5917 (fallback :5918), the auto engine on
 * :5919/:5920 (ti_fake.h).  The engine routes are strstr-based on the
 * raw request line, so a loopback HTTP round-trip is the simplest
 * honest channel.  Only diagnostics paths are allowed here - control
 * routes (/quit /restore /set ...) are rejected.
 */

/* engine control ports (per variant - see ti_fake.h) */
static const unsigned short kEngPortsFull[2] = {TI_ENG_PORT_FULL,
                                                TI_ENG_PORT_FULL_FB};
static const unsigned short kEngPortsAuto[2] = {TI_ENG_PORT_AUTO,
                                                TI_ENG_PORT_AUTO_FB};

/* loopback forwarder core: GET <target> against ports[0], then
 * ports[1]; on success *out_body points at the response body inside
 * the caller's resp buffer.  Returns 0 / -1 (no engine answered or the
 * round-trip broke).  resp must hold the whole reply (8 KiB+). */
static int
eng_forward_core(const unsigned short ports[2], const char *target,
                 char *resp, size_t respcap, const char **out_body) {
  int s = -1;
  for(int i = 0; i < 2 && s < 0; i++) {
    s = socket(AF_INET, SOCK_STREAM, 0);
    if(s < 0) break;
    struct timeval tv = {1, 0}; /* 1 s so the UI does not hang */
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(0x7f000001ull); /* 127.0.0.1 */
    sa.sin_port = htons(ports[i]);
    if(connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
      close(s);
      s = -1;
    }
  }
  if(s < 0) return -1;
  char reqbuf[640];
  int rn = snprintf(reqbuf, sizeof(reqbuf), "GET %s HTTP/1.0\r\n\r\n",
                    target);
  if(send(s, reqbuf, (size_t)rn, 0) != rn) {
    close(s);
    return -1;
  }
  /* the engine answers HTTP/1.0 with Connection: close - read to EOF */
  size_t ro = 0;
  for(;;) {
    if(ro + 1 >= respcap) break;
    ssize_t r = recv(s, resp + ro, respcap - 1 - ro, 0);
    if(r <= 0) break;
    ro += (size_t)r;
  }
  close(s);
  resp[ro] = 0;
  /* strip the HTTP headers */
  const char *body = strstr(resp, "\r\n\r\n");
  *out_body = body ? body + 4 : resp;
  return 0;
}

/* shared tail of the eng proxies: validate ?path= against the
 * whitelist, rebuild the target (path + every query arg except "path"
 * itself), forward and relay the body */
static int
eng_proxy_common(const http_request_t *req,
                 const unsigned short ports[2]) {
  static const char *const allowed[] = {
      "/dmem", "/cache", "/status", "/vmmap", "/scanheap", "/pdump", NULL};
  char path[48];
  if(!websrv_get_query_arg(req, "path", path, sizeof(path)) ||
     path[0] != '/') {
    return websrv_send_error_json(req->fd, 400, "path required");
  }
  int ok = 0;
  for(int i = 0; allowed[i]; i++) {
    if(!strncmp(path, allowed[i], strlen(allowed[i]))) {
      ok = 1;
      break;
    }
  }
  if(!ok) return websrv_send_error_json(req->fd, 403, "path not allowed");

  /* forward every query arg except "path" itself, verbatim (the
   * engine parses numbers; none of the whitelisted routes need
   * re-encoding) */
  char fwd[512];
  size_t fo = 0;
  const char *q = req->query;
  while(q && *q) {
    const char *amp = strchr(q, '&');
    size_t seglen = amp ? (size_t)(amp - q) : strlen(q);
    if(seglen > 5 && !strncmp(q, "path=", 5)) {
      /* skip the proxy's own argument */
    } else if(fo + seglen + 2 < sizeof(fwd)) {
      if(fo) fwd[fo++] = '&';
      memcpy(fwd + fo, q, seglen);
      fo += seglen;
    }
    q = amp ? amp + 1 : NULL;
  }
  fwd[fo] = 0;
  char target[600];
  snprintf(target, sizeof(target), "%s%s%s", path, fo ? "?" : "", fwd);

  char resp[8192];
  const char *body = NULL;
  if(eng_forward_core(ports, target, resp, sizeof(resp), &body) != 0) {
    return websrv_send_error_json(req->fd, 502,
                                  "engine control port not reachable");
  }
  return websrv_send(req->fd, 200, "text/plain", body, strlen(body));
}

static int
eng_proxy_request(const http_request_t *req) {
  return eng_proxy_common(req, kEngPortsFull);
}

/* diagnostics against the AUTO engine: useful while it owns the host
 * (the full engine is in forward mode and its own host view goes
 * stale) */
static int
engauto_proxy_request(const http_request_t *req) {
  return eng_proxy_common(req, kEngPortsAuto);
}

/* ------------- coexistence control forwarding -------------------------- */
/* When the auto engine owns the host (ti_fake_forwarding()), the
 * in-process ti_fake_* setters would only edit THIS process's copy of
 * the profile - the auto engine is a separate process and would not
 * see the change until a restart.  Every profile control call is
 * therefore forwarded to the auto engine's control server, which
 * applies it live and saves the shared config.json.  The engine
 * answers with plain "OK ..." lines; the web UI only needs the
 * {"ok":true} envelope, so the text is translated here. */

static int
trophy_forward_request(const http_request_t *req, const char *route) {
  char target[512];
  /* req->query is a char array (always "true" as a pointer) - gate on
   * the first byte and skip the bare "?" for a query-less call */
  if(req->query[0])
    snprintf(target, sizeof(target), "%s?%s", route, req->query);
  else
    snprintf(target, sizeof(target), "%s", route);
  char resp[1024];
  const char *body = NULL;
  if(eng_forward_core(kEngPortsAuto, target, resp, sizeof(resp),
                      &body) != 0 || !body) {
    return websrv_send_error_json(req->fd, 502,
                                  "auto engine control port not reachable");
  }
  if(body[0] == 'O' && body[1] == 'K')
    return trophy_ok(req);
  char msg[160];
  snprintf(msg, sizeof(msg), "auto engine rejected: %.120s", body);
  return websrv_send_error_json(req->fd, 400, msg);
}

/* the auto engine's full state JSON with "fwd":1 spliced in - the auto
 * engine itself reports fwd:0 (it never forwards), but the web UI must
 * know the call went through the forwarding path */
static int
trophy_forward_state(const http_request_t *req) {
  char resp[2048];
  const char *body = NULL;
  if(eng_forward_core(kEngPortsAuto, "/state", resp, sizeof(resp),
                      &body) != 0 || !body || !*body) {
    return websrv_send_error_json(req->fd, 502,
                                  "auto engine control port not reachable");
  }
  char *fwd = strstr(body, "\"fwd\":");
  if(fwd) {
    fwd += 6;
    while(*fwd == ' ')
      fwd++;
    *fwd = '1';
  }
  return websrv_send(req->fd, 200, "application/json", body, strlen(body));
}

int
ti_api_request(const http_request_t *req, const char *path) {
  if(!strcmp(path, "/api/ti/debug-home")) return debug_home_request(req);
  if(!strcmp(path, "/api/ti/settings")) return settings_request(req);
  if(!strcmp(path, "/api/ti/bakclean")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return bakclean_request(req);
  }
  if(!strcmp(path, "/api/ti/uninstall")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return uninstall_request(req);
  }
  if(!strcmp(path, "/api/ti/eng")) return eng_proxy_request(req);
  if(!strcmp(path, "/api/ti/engauto")) return engauto_proxy_request(req);
  if(!strcmp(path, "/api/ti/games")) return games_request(req);
  if(!strcmp(path, "/api/ti/game")) return game_request(req);
  if(!strcmp(path, "/api/ti/conf")) return conf_request(req);
  if(!strcmp(path, "/api/ti/meta")) return meta_request(req);
  if(!strcmp(path, "/api/ti/icon")) return icon_request(req);
  if(!strcmp(path, "/api/ti/ucp-files")) return ucp_files_request(req);
  if(!strcmp(path, "/api/ti/unlock")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return unlock_request(req);
  }
  if(!strcmp(path, "/api/ti/lock")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return lock_request(req);
  }
  if(!strcmp(path, "/api/ti/edit")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return edit_request(req);
  }
  if(!strcmp(path, "/api/ti/ps4/scan")) return ps4_scan_request(req);
  if(!strcmp(path, "/api/ti/ps4/game")) return ps4_game_request(req);
  if(!strcmp(path, "/api/ti/ps4/convert")) return ps4_convert_request(req);
  if(!strcmp(path, "/api/ti/ps4/import")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return ps4_import_request(req);
  }
  if(!strcmp(path, "/api/ti/backup")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return backup_request(req);
  }
  if(!strcmp(path, "/api/ti/restore")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return restore_request(req);
  }
  if(!strcmp(path, "/api/ti/trophy/state")) {
    return trophy_state_request(req);
  }
  if(!strcmp(path, "/api/ti/trophy/set")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return trophy_set_request(req);
  }
  if(!strcmp(path, "/api/ti/trophy/real")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return trophy_real_request(req);
  }
  if(!strcmp(path, "/api/ti/trophy/calc")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return trophy_calc_request(req);
  }
  if(!strcmp(path, "/api/ti/trophy/auto")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    return trophy_auto_request(req);
  }
  if(!strcmp(path, "/api/ti/trophy/restore")) {
    if(strcmp(req->method, "POST")) {
      return websrv_send_error_json(req->fd, 405, "use POST");
    }
    if(ti_fake_forwarding())
      return trophy_forward_request(req, "/restore");
    ti_fake_restore();
    return websrv_send(req->fd, 200, "application/json", "{\"ok\":true}",
                       strlen("{\"ok\":true}"));
  }
  return websrv_send_error_json(req->fd, 404, "not found");
}

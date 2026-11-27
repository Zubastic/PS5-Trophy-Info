/*
 * Trophy Info - tiny standalone HTTP server.
 */

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "asset.h"
#include "ti_api.h"
#include "ti_app_installer.h"
#include "ti_diag.h"
#include "ti_json_escape.h"
#include "websrv.h"

#define HEADER_MAX 65536
#define BODY_MAX (2 * 1024 * 1024)
#define CLIENT_RCVBUF_SIZE (1024 * 1024)
#define CLIENT_THREAD_STACK_SIZE (1024 * 1024)

static int             g_websrv_srvfd = -1;
static pthread_mutex_t g_websrv_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_websrv_exit_requested = 0;
static time_t          g_started_at = 0;
/* liveness counters for the watchdog heartbeat (ti_main.c): accepted =
 * successful accept()s, served = requests that reached dispatch.  A
 * rising accepted with a frozen served means client threads die before
 * dispatch; both frozen while clients connect means the accept loop or
 * the dispatcher is wedged. */
static volatile long   g_accepted = 0;
static volatile long   g_served = 0;

void
ti_websrv_stats(long *accepted, long *served) {
  if(accepted) *accepted = g_accepted;
  if(served)   *served = g_served;
}

static const char *
status_text(int status) {
  switch(status) {
  case 200: return "OK";
  case 201: return "Created";
  case 204: return "No Content";
  case 400: return "Bad Request";
  case 403: return "Forbidden";
  case 404: return "Not Found";
  case 405: return "Method Not Allowed";
  case 409: return "Conflict";
  case 413: return "Payload Too Large";
  case 500: return "Internal Server Error";
  default:  return "OK";
  }
}

static int
websrv_write_all(int fd, const void *data, size_t size) {
  const char *p = data;
  while(size > 0) {
    ssize_t n = send(fd, p, size, 0);
    if(n < 0) {
      if(errno == EINTR) continue;
      return -1;
    }
    if(n == 0) return -1;
    p += n;
    size -= (size_t)n;
  }
  return 0;
}

static int
websrv_send_headers(int fd, int status, const char *mime, size_t size,
                    const char *cache_control, const char *extra) {
  char header[1024];
  int n = snprintf(header, sizeof(header),
                   "HTTP/1.1 %d %s\r\n"
                   "Connection: close\r\n"
                   "Access-Control-Allow-Origin: *\r\n"
                   "Cache-Control: %s\r\n"
                   "Pragma: no-cache\r\n"
                   "Expires: 0\r\n"
                   "Content-Type: %s\r\n"
                   "Content-Length: %lu\r\n"
                   "%s"
                   "\r\n",
                   status, status_text(status),
                   cache_control ? cache_control :
                     "no-store, no-cache, must-revalidate, max-age=0",
                   mime ? mime : "application/octet-stream",
                   (unsigned long)size,
                   extra ? extra : "");
  if(n < 0 || (size_t)n >= sizeof(header)) return -1;
  return websrv_write_all(fd, header, (size_t)n);
}

int
ti_websrv_send(int fd, int status, const char *mime, const void *data,
               size_t size) {
  if(websrv_send_headers(fd, status, mime, size, NULL, NULL) != 0) return -1;
  if(size == 0) return 0;
  return websrv_write_all(fd, data, size);
}

int
ti_websrv_send_cached(int fd, int status, const char *mime, const void *data,
                      size_t size, int max_age_seconds) {
  char cc[64];
  if(max_age_seconds < 0) max_age_seconds = 0;
  snprintf(cc, sizeof(cc), "public, max-age=%d, immutable", max_age_seconds);
  if(websrv_send_headers(fd, status, mime, size, cc, NULL) != 0) return -1;
  if(size == 0) return 0;
  return websrv_write_all(fd, data, size);
}

int
ti_websrv_send_error_json(int fd, int status, const char *message) {
  char escaped[512];
  char body[640];
  ti_json_escape_small(escaped, sizeof(escaped), message);
  snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\"}", escaped);
  return ti_websrv_send(fd, status, "application/json", body, strlen(body));
}

static int
hex_value(int ch) {
  if(ch >= '0' && ch <= '9') return ch - '0';
  if(ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if(ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

static void
websrv_url_decode(char *out, size_t out_size, const char *in) {
  size_t pos = 0;
  if(out_size == 0) return;
  for(size_t i = 0; in && in[i] && pos + 1 < out_size; i++) {
    if(in[i] == '%' && isxdigit((unsigned char)in[i + 1]) &&
       isxdigit((unsigned char)in[i + 2])) {
      int hi = hex_value(in[i + 1]);
      int lo = hex_value(in[i + 2]);
      out[pos++] = (char)((hi << 4) | lo);
      i += 2;
    } else if(in[i] == '+') {
      out[pos++] = ' ';
    } else {
      out[pos++] = in[i];
    }
  }
  out[pos] = 0;
}

int
ti_websrv_get_query_arg(const http_request_t *req, const char *name,
                        char *out, size_t out_size) {
  char query[2048];
  char *saveptr = NULL;
  if(!req || !name || !out || out_size == 0) return 0;
  out[0] = 0;
  snprintf(query, sizeof(query), "%s", req->query);
  for(char *part = strtok_r(query, "&", &saveptr); part;
      part = strtok_r(NULL, "&", &saveptr)) {
    char *eq = strchr(part, '=');
    char key[256];
    if(!eq) continue;
    *eq = 0;
    websrv_url_decode(key, sizeof(key), part);
    if(strcmp(key, name)) continue;
    websrv_url_decode(out, out_size, eq + 1);
    return 1;
  }
  return 0;
}

static void
websrv_request_exit(void) {
  pthread_mutex_lock(&g_websrv_lock);
  g_websrv_exit_requested = 1;
  int srvfd = g_websrv_srvfd;
  g_websrv_srvfd = -1;
  pthread_mutex_unlock(&g_websrv_lock);
  if(srvfd >= 0) close(srvfd);
}

extern int sceSystemServiceGetAppIdOfRunningBigApp(void) __attribute__((weak));

static int
status_request(const http_request_t *req) {
  char body[512];
  time_t now = time(NULL);
  long uptime = g_started_at ? (long)(now - g_started_at) : 0;
  int running = 0;
  if(sceSystemServiceGetAppIdOfRunningBigApp)
    running = sceSystemServiceGetAppIdOfRunningBigApp() >= 0;
  int n = snprintf(body, sizeof(body),
                   "{\"ok\":true,\"name\":\"Trophy Info\","
                   "\"version\":\"%s\",\"pid\":%ld,\"uptime\":%ld,"
                   "\"port\":%d,\"gameRunning\":%s}",
#ifdef TROPHY_INFO_VERSION
                   TROPHY_INFO_VERSION,
#else
                   "dev",
#endif
                   (long)getpid(), uptime,
#ifdef TROPHY_INFO_PORT
                   TROPHY_INFO_PORT,
#else
                   5911,
#endif
                   running ? "true" : "false");
  if(n < 0 || (size_t)n >= sizeof(body)) {
    return ti_websrv_send_error_json(req->fd, 500, "status too large");
  }
  return ti_websrv_send(req->fd, 200, "application/json", body, (size_t)n);
}

static int
shutdown_request(const http_request_t *req) {
  char remove_tile[16];
  int remove_tile_requested =
      ti_websrv_get_query_arg(req, "removeTile", remove_tile,
                              sizeof(remove_tile)) &&
      (!strcmp(remove_tile, "1") || !strcasecmp(remove_tile, "true"));
  int remove_tile_rc = remove_tile_requested ? ti_launcher_remove() : 0;

  char body[128];
  int n = snprintf(body, sizeof(body),
                   "{\"ok\":true,\"shutdown\":true,\"removeTile\":%s,"
                   "\"removeTileRc\":%d}",
                   remove_tile_requested ? "true" : "false",
                   remove_tile_rc);
  if(n < 0 || (size_t)n >= sizeof(body)) {
    return ti_websrv_send_error_json(req->fd, 500, "shutdown response too large");
  }
  int rc = ti_websrv_send(req->fd, 200, "application/json", body, (size_t)n);
  websrv_request_exit();
  return rc;
}

static int
dispatch_request(const http_request_t *req) {
  if(!strcmp(req->method, "GET") || !strcmp(req->method, "HEAD")) {
    if(!strcmp(req->path, "/") || !strcmp(req->path, "/index.html")) {
      return asset_request(req, "/trophy-info.html");
    }
    if(!strcmp(req->path, "/api/status")) {
      return status_request(req);
    }
    if(!strcmp(req->path, "/api/control/shutdown")) {
      return shutdown_request(req);
    }
    if(!strncmp(req->path, "/api/ti/", 8)) {
      return ti_api_request(req, req->path);
    }
    return asset_request(req, req->path);
  }

  if(!strcmp(req->method, "POST")) {
    if(!strcmp(req->path, "/api/control/shutdown")) {
      return shutdown_request(req);
    }
    if(!strncmp(req->path, "/api/ti/", 8)) {
      return ti_api_request(req, req->path);
    }
    return ti_websrv_send_error_json(req->fd, 404, "not found");
  }

  return ti_websrv_send_error_json(req->fd, 405, "method not allowed");
}

static char *
find_header_end(char *buf, size_t len) {
  for(size_t i = 3; i < len; i++) {
    if(buf[i - 3] == '\r' && buf[i - 2] == '\n' &&
       buf[i - 1] == '\r' && buf[i] == '\n') {
      return buf + i + 1;
    }
  }
  return NULL;
}

static size_t
parse_content_length(const char *headers) {
  const char *p = headers;
  while(p && *p) {
    const char *line_end = strstr(p, "\r\n");
    size_t len = line_end ? (size_t)(line_end - p) : strlen(p);
    if(len > 15 && !strncasecmp(p, "Content-Length:", 15)) {
      const char *v = p + 15;
      while(*v == ' ' || *v == '\t') v++;
      return (size_t)strtoul(v, NULL, 10);
    }
    if(!line_end) break;
    p = line_end + 2;
  }
  return 0;
}

static void
drain_request_body(int fd, size_t already, size_t total) {
  char buf[4096];
  size_t remaining = total > already ? total - already : 0;
  while(remaining > 0) {
    size_t want = remaining < sizeof(buf) ? remaining : sizeof(buf);
    ssize_t n = recv(fd, buf, want, 0);
    if(n < 0) {
      if(errno == EINTR) continue;
      break;
    }
    if(n == 0) break;
    remaining -= (size_t)n;
  }
}

static int
read_request_body(int fd, char **body_out, size_t *body_size_out,
                  const char *initial, size_t initial_size, size_t total) {
  char *body = NULL;
  size_t copied = 0;
  if(body_out) *body_out = NULL;
  if(body_size_out) *body_size_out = 0;
  if(total == 0) return 0;
  if(total > BODY_MAX) {
    drain_request_body(fd, initial_size, total);
    errno = EFBIG;
    return -1;
  }
  body = malloc(total + 1);
  if(!body) {
    drain_request_body(fd, initial_size, total);
    errno = ENOMEM;
    return -1;
  }
  if(initial_size > total) initial_size = total;
  if(initial && initial_size > 0) {
    memcpy(body, initial, initial_size);
    copied = initial_size;
  }
  while(copied < total) {
    ssize_t n = recv(fd, body + copied, total - copied, 0);
    if(n < 0) {
      if(errno == EINTR) continue;
      free(body);
      return -1;
    }
    if(n == 0) {
      free(body);
      errno = ECONNRESET;
      return -1;
    }
    copied += (size_t)n;
  }
  body[total] = 0;
  if(body_out) *body_out = body;
  else free(body);
  if(body_size_out) *body_size_out = total;
  return 0;
}

static void *
client_thread(void *arg) {
  int fd = (int)(intptr_t)arg;
  char *buf = malloc(HEADER_MAX + 1);
  if(!buf) {
    close(fd);
    return NULL;
  }

  size_t len = 0;
  char *header_end = NULL;
  while(len < HEADER_MAX) {
    ssize_t n = recv(fd, buf + len, HEADER_MAX - len, 0);
    if(n < 0) {
      if(errno == EINTR) continue;
      free(buf);
      close(fd);
      return NULL;
    }
    if(n == 0) break;
    len += (size_t)n;
    header_end = find_header_end(buf, len);
    if(header_end) break;
  }
  if(!header_end) {
    ti_websrv_send_error_json(fd, 400, "bad request");
    free(buf);
    close(fd);
    return NULL;
  }
  buf[len] = 0;

  char *line_end = strstr(buf, "\r\n");
  if(!line_end) {
    ti_websrv_send_error_json(fd, 400, "bad request");
    free(buf);
    close(fd);
    return NULL;
  }
  *line_end = 0;

  http_request_t req;
  memset(&req, 0, sizeof(req));
  req.fd = fd;
  char url[2048];
  if(sscanf(buf, "%7s %2047s", req.method, url) != 2) {
    ti_websrv_send_error_json(fd, 400, "bad request");
    free(buf);
    close(fd);
    return NULL;
  }
  char *q = strchr(url, '?');
  if(q) {
    *q = 0;
    snprintf(req.query, sizeof(req.query), "%s", q + 1);
  }
  websrv_url_decode(req.path, sizeof(req.path), url);

  size_t content_len = parse_content_length(line_end + 2);
  size_t header_bytes = (size_t)(header_end - buf);
  size_t initial_body = len > header_bytes ? len - header_bytes : 0;
  if(content_len > 0) {
    char *initial = len > header_bytes ? buf + header_bytes : NULL;
    if(read_request_body(fd, &req.body, &req.body_size, initial,
                         initial_body, content_len) != 0) {
      ti_websrv_send_error_json(fd, errno == EFBIG ? 413 : 400,
                                errno == EFBIG ? "request body too large" :
                                "bad request body");
      free(buf);
      close(fd);
      return NULL;
    }
  }

  dispatch_request(&req);
  g_served++;
  free(req.body);
  free(buf);
  close(fd);
  return NULL;
}

int
ti_websrv_listen(unsigned short port, ti_websrv_ready_cb_t ready_cb,
                 void *ready_arg) {
  int srvfd = socket(AF_INET, SOCK_STREAM, 0);
  if(srvfd < 0) {
    ti_log("websrv socket failed errno=%d", errno);
    return -1;
  }

  int yes = 1;
  setsockopt(srvfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  if(bind(srvfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    ti_log("websrv bind port=%u failed errno=%d", (unsigned)port, errno);
    close(srvfd);
    return -1;
  }
  if(listen(srvfd, 64) != 0) {
    ti_log("websrv listen port=%u failed errno=%d", (unsigned)port, errno);
    close(srvfd);
    return -1;
  }
  ti_log("websrv listening port=%u", (unsigned)port);

  pthread_mutex_lock(&g_websrv_lock);
  g_websrv_srvfd = srvfd;
  g_started_at = time(NULL);
  pthread_mutex_unlock(&g_websrv_lock);

  if(ready_cb) ready_cb(port, ready_arg);

  while(!g_websrv_exit_requested) {
    struct sockaddr_in cli;
    socklen_t cli_len = sizeof(cli);
    int fd = accept(srvfd, (struct sockaddr *)&cli, &cli_len);
    if(fd < 0) {
      if(errno == EINTR) continue;
      if(g_websrv_exit_requested) break;
      /* paced failure log: the first failure and roughly
       * every 60th after that - a permanently broken accept used to be
       * either silent or a log flood, neither of which diagnoses well */
      static long accept_failures = 0;
      if(accept_failures == 0 || (accept_failures % 60) == 0)
        ti_log("websrv accept failed #%ld errno=%d", accept_failures + 1,
               errno);
      accept_failures++;
      continue;
    }
    g_accepted++;

    /* client socket timeout: a client that connects and
     * never sends used to pin one detached thread per connection in
     * recv() forever; 30s bounds the damage */
    struct timeval cli_tv = {30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &cli_tv, sizeof(cli_tv));

    int rcvbuf = CLIENT_RCVBUF_SIZE;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, CLIENT_THREAD_STACK_SIZE);
    int rc = pthread_create(&t, &at, client_thread, (void *)(intptr_t)fd);
    pthread_attr_destroy(&at);
    if(rc != 0) {
      ti_log("websrv client pthread_create failed rc=%d", rc);
      close(fd);
    }
  }

  pthread_mutex_lock(&g_websrv_lock);
  if(g_websrv_srvfd == srvfd) g_websrv_srvfd = -1;
  pthread_mutex_unlock(&g_websrv_lock);
  close(srvfd);
  return 0;
}

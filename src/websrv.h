/*
 * Trophy Info - tiny HTTP server helpers.
 *
 * A minimal HTTP/1.1 server used to serve the web UI assets and the
 * /api/ti/ JSON endpoints. Every response is sent with
 * "Connection: close" (one request per TCP connection) and
 * "Access-Control-Allow-Origin: *" so the UI can be opened from any
 * host. Cache-Control defaults to no-store for dynamic JSON; durable
 * browser caching is opt-in via ti_websrv_send_cached() for stable
 * assets such as trophy icons.
 */
#pragma once

#include <stddef.h>

/*
 * Short aliases used by api/asset modules (kept from the original
 * Game Compressor skeleton).
 */
#define websrv_send            ti_websrv_send
#define websrv_send_cached     ti_websrv_send_cached
#define websrv_send_error_json ti_websrv_send_error_json
#define websrv_get_query_arg   ti_websrv_get_query_arg

/*
 * A parsed HTTP request. Populated by the server loop before the
 * request is dispatched to a handler.
 */
typedef struct http_request {
  int  fd;
  char method[8];
  char path[1024];
  char query[2048];
  char *body;
  size_t body_size;
} http_request_t;

/*
 * Callback invoked once the server socket is bound and listening, so
 * the caller can log the URL or signal readiness. `arg` is the
 * opaque pointer passed to ti_websrv_listen().
 */
typedef void (*ti_websrv_ready_cb_t)(unsigned short port, void *arg);

/*
 * Send a complete HTTP response: status line, default headers,
 * Content-Type: <mime>, Content-Length, then the body bytes.
 * Returns 0 on success, -1 on write error.
 */
int ti_websrv_send(int fd, int status, const char *mime,
                   const void *data, size_t size);

/*
 * Like ti_websrv_send() but marks the response as durably cacheable by
 * the browser (Cache-Control: public, max-age=<max_age_seconds>,
 * immutable). Use for icon responses whose URL carries a cache-busting
 * version query argument.
 */
int ti_websrv_send_cached(int fd, int status, const char *mime,
                          const void *data, size_t size,
                          int max_age_seconds);

/*
 * Send a JSON error response: status code <status> with body
 * {"ok":false,"error":"<message>"}. `message` is JSON-escaped.
 */
int ti_websrv_send_error_json(int fd, int status, const char *message);

/*
 * Look up a single query-parameter value by name in req->query,
 * URL-decoding it into `out`. Returns 1 if the parameter was present,
 * 0 if it was absent (out[0] is set to 0).
 */
int ti_websrv_get_query_arg(const http_request_t *req, const char *name,
                            char *out, size_t out_size);

/*
 * Liveness counters for the watchdog heartbeat: how many connections
 * were accepted and how many requests actually reached dispatch.
 */
void ti_websrv_stats(long *accepted, long *served);

/*
 * Bind a listening socket on `port` and run the accept/handle loop
 * until the process exits or an internal exit is requested.
 * Returns 0 on clean shutdown, -1 if the socket could not be bound.
 */
int ti_websrv_listen(unsigned short port, ti_websrv_ready_cb_t ready_cb,
                     void *ready_arg);

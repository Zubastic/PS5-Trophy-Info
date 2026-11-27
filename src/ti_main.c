/*
 * Trophy Info - standalone payload entrypoint.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "ti_app_installer.h"
#include "ti_diag.h"
#include "ti_fake.h"
#include "ti_notify.h"
#include "ti_power_guard.h"
#include "websrv.h"

#ifndef TROPHY_INFO_PORT
#define TROPHY_INFO_PORT 5911
#endif

#define LISTEN_RETRY_COUNT 5
#define LISTEN_RETRY_SECONDS 1
#define TROPHY_INFO_PAYLOAD_NAME "trophy-info.elf"
#define KINFO_PID_OFFSET 72
#define KINFO_TDNAME_OFFSET 447

static void
set_thread_name(void) {
  syscall(SYS_thr_set_name, -1, TROPHY_INFO_PAYLOAD_NAME);
}

/* Bug B heartbeat: one log line per minute with the
 * process liveness facts.  A stalled engine/launcher/webserver is then
 * visible from the log alone: a frozen heartbeat = the whole process
 * is wedged; a frozen launcher-stage = that thread is stuck at the
 * named step; frozen websrv counters = clients stop reaching dispatch.
 * Detached and never joined - it lives as long as the process does. */
static void *
watchdog_thread(void *arg) {
  (void)arg;
  time_t t0 = time(NULL);
  for(;;) {
    sleep(60);
    long accepted = 0, served = 0;
    ti_websrv_stats(&accepted, &served);
    ti_log("watchdog: alive %lds accepted=%ld served=%ld launcher-stage=%d",
           (long)(time(NULL) - t0), accepted, served, ti_launcher_stage());
  }
  return NULL;
}

static void
watchdog_start(void) {
  pthread_t thr;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  if(pthread_create(&thr, &attr, watchdog_thread, NULL) == 0)
    pthread_detach(thr);
  else
    ti_log("watchdog thread FAILED to start (errno=%d)", errno);
  pthread_attr_destroy(&attr);
}

static void
on_webserver_ready(unsigned short port, void *arg) {
  (void)arg;

  char url[64];
  snprintf(url, sizeof(url), "http://<PS5-IP>:%u/", (unsigned)port);

  /* find the first non-loopback IPv4 address for a friendlier toast */
  struct ifaddrs *ifs = NULL;
  if(getifaddrs(&ifs) == 0) {
    for(struct ifaddrs *ifa = ifs; ifa; ifa = ifa->ifa_next) {
      if(!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
      struct sockaddr_in *in = (struct sockaddr_in *)ifa->ifa_addr;
      if(ntohl(in->sin_addr.s_addr) == INADDR_LOOPBACK) continue;
      if(!(ifa->ifa_flags & IFF_UP)) continue;
      char ip[INET_ADDRSTRLEN] = { 0 };
      if(inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip))) {
        snprintf(url, sizeof(url), "http://%s:%u/", ip, (unsigned)port);
        break;
      }
    }
    freeifaddrs(ifs);
  }

  ti_log("webserver ready at %s", url);
  ti_notify_message("Trophy Info started", url);
  /* home-screen tile is optional now: settings.json "tile" (default on) */
  ti_settings_load();
  if(ti_settings_tile()) {
    ti_launcher_start();
  } else {
    ti_log("tile install disabled in settings.json - skipping");
  }
}

int
main(void) {
  ti_diag_init();
  ti_checkpoint("main-enter");

  ti_diag_install_signal_handlers();
  set_thread_name();

  ti_log("trophy-info.elf starting pid=%ld port=%d", (long)getpid(),
         TROPHY_INFO_PORT);

  ti_power_guard_start();
  watchdog_start();

  /* Pre-flight port probe: when another trophy-info.elf
   * already serves :5911, the engine thread used to start anyway, arm
   * its caves in the host and only THEN the payload exited on the
   * listen failure - leaving LIVE caves behind without an engine
   * (observed: pid 127 armed everything, then hit the busy
   * port 5 times and exited).  Probe first - connect to loopback - and
   * exit BEFORE the engine starts when the port answers.  A connect
   * probe cannot hit the TIME_WAIT trap that makes a bind probe flaky. */
  {
    int pf = socket(AF_INET, SOCK_STREAM, 0);
    if(pf >= 0) {
      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family = AF_INET;
      sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      sa.sin_port = htons(TROPHY_INFO_PORT);
      int crc = connect(pf, (struct sockaddr *)&sa, sizeof(sa));
      int ce = errno;
      close(pf);
      if(crc == 0) {
        /* the port is served right now: another trophy-info.elf (or
         * anything else) owns the web UI - exit before the engine can
         * arm anything */
        ti_log("port %d is already served - another instance runs the "
               "web UI, exiting before the engine starts",
               TROPHY_INFO_PORT);
        ti_notify_message("Trophy Info", "already running");
        return 1;
      }
      if(ce != ECONNREFUSED) {
        /* probe inconclusive (not a clean "nothing listens") - do not
         * invent a new failure mode, fall through to the usual listen
         * retry loop below */
        ti_log("port %d probe inconclusive rc=%d errno=%d - continuing "
               "to the listen retries", TROPHY_INFO_PORT, crc, ce);
      }
    }
  }

  /* fake engine: resident thread (host recon + install, cachefake
   * ticker, JWFAST patch-on-decrypt prober, control HTTP :5917/:5918,
   * forward mode when the auto engine owns the host).
   * Daemon-style: starts once, never joined. */
  pthread_t fake_thr;
  if(pthread_create(&fake_thr, NULL, ti_fake_engine_thread, NULL) == 0) {
    pthread_detach(fake_thr);
    ti_log("fake engine thread started");
  } else {
    ti_log("fake engine thread FAILED to start (errno=%d)", errno);
  }

  int rc = -1;
  for(int attempt = 1; attempt <= LISTEN_RETRY_COUNT; attempt++) {
    ti_checkpoint("websrv-listen");
    rc = ti_websrv_listen(TROPHY_INFO_PORT, on_webserver_ready, NULL);
    if(rc == 0) break;
    ti_log("websrv listen attempt %d/%d failed rc=%d errno=%d", attempt,
           LISTEN_RETRY_COUNT, rc, errno);
    if(attempt < LISTEN_RETRY_COUNT) sleep(LISTEN_RETRY_SECONDS);
  }

  if(rc != 0) {
    ti_log("websrv listen failed after %d attempts, exiting",
           LISTEN_RETRY_COUNT);
    return 1;
  }

  ti_checkpoint("websrv-done");
  ti_log("webserver stopped, exiting");
  return 0;
}

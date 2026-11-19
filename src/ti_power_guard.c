/*
 * Trophy Info - keep PS5 idle/display timers reset while the UI is open.
 */

#include "ti_power_guard.h"

#include <pthread.h>
#include <time.h>
#include <unistd.h>

#include "ti_diag.h"

#define POWER_GUARD_TICK_SECONDS 10
#define POWER_GUARD_SLEEP_SECONDS 5
#define POWER_GUARD_FAIL_LOG_SECONDS 60

extern int sceShellCoreUtilResetAutoPowerDownTimer(void);
extern int sceShellCoreUtilSignalUserInput(void) __attribute__((weak));
extern int sceShellCoreUtilIsScreenSaverOn(void) __attribute__((weak));
extern int sceShellCoreUtilTurnOffScreenSaver(void) __attribute__((weak));
extern int sceSystemServicePowerTick(void) __attribute__((weak));

static void
log_power_guard_failure(time_t now, time_t *last_fail_log,
                        const char *name, int rc) {
  if(*last_fail_log == 0 ||
     now - *last_fail_log >= POWER_GUARD_FAIL_LOG_SECONDS) {
    ti_log("power guard %s failed rc=0x%08X", name, (unsigned)rc);
    *last_fail_log = now;
  }
}

static void
power_guard_tick(time_t now, int *success_logged, time_t *last_fail_log) {
  int rc = sceShellCoreUtilResetAutoPowerDownTimer();
  if(rc < 0) {
    log_power_guard_failure(now, last_fail_log, "reset auto power-down", rc);
  } else if(!*success_logged) {
    ti_log("power guard reset auto power-down timer rc=0x%08X",
           (unsigned)rc);
  }

  if(sceSystemServicePowerTick) {
    rc = sceSystemServicePowerTick();
    if(rc < 0) {
      log_power_guard_failure(now, last_fail_log, "system power tick", rc);
    }
  }

  if(sceShellCoreUtilSignalUserInput) {
    rc = sceShellCoreUtilSignalUserInput();
    if(rc < 0) {
      log_power_guard_failure(now, last_fail_log, "signal user input", rc);
    }
  }

  if(sceShellCoreUtilIsScreenSaverOn && sceShellCoreUtilTurnOffScreenSaver) {
    rc = sceShellCoreUtilIsScreenSaverOn();
    if(rc > 0) {
      int off_rc = sceShellCoreUtilTurnOffScreenSaver();
      if(off_rc < 0) {
        log_power_guard_failure(now, last_fail_log,
                                "turn off screen saver", off_rc);
      }
    }
  }

  if(!*success_logged) {
    ti_log("power guard display/user activity tick active");
    *success_logged = 1;
  }
}

static void *
power_guard_thread_main(void *arg) {
  (void)arg;

  int success_logged = 0;
  time_t next_tick = 0;
  time_t last_fail_log = 0;

  for(;;) {
    time_t now = time(NULL);
    if(next_tick == 0 || now >= next_tick) {
      power_guard_tick(now, &success_logged, &last_fail_log);
      next_tick = now + POWER_GUARD_TICK_SECONDS;
    }
    sleep(POWER_GUARD_SLEEP_SECONDS);
  }

  return NULL;
}

void
ti_power_guard_start(void) {
  pthread_t thread;
  int rc = pthread_create(&thread, NULL, power_guard_thread_main, NULL);
  if(rc != 0) {
    ti_log("power guard pthread_create failed rc=%d", rc);
    return;
  }
  pthread_detach(thread);
  ti_log("power guard started");
}

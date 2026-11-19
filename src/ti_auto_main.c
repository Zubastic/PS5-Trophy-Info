/*
 * Trophy Info - auto variant (trophy-info-auto.elf).
 *
 * Resident headless runner for the fake engine: no web UI, no trophy
 * lists - just ti_fake_engine_thread (host recon + install, cachefake
 * ticker, JWFAST prober, control HTTP :5919/:5920, profile settings
 * from /data/TrophyInfo/config.json loaded at start).  Meant for the
 * PLK autoload list: add it once and it starts with the console and
 * keeps the fake alive for the whole session.
 *
 * Coexistence (2026-11-17): the auto variant ALWAYS owns the host
 * patches.  The full trophy-info.elf (web UI on :5911) detects a live
 * auto engine over /data/TrophyInfo/engine-auto.pid and demotes itself
 * to forward mode - its patchers idle and its web UI forwards profile
 * control calls to this engine's control ports (5919/5920), so the web
 * profile editor keeps working against the engine that actually owns
 * the host.  When the auto engine dies, the full engine promotes
 * itself back (fresh scan window; the caves are adopted, the fake
 * never drops).  The pidfiles are per-variant: engine-auto.pid here,
 * engine.pid there - a second copy of the SAME variant still goes
 * through the normal takeover guard.
 *
 * Diagnostics: the payload manager does not show stdout, so the engine
 * log lives in /data/TrophyInfo/trophy-info-auto.log (also served at
 * :5919/).
 */

#include <sys/syscall.h>
#include <unistd.h>

#include "ti_diag.h"
#include "ti_fake.h"

#ifndef SYS_thr_set_name
#define SYS_thr_set_name 464
#endif

/* Show up as "trophy-info-auto.elf" in the payload manager instead of
 * the default "payload.elf" (same trick as sync-clock-auto.elf). */
#define TI_AUTO_PAYLOAD_NAME "trophy-info-auto.elf"

int
main(void) {
  /* crash diagnostics: without the handlers a SIGSEGV in the engine
   * leaves nothing on disk - /data/TrophyInfo/logs/crash.log survives a
   * reboot and is the only evidence left (audit 2026-11-14) */
  ti_diag_init();
  ti_diag_install_signal_handlers();
  syscall(SYS_thr_set_name, -1, TI_AUTO_PAYLOAD_NAME);
  ti_fake_set_log_name("trophy-info-auto.log");
  /* variant switch BEFORE the engine thread: selects the 5919/5920
   * control ports and the engine-auto.pid singleton pidfile */
  ti_fake_set_variant(1);
  ti_fake_engine_thread(NULL); /* daemon-style: never returns */
  return 0;
}

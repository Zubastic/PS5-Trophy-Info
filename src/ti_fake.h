/*
 * ti_fake.h - Trophy Info in-process fake engine (ti_fake_mono.c).
 *
 * The engine runs as a background thread inside the Trophy Info payload
 * and exposes the trophy-fake control surface to the web UI API layer
 * (ti_api.c).  Slots (same semantics as the standalone trophy_mono):
 *   0 level 1 progress 2 tier 3 platinum 4 gold 5 silver 6 bronze
 *   7 accountId flag (on/off only)
 */
#ifndef TI_FAKE_H
#define TI_FAKE_H

#include <stddef.h>
#include <stdint.h>

/* Engine thread entry: elevation, self-test, worker blob, all worker
 * threads (recon/install, cachefake ticker, JWFAST prober, control HTTP)
 * and the scan window loop.  Never returns (daemon-style); spawn
 * detached via pthread_create.
 *
 * Profile settings (slots + auto + accountId) persist in
 * /data/TrophyInfo/config.json: every state change saves, every engine
 * start (manual or autoloader) reloads and re-applies them.
 *
 * Coexistence (2026-11-17): trophy-info.elf and trophy-info-auto.elf
 * can be resident at the same time.  The AUTO engine always owns the
 * host patches; the full engine then runs in forward mode - its own
 * patchers are held, and the web UI forwards profile control calls to
 * the auto engine's control port (TI_ENG_PORT_AUTO).  When the auto
 * engine goes away the full engine promotes itself back (fresh scan
 * window; the caves the auto engine left in the host are adopted, so
 * the fake never drops).  Each variant keeps its OWN singleton pidfile
 * (/data/TrophyInfo/engine.pid for the full build, engine-auto.pid for
 * the auto build; pid + monotonic heartbeat refreshed every ~20 s) - a
 * second copy of the SAME variant still backs off or takes over as
 * before.  Reboot-proof: CLOCK_MONOTONIC restarts, so a pre-reboot
 * claim is always stale. */
void *ti_fake_engine_thread(void *arg);

/* Control ports of the engine's manual HTTP server (loopback-only):
 * the full build owns 5917/5918, the auto build owns 5919/5920, so both
 * engines can serve diagnostics at once and the full payload's web UI
 * can forward profile control calls to the auto engine. */
#define TI_ENG_PORT_FULL    5917
#define TI_ENG_PORT_FULL_FB 5918
#define TI_ENG_PORT_AUTO    5919
#define TI_ENG_PORT_AUTO_FB 5920

/* Variant switch: call BEFORE ti_fake_engine_thread.  0 = full build
 * (default), 1 = auto build - selects the 5919/5920 control ports and
 * the engine-auto.pid pidfile.  The auto main calls this once. */
void ti_fake_set_variant(int auto_variant);

/* 1 when the auto engine currently owns the host (the full engine is
 * in forward mode): the web UI must forward profile control calls to
 * the auto engine's control port instead of using the in-process
 * engine.  Always 0 inside the auto build. */
int ti_fake_forwarding(void);

/* Engine log file name inside /data/TrophyInfo (default
 * "trophy-info.log").  Call BEFORE ti_fake_engine_thread: the auto
 * build sets "trophy-info-auto.log" so the two builds do not clobber
 * each other's log.  Served at GET / on the engine's control port
 * (:5917 full, :5919 auto). */
void ti_fake_set_log_name(const char *name);

/* Fake slot control (thread-safe, apply immediately). */
void ti_fake_set(long slot, long val);   /* val >= 0 on, < 0 off */
void ti_fake_real(long slot);            /* stop enforcing slot */
void ti_fake_restore(void);              /* disarm everything */

/* Level/progress/tier from trophy counts (auto recalc ON) or from raw
 * points (fixed).  Return 0 on success. */
int ti_fake_calc_counts(long pt, long gd, long sv, long br);
int ti_fake_calc_pts(long pts);
void ti_fake_auto(long on);              /* auto recalc toggle */

/*
 * Snapshot for the Profile panel, JSON:
 * {"ok":true,"engine":true,"fwd":B,"auto":B,"acc":B,"slots":[
 *   {"i":0,"on":B,"val":N},...],"real":{"ok":B,"lvl":N,"prog":N,
 *  "tier":N,"pt":N,"gd":N,"sv":N,"br":N},
 *  "eff":{"lvl":N,"prog":N,"tier":N},"hosts":N,"hooked":N}
 * "fwd" is 1 when this engine has demoted to forward mode (the auto
 * engine owns the host).
 * out is always NUL-terminated; returns 0 when the engine has started
 * (g_report != NULL), -1 when it is still booting.
 */
int ti_fake_state_json(char *out, size_t cap);

#endif /* TI_FAKE_H */

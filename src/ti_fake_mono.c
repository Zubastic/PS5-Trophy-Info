/*
 * ti_fake_mono.c - Trophy Info in-process fake engine (ported from the
 * standalone trophy_mono payload, main_mono.c).
 *
 * Runs inside the Trophy Info payload process and hosts the whole mono
 * pipeline as background threads:
 *   - host recon + worker install (merge caves, RN splices, cachefake),
 *   - the cachefake ticker (v5-b: cheap live-chain probe per tick, full
 *     ring walk only on change - works entirely from outside),
 *   - the JWFAST patch-on-decrypt prober (NPXS40025/40013 offline gates),
 *   - the manual control HTTP server on :5917/:5918 for the full build
 *     and :5919/:5920 for the auto build (kept for diagnostics:
 *     /jmpatch /rnpsdec /ur /vmmap /<payload>.log ...).
 *
 * The web UI controls the fake through the ti_fake_* functions exported
 * at the bottom of this file (see ti_fake.h) - no cross-process HTTP
 * needed for the sliders while this engine owns the host.  When the
 * auto engine owns it (forward mode, ti_fake_forwarding()), ti_api.c
 * forwards profile control calls to that engine's control server and
 * this engine's patchers idle (see the ownership handover block below).
 *
 *   Stage 1 (recon, read-only):
 *     - classify processes hosting libmonosgen-2.0.sprx and
 *       Sce.Vsh.Np.TrophyAccessor.dll.sprx (expected BOTH = ShellUI);
 *     - kernel_dynlib_dlsym a table of mono_* exports (addresses + RVAs);
 *     - parse mono_get_root_domain prologue -> root domain -> MonoDomain dump;
 *     - anchor *(ta+0x103FA8) -> MonoClass dump + pointer-chased strings;
 *     - snapshot of known TA .bss statics.
 *
 *   Stage 2 (install, ptrace inject - OnionHEN scheme):
 *     - the worker blob (freestanding, worker.ld layout) is EMBEDDED in
 *       this ELF (gen/worker_blob.c); load_worker_blob() copies it to a
 *       writable buffer and validates the entry slots - no disk file;
 *     - for every BOTH host:
 *         * swap own authid to PTRACE_AUTHID, PT_ATTACH (stops ShellUI;
 *           fails on dead/reaped pids - zombie writes are impossible),
 *         * remote mmap (RW) a fresh buffer via the target's syscall stub,
 *         * PT_IO-copy the blob in + verify, mprotect RWX (kernel helper),
 *         * init the ctl block (mono fntab via kernel_dynlib_dlsym, + the
 *           libkernel usleep slot for the worker poll loop),
 *         * write a tiny pthread_create stager, pt_call2 it: the process
 *           RESUMES while the stager spawns worker_thread_main (blob+0x200)
 *           on the live mono runtime, ends in int3 (SIGTRAP sync),
 *         * restore registers, PT_DETACH, restore authid.
 *     - NO .text patches, NO tick stubs, NO blob in the TA padding.
 *
 *   Stage 3 (control, HTTP :5917 full / :5919 auto):
 *     GET /            <payload>.log (recon + live worker log)
 *     GET /thr?cmd=1   run reader v1 in the worker thread (mono-API:
 *                      assembly open, class probes, statics cross-check)
 *     GET /thr?cmd=2   ask the worker thread to exit
 *     GET /set?slot=N&v=V   v5 fake slots (0 lvl 1 prog 2 tier
 *                           3 pt 4 gd 5 sv 6 br; 7 accountid flag,
 *                           on = v>=0; v<0 = off)
 *     GET /real?slot=N      turn slot N off
 *     GET /state            full state JSON (slots + real + eff + fwd)
 *     GET /dump?id=N        legacy dump cmd (blob hosts only)
 *     GET /restore          disarm: slots off + forget host
 *     GET /status           counters/state summary into the report
 *     GET /rescan           resume host scanning for 2 more minutes
 *                           (+ force-arms past the init-marker hold)
 *     GET /quit             stop the HTTP server (worker thread stays)
 *     GET /mem?addr&len     host read via mdbg (LIES for foreign pids)
 *     GET /dmem?addr&len    host read via dmap walk (honest channel)
 *     GET /rnpsdec?in&out   decrypt a .ps.bundle via /dev/rnps ioctl
 *                           (0xC0105203) - plaintext copy to out
 *     GET /cache            dump the live ObjectCache ring into the report
 *     GET /calc?pt&gd&sv&br compute level/progress/tier from trophy counts
 *                           and keep recomputing (auto mode)
 *     GET /calc?pts=N       fake level/progress/tier from raw points
 *     GET /auto?on=0|1      toggle the auto recalc ticker
 *     GET /pdump            dump the whole process memory (see below)
 *     GET /pdump?stat=1     process-dump progress (JSON)
 *     GET /rnarm            cave #3: RN GetUserRecord catch hijack +
 *                           cave #4: success splice at the unwrap call
 *                           (fake UserRecord reaches the Trophies JS on
 *                           BOTH outcomes - error via r15, success via rax)
 *     GET /rnunarm          restore the original catch + call bytes
 *
 * A tail thread drains the worker's in-target log ring into the report.
 *
 * v5-b mode (default): NO ptrace, NO mmap, NO code/blob injection at all.
 * The ticker thread inside THIS payload walks the live mono ObjectCache of
 * TrophyAccessor in ShellUI via dmap reads/writes
 *   *(ta+0x101C98) -> box -> CacheMgr -> +0x10 ObjectCache -> +0x28
 *   sentinel -> Entry ring (Entry+0x18 = object)
 * and rewrites the int32 fields of cached UserRecord objects
 *   +0x18 pt +0x1c gold +0x20 silver +0x24 bronze
 *   +0x28 level +0x2c progress +0x30 tier
 * so every downstream reader sees a consistent fake.  Level/progress/tier
 * are recomputed from the (possibly faked) trophy counts with the official
 * 2020 curve (bronze 15 / silver 30 / gold 90 / platinum 300 points).
 * install only VALIDATES the chain; a not-yet-built cache costs no attempt.
 *
 * Build: PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk make   (in PS5-Trophy-Info)
 * (the Makefile builds the worker blob and embeds it into the ELF - the
 * engine loads it from its own image, nothing is written to disk).
 */

#include "ti_fake.h"

#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#include "worker_ctl.h"
#include "fake_offsets.h"
#include "procio.h"
#include "ptrace_inject.h"

/* ------------------------------------------------------------------ */
/* Constants                                                           */

#define LOG_DIR            "/data/TrophyInfo"
#define HTTP_PORT          5917
#define HTTP_PORT_FALLBACK 5918
/* auto-variant overrides (ti_fake_set_variant(1)): the control server
 * moves to 5919/5920 so the full engine (5917/5918) and the auto
 * engine can bind their loopback servers at the same time */
#define HTTP_PORT_AUTO          5919
#define HTTP_PORT_AUTO_FALLBACK 5920
#define HTTP_RECV_TIMEOUT_SEC 5 /* per-recv timeout: a silent client must
                                 * not park the single-threaded select
                                 * loop (audit 2026-11-14) */

/* ---- variant switch + coexistence mode ------------------------------ */
/* ti_fake_set_variant(1) (called by the auto main before the engine
 * thread starts) retargets the control ports and the singleton pidfile.
 * g_fwd_mode = 1 puts the engine into FORWARD mode: the auto engine
 * owns the host, every patcher thread of this engine skips its writes
 * and the web UI forwards profile control calls to the auto engine
 * (ti_api.c reads ti_fake_forwarding()).  Declared up here because the
 * worker threads gate on it. */
static volatile int g_auto_variant;
static volatile int g_fwd_mode;
static unsigned short g_eng_ports[2] = {HTTP_PORT, HTTP_PORT_FALLBACK};
static const char *g_pidfile_path = LOG_DIR "/engine.pid";

void ti_fake_set_variant(int auto_variant) {
  if (!auto_variant)
    return;
  g_auto_variant = 1;
  g_eng_ports[0] = HTTP_PORT_AUTO;
  g_eng_ports[1] = HTTP_PORT_AUTO_FALLBACK;
  g_pidfile_path = LOG_DIR "/engine-auto.pid";
}

int ti_fake_forwarding(void) {
  return g_fwd_mode;
}

#define SCAN_WINDOW_SEC    300             /* host scan window            */
#define SCAN_POLL_SEC      10
#define MAX_INSTALL_ATTEMPTS 3

#define CHUNK              0x4000          /* proven-safe mdbg chunk size */

/* TrophyAccessor blob placement: the RW PT_LOAD @0xfc000 has filesz=0x90
 * but memsz=0x4000, so the tail 0xfc090..0x100000 is linker padding -
 * zero-filled at load, no sections/statics live there (IDA: 0 items;
 * only xref is the _G__preinit_array_end boundary symbol in .got).
 * The zero-permission PT_LOAD at 0x1080a0..0x11e0f0 is LIVE at runtime
 * (non-zero data at +0x10C000) - never touch it. */
#define BSS_SLACK_OFF      0xFC400UL       /* blob base, inside padding  */
#define SLACK_PROT_OFF     0xFC000UL       /* page-aligned mprotect base */
#define SLACK_PROT_LEN     0x4000UL        /* whole padding range        */

/* trophy_fake v3 block (conflict) */
#define V3_BLK_OFF         0x108C00UL
#define V3_MAGIC_U64       0x00334B4F4F485654ULL /* "TVHOOK3\0" LE       */

/* hooked getters live inside this .text range */
#define GETTER_PAGE_LO     0x16000UL
#define GETTER_PAGE_LEN    0x2000UL

/* slot 6 trampoline target: TrophyWebApi_Execute @rva 0x423A0 */
#define EXEC_PAGE_LO       0x42000UL
#define EXEC_PAGE_LEN      0x1000UL

/* tick hooks (slot 7): synthetic trampolines the payload writes beyond
 * BLOB_FOOTPRINT (inside the slack), tick functions E9-jump there; each
 * stub calls cabi_worker @blob+0x1C0.  Several hot functions are wrapped
 * (one per 0x40 stub slot) because call frequency of any single one is
 * not guaranteed. */
#define TICK_STUB_OFF      0x3940UL
#define TICK_SLOT_LEN      0x40UL
#define TICK_MAX           8
#define TICK_CABI_OFF      0x1C0UL
/* prologue starts at stub+36: 5 single pushes + 4 REX pushes (r8-r11)
 * + mov esi (5) + call rel32 (5) + 4 REX pops + 5 single pops */
#define TICK_ORIG_IN_STUB  36UL

static const char kMono1[] = "libmonosgen-2.0.sprx";
static const char kMono2[] = "libmonosgen-2.0";
static const char kTa1[]   = "Sce.Vsh.Np.TrophyAccessor.dll.sprx";
static const char kTa2[]   = "Sce.Vsh.Np.TrophyAccessor.dll";

/* mono_* exports we care about (recon breadth) */
static const char *kMonoSyms[] = {
    "mono_get_root_domain",
    "mono_domain_get",
    "mono_domain_assembly_open",
    "mono_assembly_get_image",
    "mono_image_get_name",
    "mono_image_get_assembly",
    "mono_class_from_name",
    "mono_class_get_method_from_name",
    "mono_class_get_field_from_name",
    "mono_class_get_property_from_name",
    "mono_property_get_get_method",
    "mono_property_get_set_method",
    "mono_runtime_invoke",
    "mono_runtime_object_init",
    "mono_thread_attach",
    "mono_thread_detach",
    "mono_thread_current",
    "mono_class_vtable",
    "mono_vtable_get_static_field_data",
    "mono_field_get_value",
    "mono_field_set_value",
    "mono_field_static_get_value",
    "mono_field_static_set_value",
    "mono_object_new",
    "mono_object_get_class",
    "mono_object_unbox",
    "mono_string_new",
    "mono_string_to_utf8",
    "mono_array_addr_with_size",
    "mono_gchandle_new",
    "mono_gchandle_free",
    "mono_aot_get_method",
    "mono_compile_method",
    "mono_jit_set_aot_only",
    "mono_jit_init_version",
    "mono_set_dirs",
    "mono_get_runtime_build_info",
    "mono_free",
};
#define MONO_SYMS_N (sizeof(kMonoSyms) / sizeof(kMonoSyms[0]))

/* mono fn table for the worker control block, in enum mono_fn_idx order */
static const char *kMonoFns[MF_COUNT] = {
    "mono_get_root_domain",                /* MF_GET_ROOT_DOMAIN          */
    "mono_domain_get",                     /* MF_DOMAIN_GET               */
    "mono_domain_assembly_open",           /* MF_DOMAIN_ASSEMBLY_OPEN     */
    "mono_assembly_get_image",             /* MF_ASSEMBLY_GET_IMAGE       */
    "mono_image_get_name",                 /* MF_IMAGE_GET_NAME           */
    "mono_class_from_name",                /* MF_CLASS_FROM_NAME          */
    "mono_object_get_class",               /* MF_OBJECT_GET_CLASS         */
    "mono_class_get_name",                 /* MF_CLASS_GET_NAME           */
    "mono_class_get_namespace",            /* MF_CLASS_GET_NAMESPACE      */
    "mono_class_vtable",                   /* MF_CLASS_VTABLE             */
    "mono_vtable_get_static_field_data",   /* MF_VTABLE_GET_STATIC_FIELD  */
    "mono_class_get_field_from_name",      /* MF_CLASS_GET_FIELD_FROM_NAME*/
    "mono_runtime_invoke",                 /* MF_RUNTIME_INVOKE           */
    "mono_thread_attach",                  /* MF_THREAD_ATTACH            */
    "mono_gc_walk_heap",                   /* MF_WALK_HEAP (slot 14)      */
    NULL, /* slot 15 (MF_USLEEP): NOT mono - filled from libkernel dlsym */
};

/* TrophyAccessor .bss statics known from the offline IDB (module-relative) */
#define TA_OFF_CACHE_BOX_A   0x103F98ULL  /* CacheObj*  (response box)     */
#define TA_OFF_CACHE_BOX_B   0x103FA0ULL  /* CacheObj*  (captured box)     */
#define TA_OFF_CACHE_KLASS   0x103FA8ULL  /* MonoClass* of response-impl   */
#define TA_OFF_STUB_TBL_A    0x103FC0ULL  /* StubTbl*   (dispatch static)  */
#define TA_OFF_EXEC_BOX_0    0x103FE0ULL  /* first ExecBox_* cache slot    */

/* ---- v5-b: live ObjectCache chain (round 15, IDB :13338) ------------ */
/*   *(ta+0x101C98) = box (mono heap) -> *box = CacheMgr (size 0x20)
 *   *(mgr+0x10)     = ObjectCache (single instance, ctor @rva 0x9160)
 *   *(cache+0x28)   = sentinel CacheEntry; ring via Entry.Next (+0x20)
 * CacheEntry: Key +0x10, Obj +0x18, Next +0x20, Prev +0x28, Size +0x30,
 *             Expire +0x38 (u64), NoLife +0x40 (u8, 1 = never expires) */
#define TA_OFF_MGR_BOX       0x101C98ULL
#define MGR_OFF_CACHE        0x10ULL
#define OC_OFF_SENTINEL      0x28ULL
#define EN_OFF_KEY           0x10ULL
#define EN_OFF_OBJ           0x18ULL
#define EN_OFF_NEXT          0x20ULL
#define EN_OFF_SIZE          0x30ULL
#define EN_OFF_EXPIRE        0x38ULL
#define EN_OFF_NOLIFE        0x40ULL
#define EN_SIZE              0x48ULL
#define CF_RING_MAX          512   /* walk cap per tick                    */
#define CF_PROBE_WALK_SEC    5     /* full ring walk at least every N s    */
#define CF_HIST_MAX          32    /* /cache klass histogram slots         */

/* fake slots -> UserRecord field offsets (fake_offsets.h) */
#define CF_SLOT_LEVEL        0
#define CF_SLOT_PROG         1
#define CF_SLOT_TIER         2
#define CF_SLOT_PT           3
#define CF_SLOT_GD           4
#define CF_SLOT_SV           5
#define CF_SLOT_BR           6
#define CF_SLOTS             7

/* modern PSN trophy economy (2020-10-07 blog; platinum 300 = user-fixed) */
#define TROPHY_PTS_BRONZE    15
#define TROPHY_PTS_SILVER    30
#define TROPHY_PTS_GOLD      90
#define TROPHY_PTS_PLATINUM  300
#define CF_LEVEL_CAP         9999  /* raw /set clamp; auto stops here too  */

#define MAX_PROBE_HOSTS 8
#define MONOCLASS_DUMP  0x100
#define DOMAIN_DUMP     0x180

/* ------------------------------------------------------------------ */
/* Logging / notification                                               */

static FILE *g_report;
static pthread_mutex_t g_log_mtx = PTHREAD_MUTEX_INITIALIZER;

struct NotifyRequest {
  char useless[45];
  char message[3075];
};
extern int sceKernelSendNotificationRequest(int device,
                                            struct NotifyRequest *request,
                                            size_t size, int unused);

static long engine_mono_sec(void); /* defined near the pidfile guard */
/* fwd tag: struct mono_host is defined below. Without this the prototype
 * would invent a NEW prototype-scoped type (clang -Wvisibility) and every
 * host_sane() call would take an incompatible pointer. */
struct mono_host;
static bool host_sane(const struct mono_host *h); /* fwd: zombie filter */

/* monotonic seconds at the first log line (= engine start); every line
 * is stamped with the offset so app opens correlate with JWFAST patch
 * events in the report ("every other open" diagnosis) */
static long g_log_t0;

static void log_stamp(FILE *f) {
  long now = engine_mono_sec();
  if (!g_log_t0 || now < g_log_t0)
    g_log_t0 = now;
  fprintf(f, "[%5lds] ", now - g_log_t0);
}

static void plog(const char *fmt, ...) {
  va_list ap;
  pthread_mutex_lock(&g_log_mtx);
  log_stamp(g_report);
  va_start(ap, fmt);
  vfprintf(g_report, fmt, ap);
  fputc('\n', g_report);
  fflush(g_report);
  va_end(ap);
  log_stamp(stdout);
  va_start(ap, fmt);
  vprintf(fmt, ap);
  fputc('\n', stdout);
  fflush(stdout);
  va_end(ap);
  pthread_mutex_unlock(&g_log_mtx);
}

/* report-only variant for bulk dumps (keeps the elfldr console readable) */
static void plogf(const char *fmt, ...) {
  va_list ap;
  pthread_mutex_lock(&g_log_mtx);
  log_stamp(g_report);
  va_start(ap, fmt);
  vfprintf(g_report, fmt, ap);
  fputc('\n', g_report);
  fflush(g_report);
  va_end(ap);
  pthread_mutex_unlock(&g_log_mtx);
}

static void notify(const char *msg) {
  struct NotifyRequest req;
  memset(&req, 0, sizeof(req));
  snprintf(req.message, sizeof(req.message), "%s", msg);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

/* ------------------------------------------------------------------ */
/* Engine log name                                                      */

/* The engine log lives in LOG_DIR and is named after the hosting
 * payload so the two builds are distinguishable on disk:
 * trophy-info.elf -> trophy-info.log (default), trophy-info-auto.elf
 * overrides it via ti_fake_set_log_name() before the engine thread
 * starts.  GET / on :5917 serves the same file. */
static char g_log_name[64] = "trophy-info.log";

void ti_fake_set_log_name(const char *name) {
  if (!name || !name[0])
    return;
  snprintf(g_log_name, sizeof(g_log_name), "%s", name);
}

/* ------------------------------------------------------------------ */
/* Cross-process memory                                                 */
/* procio.h: mdbg READ memops work, WRITE memops are EPERM on FW 11.20  */
/* -> writes go through the page-table walk + kernel_copyin into dmap.  */

static int rd_mem(pid_t pid, uintptr_t addr, void *buf, size_t len) {
  return proc_read(pid, addr, buf, len);
}

static int wr_mem(pid_t pid, uintptr_t addr, const void *buf, size_t len) {
  return proc_write(pid, addr, buf, len);
}

static int rd_u64(pid_t pid, uintptr_t addr, uint64_t *out) {
  return rd_mem(pid, addr, out, sizeof(*out));
}

__attribute__((unused)) static int rd_u32(pid_t pid, uintptr_t addr,
                                          uint32_t *out) {
  return rd_mem(pid, addr, out, sizeof(*out));
}

/* ------------------------------------------------------------------ */
/* Elevation (proven pattern, same as trophy_fake v3)                   */

static const uint8_t k_full_caps[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                        0xff, 0xff, 0xff, 0xff};

static const uint64_t kAuthIds[] = {0x4801000000000013ULL,
                                    0x4800000000010003ULL};

static uint64_t elevate(uint64_t *saved_authid) {
  *saved_authid = kernel_get_ucred_authid(getpid());
  for (size_t i = 0; i < sizeof(kAuthIds) / sizeof(kAuthIds[0]); i++) {
    if (kernel_set_ucred_authid(getpid(), kAuthIds[i]) != 0) {
      plog("elevate: authid 0x%016" PRIx64 " failed (errno=%d)", kAuthIds[i],
           errno);
      continue;
    }
    if (kernel_set_ucred_caps(getpid(), k_full_caps) != 0) {
      plog("elevate: caps failed (errno=%d)", errno);
      kernel_set_ucred_authid(getpid(), *saved_authid);
      continue;
    }
    plog("elevate: authid 0x%016" PRIx64 " -> 0x%016" PRIx64,
         *saved_authid, kAuthIds[i]);
    return kAuthIds[i];
  }
  return 0;
}

/* Self-test BOTH directions of cross-process IO on our own process:
 * reads go through mdbg, writes through the dmap walk (procio.h). */
static uint64_t g_selftest_var;

static int mdbg_self_test(void) {
  static const uint32_t marker = 0x12345678;
  uint8_t buf[4];
  errno = 0;
  if (mdbg_copyout(getpid(), (intptr_t)&marker, buf, sizeof(buf)) != 0 ||
      memcmp(buf, &marker, sizeof(buf)) != 0) {
    plog("mdbg read self-test FAILED errno=%d (%s)", errno, strerror(errno));
    return -1;
  }
  const uint32_t wval = 0xA5A5A5A5u;
  uint32_t rval = 0;
  errno = 0;
  if (proc_write(getpid(), (uintptr_t)&g_selftest_var, &wval,
                 sizeof(wval)) != 0) {
    plog("proc write self-test FAILED errno=%d (%s)", errno, strerror(errno));
    return -2;
  }
  if (mdbg_copyout(getpid(), (intptr_t)&g_selftest_var, &rval,
                   sizeof(rval)) != 0 ||
      rval != wval) {
    plog("proc write verify FAILED (read back 0x%08x)", (unsigned)rval);
    return -3;
  }
  g_selftest_var = 0;
  plog("mdbg read + proc write self-test OK");
  return 0;
}

/* ------------------------------------------------------------------ */
/* Process enumeration (allproc walk, proven pattern)                   */

#define PROC_OFF_NEXT 0x00
#define PROC_OFF_PID  0xBC

static size_t load_procs(pid_t *out_pids, size_t max) {
  size_t n = 0;
  unsigned long kaddr = 0;
  if (kernel_copyout(KERNEL_ADDRESS_ALLPROC, &kaddr, sizeof(kaddr)) != 0) {
    plog("allproc head read failed errno=%d (%s)", errno, strerror(errno));
    return 0;
  }
  for (size_t guard = 0; kaddr && n < max && guard < 1024; guard++) {
    unsigned int pid = 0;
    if (kernel_copyout(kaddr + PROC_OFF_PID, &pid, sizeof(pid)) == 0 &&
        pid != 0 && pid < 0x00ffffff)
      out_pids[n++] = (pid_t)pid;
    unsigned long next = 0;
    if (kernel_copyout(kaddr + PROC_OFF_NEXT, &next, sizeof(next)) != 0)
      break;
    if (next == kaddr)
      break;
    kaddr = next;
  }
  return n;
}

/* ------------------------------------------------------------------ */
/* Host table                                                           */

enum install_state {
  INS_NONE = 0,
  INS_INSTALLED,
  INS_REFRESHED,
  INS_FAILED,    /* transient, retried up to MAX_INSTALL_ATTEMPTS */
  INS_CONFLICT   /* permanent, never retried */
};

struct mono_host {
  pid_t pid;
  uint32_t h_mono;
  uint32_t h_ta;
  uint64_t map_mono;
  uint64_t map_ta;
  bool probed;
  enum install_state istate;
  int attempts;
  bool hooked;
  bool dead; /* pid gone or vmspace released - skipped by every consumer */
  uint64_t blob_va;
  /* tail-log state */
  bool tail_init;
  uint64_t tail_pos;
  uint32_t tail_gen;
  /* tick hooks (slot 7, up to TICK_MAX wrapped functions) */
  int tick_count;
  bool tick_on[TICK_MAX];
  uint64_t tick_addr[TICK_MAX];
  uint8_t tick_orig[TICK_MAX][11];
  size_t tick_len[TICK_MAX];
  /* v5-b cachefake (no blob): resolved ObjectCache chain + last tick */
  uint64_t cf_box, cf_mgr, cf_cache, cf_sent;
  int cf_entries, cf_patched;
  bool cf_chain_ok;
  bool cf_diag_done; /* first verbose chain diagnostic printed */
  /* 0.5.2 init-marker latch: this host's ObjectCache was seen POPULATED
   * at least once (the trophy app completed a record load).  0.7: the
   * populated dwell is removed - arming fires on the first populated
   * reading (or on a later PROPER-empty one, whichever comes first).
   * First live run (2026-11-16): the ring NEVER reads empty across
   * several close/open cycles within 300+ s (entries survive the close
   * in ShellUI, or freed GC links still read sane). */
  bool cf_init_latched;
  time_t cf_pop_since; /* retired with the 0.5.2 dwell clock (unused) */
  /* cheap-tick probe: live chain head + the level field of the first
   * cached record as the last full walk left them - the ticker re-reads
   * just these per tick and skips the ring walk while they hold */
  uint64_t cf_probe_next;
  int32_t cf_probe_lvl;
  bool cf_probe_ok;
  time_t cf_walk_last;
  bool cf_applied_on[CF_SLOTS];   /* desired state at the last walk */
  int32_t cf_applied_val[CF_SLOTS];
  bool cf_applied_auto;
  /* merge-fix: GetUserRecordLocalQuery.Execute redirected through a
   * 149-byte cave (TrophyAccessor slack) that copies Level/Progress/
   * Tier from the fake block into the merged UserRecord and, on the
   * slot-7 flag, stores the live-key AccountId string pointer
   * (MERGE_ACC_PTR_OFF), so the v5-b cache fake (T2 object fields)
   * reaches the UI. */
  bool mf_ok;
  uint64_t mf_seam;   /* map_ta + RVA_UR_LOCALQ_LASTSTORE */
  uint8_t mf_orig[5]; /* displaced store bytes (for restore) */
  int32_t mf_cur[CF_SLOTS]; /* block values currently written */
  bool mf_any;        /* any nonzero value in the block */
  int32_t mf_acc_cur; /* block pad (slot 7) written: 1 = store accountId */
  uint64_t mf_acc_ptr; /* last MonoString* written to MERGE_ACC_PTR_OFF */
  /* cave #2: single-tier UserRecord producer (sub_3ECD0) - the fresh
   * record whose counts-only shape is what the trophy app/profile see */
  bool mf2_ok;
  uint64_t mf2_seam;  /* map_ta + RVA_UR1_SEAM */
  uint8_t mf2_orig[6]; /* displaced store + r15 reload bytes */
  /* cave #3: RN GetUserRecord catch hijack - the mono state machine's
   * catch swallows native errors (JS promise rejects, UI shows "-");
   * the E9 reroutes into a TA-padding cave that feeds the published
   * fake UserRecord into the success path (sub_750 marshal) instead */
  bool rn_ok;
  uint64_t rn_base;    /* ReactNative.Modules.Vsh.Trophy mapbase */
  uint64_t rn_seam;    /* rn_base + RN_RVA_CATCHPATCH */
  uint8_t rn_orig[RN_CATCH_LEN]; /* displaced catch bytes (restore) */
  /* cave #4: RN GetUserRecord SUCCESS splice - runtime fact: the native
   * call completes successfully with a genuine level=0 record, the catch
   * @0x2FDA9 is never reached; the 5-byte call to the unwrap PLT
   * @rn_base+RN_RVA_SPLICE is rerouted into a second cave that swaps the
   * unwrapped result for the static fake before the sub_750 marshal */
  bool rn2_ok;
  uint64_t rn2_seam;   /* rn_base + RN_RVA_SPLICE */
  uint8_t rn2_orig[RN_SPLICE_LEN]; /* displaced call bytes (restore) */
  uint64_t rn2_exp;      /* klass the splice expects (mirrored in RN2_EXP_OFF) */
  uint64_t rn2_kls_seen; /* last klass the cave published (log dedup) */
  uint64_t rn2_mis_seen; /* last MISMATCHED klass published (log dedup) */
  uint32_t rn3_cnt_seen; /* last cave #3 activation count seen (log dedup) */
  /* cave #5: converter guard at the sub_750 ENTRY - covers every caller
   * of the marshal (splice site, deliver callback sub_49E0, NID export)
   * and neutralizes dying klass-matched bodies regardless of the path */
  bool rn5_ok;
  uint64_t rn5_seam;     /* rn_base + RN_RVA_CONVERTER */
  uint8_t rn5_orig[RN5_ORIG_LEN]; /* displaced prologue (restore) */
  uint32_t rn5_cnt_seen; /* last converter activation count seen (log dedup) */
  uint64_t rn5_mis_seen; /* last non-matching klass at sub_750 (log dedup) */
  int32_t rn_fake_cur[CF_SLOTS]; /* values currently in the static fake */
  uint64_t rn_slot_cur; /* value currently written to UR_RN_PTR_OFF */
  /* ISA parity (kstuff coexistence, see isa_patch_host_locked): per
   * target 0=lib absent, 1=offline stub present, 2=native/patch failed,
   * 3=unexpected prologue */
  uint8_t isa_state[2];
  /* 0.6 slot-hook (PLT redirect at the GetOrCreate funnels): the stubs
   * live in the TA .text RX tail (SH_UR_CODE_OFF / SH_TR_CODE_OFF),
   * read enable + the fake image from SH_BLK_OFF and call the original
   * body through SH_ORIG_*.  The engine only flips enable + mirrors the
   * effective fake values; the slots stay redirected until sh_restore.
   * Null result / klass mismatch / enable=0 = transparent passthrough. */
  bool sh_ok;              /* block initialized, stubs written & verified */
  bool sh_armed[2];        /* [0]=UR, [1]=TR slot redirected              */
  uint64_t sh_orig[2];     /* saved slot values (restore)                 */
  int32_t sh_cur[CF_SLOTS]; /* fake image currently in the block          */
  bool sh_en_cur[2];       /* enable dwords currently written             */
  uint32_t sh_cnt_seen[2]; /* last logged activation counters (dedup)     */
  bool sh_sig_logged;      /* one-shot: thunk signature mismatch          */
  bool sh_wait_logged;     /* one-shot: slot not resolved yet             */
  /* cave watchdog (2026-11-19, retargeted 2026-11-22): wd_x_run[0] = TA
   * RX code page 0x75000 (stubs+caves), [1] = NE RX code page 0x5F000,
   * [2] = legacy TA RW page 0xFF000 (only watched while the /rnarm RN
   * caves are armed there) - consecutive RWX re-assert runs (0 = page
   * fine); wd_b_run = consecutive byte-drift restores over any watched
   * region.  Both rate-limit their logging (first + every 100th). */
  unsigned wd_x_run[3];
  unsigned wd_b_run;
  /* first-call fake: capped hold-time early-arm retries (seam that
   * keeps mismatching must not log 10 lines/s for the whole hold) */
  unsigned early_tries;
  char note[128];
};

static struct mono_host g_hosts[MAX_PROBE_HOSTS];
static size_t g_nhosts;
static pthread_mutex_t g_hosts_mtx = PTHREAD_MUTEX_INITIALIZER;
static volatile bool g_http_run = true;
static volatile time_t g_scan_end;
static bool g_notify_installed;
static uint32_t g_dump_seq = 1;
/* /ccdump diff workflow (2026-11-18): wall-clock of the last control
 * command (/set //calc //real //restore) and of the last SUCCESSFUL
 * guarded heap write - every dump prints their age so the S1/S2
 * snapshots can be correlated with the Apply moment */
static volatile time_t g_cc_last_cmd;
static volatile time_t g_cc_last_write;

/* ---- 0.5.2 primary-initialization hold (event marker, not a timer) ----- */
/* Empirical rule (2026-11-16 A/B tests, fw 11.20): kstuff ALONE on boot
 * works - its IsServerAvailable stub sitting before the first trophy
 * initialization is harmless (the offline TitleScreen opens fine) - while
 * THIS engine arming its value patchers (mf/mf2 caves, cachefake, HBC/NE
 * gates) before that first initialization breaks every trophy open for
 * the whole ShellUI session.  The 0.5.1 timer grace also proved harmful
 * in its other half: stripping kstuff's premature stub back to native
 * sent both trophy opens to TitleOnlineScreen (offline error), so the
 * strip is gone entirely and the stub stays kstuff's business.
 * 0.5.2: every automatic patcher of this engine holds until the cf
 * ticker's read-only chain probe completes the init marker: the
 * ObjectCache is seen POPULATED (it starts empty on boot and is
 * only filled by the trophy app's own record load - the hub never fills
 * it, verified 2026-11-16), then ARM.  0.7: the 8s dwell of 0.5.2 is
 * removed - arming happens on the first populated probe (by the time
 * the cache reads populated the load is post-init, the same regime as
 * the proven manual /rescan flow), or immediately if the cache is ever
 * seen PROPERLY empty again (resolved chain, Next==sentinel).  No boot
 * timer: if the app is never opened, nothing is written, which is
 * exactly the safe outcome.  A manual GET /rescan force-arms - explicit
 * operator consent.  Scanning/probing continues while held. */

/* retired with the 0.5.2 dwell: kept only as a documentation marker -
 * arming is now on the first populated probe (see the block above) */
#define CF_INIT_DWELL_SEC 8

static volatile bool g_isa_want;       /* config "isa" (default off)     */
static volatile bool g_init_seen;      /* init marker seen (or /rescan)  */

static bool patches_allowed(void) {
  /* coexistence (2026-11-17): g_fwd_mode = the auto engine owns the
   * host - every patcher of this engine stays idle (the web UI
   * forwards control calls to the auto engine instead); promote
   * re-arms them */
  return g_init_seen && !g_fwd_mode;
}

static int module_handle(pid_t pid, const char *n1, const char *n2,
                         uint32_t *out) {
  uint32_t h = 0;
  if (kernel_dynlib_handle(pid, n1, &h) == 0 && h != 0) {
    *out = h;
    return 0;
  }
  if (n2 && kernel_dynlib_handle(pid, n2, &h) == 0 && h != 0) {
    *out = h;
    return 0;
  }
  return -1;
}

/* ------------------------------------------------------------------ */
/* Hex dump (report only)                                               */

static void hexdump_report(pid_t pid, uintptr_t addr, size_t len) {
  uint8_t buf[DOMAIN_DUMP];
  if (len > sizeof(buf))
    len = sizeof(buf);
  if (rd_mem(pid, addr, buf, len) != 0) {
    plogf("  <copyout failed @0x%012" PRIx64 " errno=%d>", (uint64_t)addr,
          errno);
    return;
  }
  for (size_t off = 0; off < len; off += 16) {
    char line[128];
    size_t o = 0;
    o += (size_t)snprintf(line + o, sizeof(line) - o, "  %04zx:", off);
    for (size_t b = 0; b < 16 && off + b < len; b++)
      o += (size_t)snprintf(line + o, sizeof(line) - o, " %02x", buf[off + b]);
    plogf("%s", line);
  }
}

/* ------------------------------------------------------------------ */
/* Stage 1: recon                                                       */

static void probe_dlsyms(const struct mono_host *h) {
  plogf("== dlsym table (libmonosgen) ==");
  for (size_t i = 0; i < MONO_SYMS_N; i++) {
    errno = 0;
    intptr_t a = kernel_dynlib_dlsym(h->pid, h->h_mono, kMonoSyms[i]);
    if (a > 0) {
      plogf("  OK   %-34s @0x%012" PRIx64 " rva 0x%08" PRIx64, kMonoSyms[i],
            (uint64_t)a, (uint64_t)(a - (intptr_t)h->map_mono));
    } else {
      plogf("  MISS %-34s (errno=%d)", kMonoSyms[i], errno);
    }
  }
}

/* Parse "mov rax/rcx/rdx,[rip+disp32]" (48 8B 05/0D/15/1D) inside the
 * first 32 bytes of a function to find the global it reads. */
static int parse_rip_rel(pid_t pid, uint64_t fn, uint64_t *out_global,
                         uint8_t *out_prologue, size_t prologue_len) {
  uint8_t buf[32];
  if (rd_mem(pid, fn, buf, sizeof(buf)) != 0)
    return -1;
  memcpy(out_prologue, buf, prologue_len < sizeof(buf) ? prologue_len
                                                       : sizeof(buf));
  for (size_t i = 0; i + 7 <= sizeof(buf); i++) {
    if (buf[i] == 0x48 && buf[i + 1] == 0x8B &&
        (buf[i + 2] == 0x05 || buf[i + 2] == 0x0D || buf[i + 2] == 0x15 ||
         buf[i + 2] == 0x1D)) {
      int32_t disp;
      memcpy(&disp, buf + i + 3, sizeof(disp));
      *out_global = fn + i + 7 + (uint64_t)(int64_t)disp;
      return 0;
    }
  }
  return -1;
}

static void probe_root_domain(const struct mono_host *h) {
  uint64_t addr =
      (uint64_t)kernel_dynlib_dlsym(h->pid, h->h_mono, "mono_get_root_domain");
  if (addr == 0) {
    plog("root domain: mono_get_root_domain not resolvable");
    return;
  }

  uint64_t gva = 0;
  uint8_t pro[16];
  memset(pro, 0, sizeof(pro));
  if (parse_rip_rel(h->pid, addr, &gva, pro, sizeof(pro)) != 0) {
    plog("root domain: no rip-relative mov in first 32 bytes @0x%012" PRIx64,
         addr);
    for (size_t b = 0; b < 16; b++)
      plogf("   [%02zu] %02x", b, pro[b]);
    return;
  }
  plogf("  prologue pattern found, global @0x%012" PRIx64, gva);

  uint64_t domain = 0;
  if (rd_u64(h->pid, gva, &domain) != 0) {
    plog("root domain: read global failed errno=%d", errno);
    return;
  }
  plog("root domain: global=0x%012" PRIx64 " -> MonoDomain=0x%012" PRIx64,
       gva, domain);
  if (!domain) {
    plog("root domain: NULL (mono not initialized yet?)");
    return;
  }
  plogf("== MonoDomain dump @0x%012" PRIx64 " (0x%x bytes) ==", domain,
        DOMAIN_DUMP);
  hexdump_report(h->pid, domain, DOMAIN_DUMP);
}

/* Pointer-chase: inside a MonoClass dump find qwords that point at
 * printable ASCII (class name / namespace / image fields). */
static void chase_strings(pid_t pid, const uint8_t *dump, size_t len) {
  int hits = 0;
  for (size_t off = 0; off + 8 <= len && hits < 12; off += 8) {
    uint64_t q;
    memcpy(&q, dump + off, sizeof(q));
    if (q < 0x1000 || q > 0x0000800000000000ULL || (q & 7))
      continue;
    char s[41];
    if (rd_mem(pid, (uintptr_t)q, s, sizeof(s) - 1) != 0)
      continue;
    s[sizeof(s) - 1] = 0;
    size_t n = 0;
    while (n < sizeof(s) - 1 && s[n] >= 0x20 && s[n] < 0x7f)
      n++;
    if (n < 3)
      continue;
    s[n] = 0;
    plogf("  +0x%02zx -> 0x%012" PRIx64 " \"%s\" (%zu chars)", off, q, s, n);
    hits++;
  }
  if (!hits)
    plogf("  <no printable string pointers found>");
}

static void probe_ta_anchors(const struct mono_host *h) {
  static const struct {
    uint64_t off;
    const char *name;
  } statics[] = {
      {TA_OFF_CACHE_BOX_A, "cacheBoxA"},
      {TA_OFF_CACHE_BOX_B, "cacheBoxB"},
      {TA_OFF_CACHE_KLASS, "cacheObjKlass"},
      {TA_OFF_STUB_TBL_A, "stubTblA"},
      {TA_OFF_EXEC_BOX_0, "execBox0"},
  };
  plogf("== TrophyAccessor statics (mapbase+off) ==");
  for (size_t i = 0; i < sizeof(statics) / sizeof(statics[0]); i++) {
    uint64_t v = 0;
    if (rd_u64(h->pid, h->map_ta + statics[i].off, &v) != 0) {
      plogf("  +0x%08" PRIx64 " %-14s <read failed errno=%d>", statics[i].off,
            statics[i].name, errno);
      continue;
    }
    plogf("  +0x%08" PRIx64 " %-14s = 0x%012" PRIx64, statics[i].off,
          statics[i].name, v);
  }

  /* MonoClass anchor: klass used for the response-impl delegate alloc.
   * Populated lazily by Execute; may legitimately be 0 on a fresh boot. */
  uint64_t kptr = 0;
  if (rd_u64(h->pid, h->map_ta + TA_OFF_CACHE_KLASS, &kptr) != 0 || !kptr) {
    plog("MonoClass anchor: 0x%012" PRIx64
         " (open the trophy list once and re-run to populate)",
         kptr);
    return;
  }
  plogf("== MonoClass dump @0x%012" PRIx64 " (0x%x bytes) ==", kptr,
        MONOCLASS_DUMP);
  uint8_t dump[MONOCLASS_DUMP];
  if (rd_mem(h->pid, kptr, dump, sizeof(dump)) != 0) {
    plogf("  <copyout failed errno=%d>", errno);
    return;
  }
  for (size_t off = 0; off < sizeof(dump); off += 16) {
    char line[128];
    size_t o = 0;
    o += (size_t)snprintf(line + o, sizeof(line) - o, "  %04zx:", off);
    for (size_t b = 0; b < 16; b++)
      o += (size_t)snprintf(line + o, sizeof(line) - o, " %02x", dump[off + b]);
    plogf("%s", line);
  }
  plogf("== MonoClass pointer-chase (strings) ==");
  chase_strings(h->pid, dump, sizeof(dump));
}

static void probe_host(struct mono_host *h) {
  plog("== HOST pid=%d ==", h->pid);
  if (h->h_mono) {
    errno = 0;
    intptr_t m = kernel_dynlib_mapbase_addr(h->pid, h->h_mono);
    if (m > 0) {
      h->map_mono = (uint64_t)m;
      plogf("  mapbase(mono)=0x%012" PRIx64, h->map_mono);
      probe_dlsyms(h);
      probe_root_domain(h);
    } else {
      plogf("  mapbase(mono) FAILED errno=%d", errno);
    }
  }
  if (h->h_ta) {
    errno = 0;
    intptr_t t = kernel_dynlib_mapbase_addr(h->pid, h->h_ta);
    if (t > 0) {
      h->map_ta = (uint64_t)t;
      plogf("  mapbase(ta)  =0x%012" PRIx64, h->map_ta);
      probe_ta_anchors(h);
    } else {
      plogf("  mapbase(ta) FAILED errno=%d", errno);
    }
  }
  h->probed = true;
}

static void scan_pass_locked(void) {
  pid_t pids[512];
  size_t nproc = load_procs(pids, sizeof(pids) / sizeof(pids[0]));
  plog("-- scan: %zu procs --", nproc);

  for (size_t i = 0; i < nproc; i++) {
    pid_t pid = pids[i];
    struct mono_host *h = NULL;
    for (size_t k = 0; k < g_nhosts; k++)
      if (g_hosts[k].pid == pid) {
        h = &g_hosts[k];
        break;
      }

    bool upgraded = false;
    if (h) {
      /* JWFAST may mark a host dead on repeated ctx failures while the
       * proc itself is alive, and the prune below only ever SETS dead -
       * without this re-probe a false dead verdict would blind the
       * engine forever (audit 2026-11-14).  A genuinely stale vmspace
       * still fails host_sane here, so zombies stay dead. */
      if (h->dead && h->map_mono && host_sane(h)) {
        h->dead = false;
        plog("HOST pid=%d resurrected (sane again)", pid);
      }
      /* re-check missing modules: mono/TA may load at different times */
      uint32_t hm = h->h_mono, ht = h->h_ta;
      if (!hm && module_handle(pid, kMono1, kMono2, &hm) == 0) {
        h->h_mono = hm;
        upgraded = true;
      }
      if (!ht && module_handle(pid, kTa1, kTa2, &ht) == 0) {
        h->h_ta = ht;
        upgraded = true;
      }
      if (upgraded) {
        plog("HOST pid=%d upgraded: mono=%s ta=%s", pid, hm ? "YES" : "no",
             ht ? "YES" : "no");
        probe_host(h);
      }
      continue;
    }

    uint32_t hm = 0, ht = 0;
    int rm = module_handle(pid, kMono1, kMono2, &hm);
    int rt = module_handle(pid, kTa1, kTa2, &ht);
    if (rm != 0 && rt != 0)
      continue; /* not interesting */
    if (g_nhosts >= MAX_PROBE_HOSTS) {
      /* table full: recycle a dead slot - a crashed/restaged ShellUI
       * gets a NEW pid every time, so without recycling 8 restarts
       * would blind the engine until the payload itself restarts
       * (audit 2026-11-14).  Dead slots with a still-listed pid were
       * resurrected above, so only truly gone hosts are recycled. */
      size_t slot = g_nhosts;
      for (size_t k = 0; k < g_nhosts; k++) {
        if (g_hosts[k].dead) {
          slot = k;
          break;
        }
      }
      if (slot == g_nhosts) {
        plog("-- host table full, pid %d skipped --", pid);
        continue;
      }
      plog("-- recycling dead host slot %zu (old pid %d) for pid %d --",
           slot, g_hosts[slot].pid, pid);
      h = &g_hosts[slot];
      memset(h, 0, sizeof(*h));
    } else {
      h = &g_hosts[g_nhosts];
      memset(h, 0, sizeof(*h));
      g_nhosts++;
    }
    h->pid = pid;
    h->h_mono = hm;
    h->h_ta = ht;
    plog("HOST pid=%d mono=%s ta=%s (handles %u/%u)", pid, hm ? "YES" : "no",
         ht ? "YES" : "no", hm, ht);
    probe_host(h);
  }

  /* prune: mark hosts whose pid vanished from allproc.  Without this a
   * crashed ShellUI stays in the table forever (matched entries are
   * never removed) and keeps winning pick_host_for_diag. */
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    if (h->dead)
      continue;
    bool alive = false;
    for (size_t i = 0; i < nproc; i++)
      if (pids[i] == h->pid) {
        alive = true;
        break;
      }
    if (!alive) {
      h->dead = true;
      plog("HOST pid=%d gone from process list - marked dead", h->pid);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Stage 2: worker blob loading and validation                          */

/* embedded worker blob (gen/worker_blob.c, built from mono_worker.c +
 * worker.ld by the Makefile) - the blob lives inside the ELF image, no
 * disk copy is needed */
extern const unsigned char ti_worker_blob[];
extern const unsigned long ti_worker_blob_len;

static uint8_t g_blob[BLOB_MAX_SIZE];
static size_t g_blob_len;

static int load_worker_blob(void) {
  size_t len = (size_t)ti_worker_blob_len;
  if (len == 0 || len > sizeof(g_blob)) {
    plog("FATAL: embedded worker blob bad size %zu (cap 0x%x)", len,
         (unsigned)BLOB_MAX_SIZE);
    return -1;
  }
  if (len < BLOB_ENTRY_SLOT * HK_COUNT) {
    plog("FATAL: embedded worker blob too small (%zu < %u entry slots)",
         len, (unsigned)HK_COUNT);
    return -1;
  }
  /* the image is const (.rodata); the ctl block is patched below and the
   * entry slots get runtime values, so work on a private writable copy */
  memcpy(g_blob, ti_worker_blob, len);
  g_blob_len = len;

  /* the .ctl content is written field-by-field afterwards; drop whatever
   * the binary carries so a stale build can never pre-seed the ctl */
  if (g_blob_len > CTL_BLOB_OFF)
    memset(g_blob + CTL_BLOB_OFF, 0, g_blob_len - CTL_BLOB_OFF);

  /* entry slot sanity: movl $slot,%esi (BE imm32).  Slots 0..5 start with
   * pushq %rdi (57), so it lands at +1; slot 6 (WebApi trampoline) pushes
   * rax/rcx/rdi/rsi/rdx first, so it lands at +5. */
  for (int s = 0; s < HK_COUNT; s++) {
    const uint8_t *e = g_blob + (size_t)s * BLOB_ENTRY_SLOT;
    int be_at = (s == (int)HK_WEB_EXEC) ? 5 : 1;
    if (e[be_at] != 0xBE || e[be_at + 1] != (uint8_t)s) {
      plog("FATAL: worker blob entry slot %d misplaced "
           "(bytes %02x %02x, want BE %02x at +%d)",
           s, e[be_at], e[be_at + 1], (uint8_t)s, be_at);
      return -1;
    }
  }
  plog("worker blob loaded from ELF image: %zu bytes, %d entry slots "
       "verified",
       g_blob_len, (int)HK_COUNT);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Stage 2: hook table                                                  */

struct hook_desc {
  uint64_t rva;
  const uint8_t *orig;
  uint8_t orig_len;
  const char *name;
};

static const uint8_t kOrigLevel[9] = {
    0x55, 0x48, 0x89, 0xE5, 0x8B, 0x47, 0x28, 0x5D, 0xC3};
static const uint8_t kOrigProgress[9] = {
    0x55, 0x48, 0x89, 0xE5, 0x8B, 0x47, 0x2C, 0x5D, 0xC3};
static const uint8_t kOrigTier[9] = {
    0x55, 0x48, 0x89, 0xE5, 0x8B, 0x47, 0x30, 0x5D, 0xC3};
static const uint8_t kOrigTrkTitleRecord[10] = {
    0x55, 0x48, 0x89, 0xE5, 0x48, 0x8B, 0x47, 0x18, 0x5D, 0xC3};
static const uint8_t kOrigTrkTrophyIds[10] = {
    0x55, 0x48, 0x89, 0xE5, 0x48, 0x8B, 0x47, 0x20, 0x5D, 0xC3};
static const uint8_t kOrigTyrTrophyId[9] = {
    0x55, 0x48, 0x89, 0xE5, 0x8B, 0x47, 0x28, 0x5D, 0xC3};
/* TrophyWebApi_Execute prologue, byte-exact (IDA get_bytes 0x423A0):
 * 55 | 48 8b ec | 48 83 ec 70  (push rbp; mov rbp,rsp; sub rsp,0x70).
 * Note mov rbp,rsp is the 8B EC encoding, not 89 E5.  The stub re-emits
 * these 8 bytes and jmps to rva+8 = 0x423A8 (4c 89 6d f0 mov [rbp-0x10],r13). */
static const uint8_t kOrigWebApiExec[8] = {
    0x55, 0x48, 0x8B, 0xEC, 0x48, 0x83, 0xEC, 0x70};

static const struct hook_desc kHooks[HK_COUNT] = {
    {RVA_USER_GET_LEVEL, kOrigLevel, 9, "UserRecord.get_Level"},
    {RVA_USER_GET_PROGRESS, kOrigProgress, 9, "UserRecord.get_Progress"},
    {RVA_USER_GET_TIER, kOrigTier, 9, "UserRecord.get_Tier"},
    {RVA_TRACKER_GET_TITLERECORD, kOrigTrkTitleRecord, 10,
     "TrackerData.get_TitleRecord"},
    {RVA_TRACKER_GET_TROPHYIDS, kOrigTrkTrophyIds, 10,
     "TrackerData.get_TrophyIds"},
    {RVA_TROPHY_GET_TROPHYID, kOrigTyrTrophyId, 9, "TrophyRecord.get_TrophyId"},
    {RVA_WEBAPI_EXECUTE, kOrigWebApiExec, 8, "WebApi.Execute(tramp)"},
};

/* E9 rel32 into blob+0x40*slot; module-relative (mapbase cancels out),
 * identical bytes on every host.  (legacy v3 blob-entry mode) */
__attribute__((unused)) static void hook_patch_bytes(int slot, uint64_t rva,
                                                     uint8_t out[5]) {
  int64_t rel = (int64_t)(BSS_SLACK_OFF + BLOB_ENTRY_SLOT * (uint64_t)slot) -
                ((int64_t)rva + 5);
  out[0] = 0xE9;
  memcpy(out + 1, &rel, sizeof(int32_t));
}

/* ------------------------------------------------------------------ */
/* Stage 2: control block IO                                            */

static int ctl_write(const struct mono_host *h, uint64_t off,
                     const void *buf, size_t len) {
  return wr_mem(h->pid, h->blob_va + CTL_BLOB_OFF + off, buf, len);
}

static int ctl_read(const struct mono_host *h, uint64_t off, void *buf,
                    size_t len) {
  /* dmap-direct only: the mdbg memop returned stale payload-side buffer
   * content for the blob VA (status showed old hexdump text as ctl
   * fields), while the dmap walk reads the 0x8xxxxxxxxx mappings the
   * MonoDomain dump uses correctly. */
  return proc_read_dmap(h->pid, h->blob_va + CTL_BLOB_OFF + off, buf, len);
}

__attribute__((unused)) static int ctl_write_u32(const struct mono_host *h,
                                                 uint64_t off, uint32_t v) {
  return ctl_write(h, off, &v, sizeof(v));
}

__attribute__((unused)) static int ctl_write_i32(const struct mono_host *h,
                                                 uint64_t off, int32_t v) {
  return ctl_write(h, off, &v, sizeof(v));
}

static int ctl_write_u64(const struct mono_host *h, uint64_t off,
                         uint64_t v) {
  return ctl_write(h, off, &v, sizeof(v));
}

/* runtime ctl writes go through ptrace PT_IO with a short attach/stop:
 * the dmap WRITE path is banned after two system crashes that both
 * followed dmap ctl writes (wrong-paddr suspicion -> random physical
 * pages corrupted).  Call with g_hosts_mtx held.
 * v4.6: every failure is LOGGED - the frozen-UI round had all runtime
 * writes failing silently (attach/copyin - unknown which), the status
 * kept showing stale zeros and we were blind. */
static int ctl_write_pt(struct mono_host *h, uint64_t off, const void *buf,
                        size_t len) {
  uint64_t saved = kernel_get_ucred_authid(getpid());
  int rc = -1;
  if (kernel_set_ucred_authid(getpid(), PTRACE_AUTHID) != 0) {
    plog("  ctl_write_pt: elevate failed errno=%d", errno);
    return -1;
  }
  if (pt_attach(h->pid) == 0) {
    errno = 0;
    rc = pt_copyin(h->pid, buf, (intptr_t)(h->blob_va + CTL_BLOB_OFF + off),
                   len);
    if (rc != 0)
      plog("  ctl_write_pt: copyin off=0x%" PRIx64 " failed errno=%d", off,
           errno);
    errno = 0;
    if (pt_detach(h->pid, 0) != 0) /* resume; best effort */
      plog("  ctl_write_pt: detach failed errno=%d", errno);
  } else {
    plog("  ctl_write_pt: attach failed errno=%d (off=0x%" PRIx64 ")", errno,
         off);
  }
  kernel_set_ucred_authid(getpid(), saved);
  return rc;
}

static int ctl_write_u32_pt(struct mono_host *h, uint64_t off, uint32_t v) {
  return ctl_write_pt(h, off, &v, sizeof(v));
}

__attribute__((unused)) static int ctl_write_i32_pt(struct mono_host *h,
                                                    uint64_t off,
                                                    int32_t v) {
  return ctl_write_pt(h, off, &v, sizeof(v));
}

/* ------------------------------------------------------------------ */
/* Stage 2: install / refresh / restore                                 */

/* legacy blob-install helpers (v3/v4 blob placement verification) */
__attribute__((unused)) static bool range_zero(const struct mono_host *h,
                                               uint64_t va, size_t len,
                                               uint64_t *bad_off, int *err) {
  uint8_t buf[512];
  for (size_t done = 0; done < len;) {
    size_t n = len - done;
    if (n > sizeof(buf))
      n = sizeof(buf);
    if (rd_mem(h->pid, (uintptr_t)(va + done), buf, n) != 0) {
      *bad_off = done;
      *err = errno;
      return false;
    }
    for (size_t k = 0; k < n; k++) {
      if (buf[k] != 0) {
        *bad_off = done + k;
        *err = 0;
        return false;
      }
    }
    done += n;
  }
  return true;
}

/* does the target memory already hold our blob image?  (recovers a
 * previous partial install: blob copied, ctl init failed) - legacy */
__attribute__((unused)) static bool range_eq_blob(const struct mono_host *h,
                                                 uint64_t va) {
  uint8_t buf[512];
  for (size_t done = 0; done < g_blob_len;) {
    size_t n = g_blob_len - done;
    if (n > sizeof(buf))
      n = sizeof(buf);
    if (rd_mem(h->pid, (uintptr_t)(va + done), buf, n) != 0)
      return false;
    if (memcmp(buf, g_blob + done, n) != 0)
      return false;
    done += n;
  }
  return true;
}

/* ------------------------------------------------------------------ */
/* Tick hook (slot 7): in-process execution channel                     */
/*                                                                      */
/* The TrophyAccessor getters stay silent after boot, so the worker     */
/* needs its own way to run code inside ShellUI.  A hot mono runtime    */
/* function (mono_domain_get / mono_get_root_domain) is patched with an */
/* E9 into a synthetic stub at blob+0x3940: the stub preserves ALL      */
/* caller-saved GPRs (rax,rcx,rdx,rsi,rdi,r8-r11 - c_worker may clobber */
/* them), calls cabi_worker (blob+0x1C0, id=HK_TICK), re-emits the      */
/* original prologue byte-for-byte and jumps to the resume address.     */
/* The stub is entered via call from mono code: rsp = 8 (mod 16);       */
/* nine pushes realign the inner call to the ABI boundary (0 mod 16).   */

static const char *kTickCandidates[] = {
    "mono_object_new",      /* managed allocations through marshalling */
    "mono_string_to_utf8",  /* string marshalling */
    "mono_gchandle_new",    /* gchandle churn */
    "mono_string_new",
    "mono_thread_current",
    "mono_get_root_domain", /* 7-byte global getter (type B) */
};

/* Prologue shapes we can safely wrap:
 *  A: 55 | 48 {89 E5 | 8B EC} | one of:
 *       48 83 EC imm8 | 48 81 EC imm32          (stack adjust)
 *       50..57                                   (push reg, len 5)
 *       41 50..57                                (push r8-r15, len 6)
 *     - position independent, re-emitted byte-for-byte;
 *  B: 48 8B 05 disp32 | C3   (mov rax,[rip+d]; ret - plain global getter)
 *     - rip-relative: the re-emitted copy gets a disp32 fix so it reads
 *       the same absolute global from inside the stub.
 * The prologue must fully cover the 5-byte E9 patch (len >= 5).
 *
 * `from_stub` = the bytes come from a resident stub (payload rerun).
 * A stub-hosted type-B prologue is followed by the movabs resume sequence
 * (48 B8...), not by C3 - accept it as-is: we wrote the stub ourselves,
 * so b[0..2] == 48 8B 05 identifies our own type-B wrap and the whole
 * stub gets re-synthesized (repair) regardless of what follows. */
static int tick_parse_prologue(const uint8_t *b, size_t avail, size_t *len,
                               int *rip_fix, int from_stub) {
  *rip_fix = 0;
  if (avail < 11)
    return -1;
  if (b[0] == 0x55 && b[1] == 0x48) {
    if (!((b[2] == 0x89 && b[3] == 0xE5) || (b[2] == 0x8B && b[3] == 0xEC)))
      return -1;
    *len = 4;
    if (b[4] == 0x48 && b[5] == 0x83 && b[6] == 0xEC)
      *len = 8;
    else if (b[4] == 0x48 && b[5] == 0x81 && b[6] == 0xEC)
      *len = 11;
    else if (b[4] >= 0x50 && b[4] <= 0x57)
      *len = 5; /* push reg */
    else if (b[4] == 0x41 && b[5] >= 0x50 && b[5] <= 0x57)
      *len = 6; /* push r8-r15 */
    if (*len < 5)
      return -1; /* 4-byte prologue cannot host an E9 patch */
    return 0;
  }
  if (b[0] == 0x48 && b[1] == 0x8B && b[2] == 0x05 &&
      (b[7] == 0xC3 || from_stub)) {
    *len = 7;
    *rip_fix = 1;
    return 0;
  }
  return -1;
}

/* write the synthetic stub for one wrapped function.  plen/rip_fix
 * describe the prologue in `pro`.  `prefixed` = pro came from a resident
 * stub (rerun): a rip-relative disp32 in it is ALREADY adjusted for this
 * stub slot and must be copied verbatim, not fixed again. */
static int tick_make_stub(struct mono_host *h, uint64_t addr, uint8_t *pro,
                          size_t plen, int rip_fix, int prefixed, int slot) {
  const uint64_t blob_va = h->blob_va;
  const uint64_t stub_va = blob_va + TICK_STUB_OFF + TICK_SLOT_LEN * slot;
  const uint64_t cabi_va = blob_va + TICK_CABI_OFF;

  uint8_t stub[64];
  size_t so = 0;
  stub[so++] = 0x50; /* push rax */
  stub[so++] = 0x51; /* push rcx */
  stub[so++] = 0x57; /* push rdi */
  stub[so++] = 0x56; /* push rsi */
  stub[so++] = 0x52; /* push rdx */
  stub[so++] = 0x41; stub[so++] = 0x50; /* push r8 */
  stub[so++] = 0x41; stub[so++] = 0x51; /* push r9 */
  stub[so++] = 0x41; stub[so++] = 0x52; /* push r10 */
  stub[so++] = 0x41; stub[so++] = 0x53; /* push r11 */
  stub[so++] = 0xBE; /* mov esi, HK_TICK */
  stub[so++] = (uint8_t)HK_TICK;
  stub[so++] = 0x00;
  stub[so++] = 0x00;
  stub[so++] = 0x00;
  int64_t crel = (int64_t)cabi_va - (int64_t)(stub_va + so + 5);
  stub[so++] = 0xE8; /* call cabi_worker */
  memcpy(stub + so, &crel, sizeof(int32_t));
  so += 4;
  stub[so++] = 0x41; stub[so++] = 0x5B; /* pop r11 */
  stub[so++] = 0x41; stub[so++] = 0x5A; /* pop r10 */
  stub[so++] = 0x41; stub[so++] = 0x59; /* pop r9 */
  stub[so++] = 0x41; stub[so++] = 0x58; /* pop r8 */
  stub[so++] = 0x5A; /* pop rdx */
  stub[so++] = 0x5E; /* pop rsi */
  stub[so++] = 0x5F; /* pop rdi */
  stub[so++] = 0x59; /* pop rcx */
  stub[so++] = 0x58; /* pop rax */
  size_t pro_off = so; /* == TICK_ORIG_IN_STUB */
  if (rip_fix) {
    /* mov rax,[rip+d] re-hosted inside the stub; for a fresh prologue
     * d_new = d_orig + (addr+plen) - (stub_va+pro_off+plen); a rerun
     * prologue already carries the adjusted disp (prefixed). */
    int32_t d;
    if (prefixed) {
      memcpy(&d, pro + 3, sizeof(d));
    } else {
      int32_t d_orig;
      memcpy(&d_orig, pro + 3, sizeof(d_orig));
      int64_t d_new64 = (int64_t)d_orig + (int64_t)addr -
                        (int64_t)(stub_va + pro_off);
      if ((int64_t)(int32_t)d_new64 != d_new64)
        return -1;
      d = (int32_t)d_new64;
    }
    stub[so++] = 0x48; /* mov rax,[rip+d] */
    stub[so++] = 0x8B;
    stub[so++] = 0x05;
    memcpy(stub + so, &d, sizeof(d));
    so += 4;
    /* so already advanced by plen (7) */
  } else {
    memcpy(stub + so, pro, plen); /* re-emitted original prologue */
    so += plen;
  }
  uint64_t resume = addr + plen;
  stub[so++] = 0x48; /* movabs rax, resume */
  stub[so++] = 0xB8;
  memcpy(stub + so, &resume, sizeof(resume));
  so += 8;
  stub[so++] = 0xFF; /* jmp rax */
  stub[so++] = 0xE0;
  if (so > sizeof(stub) || so > (size_t)TICK_SLOT_LEN)
    return -1;

  errno = 0;
  if (wr_mem(h->pid, stub_va, stub, so) != 0)
    return -1;
  uint8_t rb[64];
  if (rd_mem(h->pid, stub_va, rb, so) != 0 || memcmp(rb, stub, so) != 0)
    return -1;

  /* E9 rel32 -> stub slot (resume must be recorded in ctl BEFORE) */
  int64_t trel = (int64_t)stub_va - (int64_t)(addr + 5);
  uint8_t patch[5];
  patch[0] = 0xE9;
  memcpy(patch + 1, &trel, sizeof(int32_t));
  errno = 0;
  if (kernel_mprotect(h->pid, (intptr_t)(addr & ~0xFFFULL), 0x2000, 7) != 0)
    return -1;
  uint8_t cur[5];
  bool already = (rd_mem(h->pid, addr, cur, sizeof(cur)) == 0 &&
                  memcmp(cur, patch, sizeof(patch)) == 0);
  if (!already) {
    errno = 0;
    if (wr_mem(h->pid, addr, patch, sizeof(patch)) != 0) {
      kernel_mprotect(h->pid, (intptr_t)(addr & ~0xFFFULL), 0x2000, 5);
      return -1;
    }
  }
  int rc = -1;
  if (rd_mem(h->pid, addr, cur, sizeof(cur)) == 0 &&
      memcmp(cur, patch, sizeof(patch)) == 0)
    rc = 0;
  kernel_mprotect(h->pid, (intptr_t)(addr & ~0xFFFULL), 0x2000, 5); /* R|X */
  if (rc == 0) {
    ctl_write_u64(h, CTL_SELF + (uint64_t)HK_TICK * 8, resume);
    h->tick_addr[slot] = addr;
    if (rip_fix) {
      /* tick_orig must hold the ORIGINAL function bytes: convert the
       * stub-adjusted disp32 back to its in-function value */
      int32_t d_used;
      memcpy(&d_used, stub + pro_off + 3, sizeof(d_used));
      int64_t d_orig64 =
          (int64_t)d_used - (int64_t)addr + (int64_t)(stub_va + pro_off);
      uint8_t orig[8] = {0x48, 0x8B, 0x05, 0, 0, 0, 0, 0};
      int32_t d_orig = (int32_t)d_orig64;
      memcpy(orig + 3, &d_orig, sizeof(d_orig));
      memcpy(h->tick_orig[slot], orig, plen);
    } else {
      memcpy(h->tick_orig[slot], pro, plen);
    }
    h->tick_len[slot] = plen;
    h->tick_on[slot] = true;
  }
  return rc;
}

/* legacy v4 tick-stub installer (requires the blob + tick machinery) */
__attribute__((unused)) static void install_tick_locked(struct mono_host *h) {
  const uint64_t blob_va = h->blob_va;
  bool slot_used[TICK_MAX];
  memset(slot_used, 0, sizeof(slot_used));

  struct tick_plan {
    uint64_t addr;
    int slot; /* -1 = fresh (assign in pass 2) */
  } plan[sizeof(kTickCandidates) / sizeof(kTickCandidates[0])];
  size_t nplan = 0;

  /* pass 1: resolve symbols, find resident E9 wraps (payload rerun) and
   * reserve their stub slots so fresh installs cannot collide with them */
  for (size_t c = 0; c < sizeof(kTickCandidates) / sizeof(kTickCandidates[0]);
       c++) {
    const char *sym = kTickCandidates[c];
    errno = 0;
    intptr_t a = kernel_dynlib_dlsym(h->pid, h->h_mono, sym);
    if (a <= 0) {
      plogf("  tick MISS %s (errno=%d)", sym, errno);
      continue;
    }
    plan[nplan].addr = (uint64_t)a;
    plan[nplan].slot = -1;
    nplan++;

    uint8_t pro[16];
    if (rd_mem(h->pid, (uint64_t)a, pro, sizeof(pro)) != 0) {
      plogf("  tick %s: read failed errno=%d", sym, errno);
      continue;
    }
    for (int s = 0; s < TICK_MAX; s++) {
      int64_t trel =
          (int64_t)(blob_va + TICK_STUB_OFF + TICK_SLOT_LEN * s) -
          (int64_t)((uint64_t)a + 5);
      uint8_t p[5];
      p[0] = 0xE9;
      memcpy(p + 1, &trel, sizeof(int32_t));
      if (memcmp(pro, p, sizeof(p)) == 0) {
        plan[nplan - 1].slot = s;
        slot_used[s] = true;
        plogf("  tick %s: resident wrap on slot %d (rerun)", sym, s);
        break;
      }
    }
  }

  /* pass 2: synthesize stubs */
  for (size_t c = 0; c < nplan; c++) {
    uint64_t addr = plan[c].addr;
    const char *sym = kTickCandidates[c];

    uint8_t pro[16];
    bool rerun = false;
    int slot = plan[c].slot;
    if (slot >= 0) {
      rerun = true;
      /* the live bytes are our own E9 - take the prologue from the
       * resident stub image */
      uint8_t rstub[64];
      if (rd_mem(h->pid, blob_va + TICK_STUB_OFF + TICK_SLOT_LEN * slot,
                 rstub, sizeof(rstub)) != 0) {
        plogf("  tick %s: resident stub read failed errno=%d", sym, errno);
        continue;
      }
      memcpy(pro, rstub + TICK_ORIG_IN_STUB, sizeof(pro));
      if (pro[0] != 0x55 && pro[0] != 0x48) {
        plogf("  tick %s: resident stub unreadable (%02x), skip", sym,
              pro[0]);
        continue;
      }
    } else if (rd_mem(h->pid, addr, pro, sizeof(pro)) != 0) {
      plogf("  tick %s: read failed errno=%d", sym, errno);
      continue;
    }

    size_t plen = 0;
    int rip_fix = 0;
    if (tick_parse_prologue(pro, sizeof(pro), &plen, &rip_fix, rerun) != 0) {
      plogf("  tick %s @0x%012" PRIx64 ": prologue not standard "
            "(%02x %02x %02x %02x %02x), skip",
            sym, addr, pro[0], pro[1], pro[2], pro[3], pro[4]);
      continue;
    }

    if (!rerun) {
      slot = -1;
      for (int s = 0; s < TICK_MAX; s++) {
        if (!slot_used[s]) {
          slot = s;
          slot_used[s] = true;
          break;
        }
      }
      if (slot < 0) {
        plog("  tick: no free stub slots (max %d)", TICK_MAX);
        break;
      }
    }

    if (tick_make_stub(h, addr, pro, plen, rip_fix, rerun ? 1 : 0, slot) == 0) {
      h->tick_count++;
      plogf("  tick[%d]: %s @0x%012" PRIx64 " -> blob+0x%04lx (prologue %zu%s, "
            "resume 0x%012" PRIx64 ")%s",
            slot, sym, addr,
            (unsigned long)(TICK_STUB_OFF + TICK_SLOT_LEN * slot), plen,
            rip_fix ? ", rip-fixed" : "", addr + plen, rerun ? " [rerun]" : "");
    } else {
      plogf("  tick %s: stub install failed (errno=%d)", sym, errno);
    }
  }
  if (h->tick_count == 0)
    plog("  tick: no candidate installed (worker has no exec channel)");
}

/* libkernel helpers needed for the inject: the getpid wrapper (whose
 * +0xa is the generic remote-syscall stub, OnionHEN scheme), pthread_create
 * (spawn the worker thread) and usleep for the worker's poll loop (goes
 * into ctl fntab[MF_USLEEP]).  Resolved by symbol name through
 * kernel_dynlib_dlsym like the mono table. */
static bool host_sane(const struct mono_host *h); /* fwd: zombie filter */

/* per-symbol name candidates resolved on the libkernel_sys handle:
 *   [0] getpid  - its wrapper+0xa is the GENERIC remote-syscall stub on
 *                 PS5 (OnionHEN pt_syscall does exactly this); the plain
 *                 "syscall" symbol is NOT exported on FW 11.x (live-proven)
 *   [1] pthread API - BSD pthread_create FIRST: 4 args, attr=NULL safe,
 *                 exactly what the OnionHEN injector resolves (v4.0 used
 *                 scePthreadCreate - the 5-arg variant whose 5th arg
 *                 (name) arrived as register garbage; worker never
 *                 appeared).  scePthreadCreate stays as fallback; the
 *                 stager zeroes r8 for it.
 *   [2] usleep  - plain name (live-proven)
 * Each symbol resolves independently; the second candidate is the literal
 * crypto-mangled/plain alternative in case one name misses. */
static const char *const kLkCands[3][2] = {
    {"getpid", "HoLVWNanBBc"},
    {"pthread_create", "scePthreadCreate"},
    {"usleep", NULL},
};

/* resolve all three helpers on one dynlib handle; verbose logs misses */
static bool lk_resolve_on(pid_t pid, int h, intptr_t out[3], bool verbose) {
  bool ok = true;
  for (int i = 0; i < 3; i++) {
    out[i] = 0;
    for (int c = 0; kLkCands[i][c]; c++) {
      errno = 0;
      intptr_t a = kernel_dynlib_dlsym(pid, h, kLkCands[i][c]);
      if (a > 0) {
        out[i] = a;
        break;
      }
    }
    if (out[i] <= 0) {
      ok = false;
      if (verbose)
        plog("  MISS libkernel %s (hk=%d)", kLkCands[i][0], h);
    }
  }
  return ok;
}

/* NineS-style remote module enumeration: on this FW the dynlib syscalls
 * take a REMOTE pid as their first argument (OnionHEN libonion_proc does
 * exactly this from an outside process). */
#ifndef SYS_dl_get_list
#define SYS_dl_get_list 0x217
#endif
#ifndef SYS_dl_get_info_2
#define SYS_dl_get_info_2 0x2cd
#endif
#ifndef SYS_thr_set_name
#define SYS_thr_set_name 464
#endif

/* layout matches NineS module_info_t / SYS_dl_get_info_2 (OnionHEN
 * util_module_info_t) - the kernel writes the whole struct */
#define LK_MI_NAME_LEN 128
#define LK_MI_MAX_SECTIONS 4
typedef struct {
  uint64_t vaddr;
  uint64_t size;
  uint32_t prot;
} lk_module_section_t;
typedef struct {
  char filename[LK_MI_NAME_LEN];
  uint64_t handle;
  uint8_t unknown0[32];
  uint64_t init;
  uint64_t fini;
  uint64_t eh_frame_hdr;
  uint64_t eh_frame_hdr_sz;
  uint64_t eh_frame;
  uint64_t eh_frame_sz;
  lk_module_section_t sections[LK_MI_MAX_SECTIONS];
  uint8_t unknown7[1176];
  uint8_t fingerprint[20];
  uint32_t unknown8;
  char libname[LK_MI_NAME_LEN];
  uint32_t unknown9;
  char sandboxed_path[1024];
  uint64_t sdk_version;
} lk_module_info_t;

/* try to find libkernel in the target and resolve the three helpers;
 * returns the handle or 0.
 *
 * 1. exact lookup by module name - "libkernel_sys.sprx" is the name
 *    OnionHEN resolves on ShellUI (get_module_handle).
 * 2. enumerate the target's module list (NineS scheme), pick every
 *    "libkernel*" module and try a by-name dlsym on each (the same
 *    hashing mechanism that resolved the plain mono names).  The first
 *    install attempt dumps the whole module list into the log.
 * NB: dl_get_list may return non-zero on SUCCESS - only num_handles
 *     tells the truth (OnionHEN ignores the return value entirely). */
static int find_libkernel_syms(pid_t pid, intptr_t out[3]) {
  static bool modules_dumped = false;
  static uint64_t hbuf[512];
  static const char *const lnames[] = {"libkernel_sys.sprx", "libkernel.sprx",
                                       "libkernel_web.sprx"};
  intptr_t tmp[3];
  size_t num = 0;

  for (size_t i = 0; i < sizeof(lnames) / sizeof(lnames[0]); i++) {
    uint32_t h = 0;
    if (kernel_dynlib_handle(pid, lnames[i], &h) == 0 && h != 0) {
      if (lk_resolve_on(pid, (int)h, tmp, true)) {
        memcpy(out, tmp, sizeof(tmp));
        plog("  libkernel handle=0x%x (%s, by module name)", h, lnames[i]);
        return (int)h;
      }
      plog("  module %s found (hk=0x%x) but dlsym missed", lnames[i], h);
    }
  }

  errno = 0;
  syscall(SYS_dl_get_list, pid, NULL, 0, &num);
  if (num == 0) {
    plog("  dl_get_list(pid=%d) gave 0 handles (errno=%d)", pid, errno);
    return 0;
  }
  if (num > sizeof(hbuf) / sizeof(hbuf[0]))
    num = sizeof(hbuf) / sizeof(hbuf[0]);
  errno = 0;
  syscall(SYS_dl_get_list, pid, hbuf, num, &num);
  if (num == 0) {
    plog("  dl_get_list(fill) gave 0 handles (errno=%d)", errno);
    return 0;
  }
  plog("  target modules: %zu", num);

  for (size_t i = 0; i < num; i++) {
    lk_module_info_t mi;
    memset(&mi, 0, sizeof(mi));
    if (syscall(SYS_dl_get_info_2, pid, 1, hbuf[i], &mi) != 0)
      continue;
    bool lk = (strncmp(mi.filename, "libkernel", 9) == 0);
    if (!modules_dumped || lk)
      plogf("  mod[%3zu] hk=0x%04llx %s%s", i, (unsigned long long)mi.handle,
            mi.filename, lk ? "  <== candidate" : "");
    if (!lk)
      continue;
    if (lk_resolve_on(pid, (int)mi.handle, tmp, true)) {
      memcpy(out, tmp, sizeof(tmp));
      plog("  libkernel handle=0x%llx (%s)",
           (unsigned long long)mi.handle, mi.filename);
      modules_dumped = true;
      return (int)mi.handle;
    }
  }
  modules_dumped = true;
  return 0;
}

/* OnionHEN-scheme install: ptrace-attach the host, mmap a fresh RWX
 * buffer, copy the worker blob in, spawn worker_thread_main via a
 * pthread_create stager and detach.  No .text patches, no tick stubs, no
 * blob in the TrophyAccessor padding - the only cross-process writes land
 * in memory this call itself mapped. */
/* legacy ptrace-inject install (v4) - kept for reference; the v5-b
 * try_installs path uses install_cachefake instead */
__attribute__((unused)) static void install_worker(struct mono_host *h) {
  plog("install pid=%d: ptrace-inject mode (no .text patches)", h->pid);

  /* 0. zombie pre-filter (PT_ATTACH would fail on a reaped pid anyway;
   *    this keeps the log readable and skips the whole window early) */
  if (!host_sane(h)) {
    h->istate = INS_FAILED;
    snprintf(h->note, sizeof(h->note), "host not sane (zombie/stale)");
    plog("  host not sane (mdbg!=dmap read) - skip");
    return;
  }

  /* 1. legacy blob in the TrophyAccessor padding (previous build's
   *    install): warn - its E9/tick hooks stay until the OLD payload is
   *    /restore'd or the console reboots */
  uint64_t legacy = 0;
  if (rd_u64(h->pid, h->map_ta + BSS_SLACK_OFF + LEGACY_CTL_BLOB_OFF + CTL_MAGIC,
             &legacy) == 0 &&
      legacy == WORKER_MAGIC)
    plog("  WARNING: legacy blob resident in TA padding (old build) - run "
         "the old payload /restore first, or expect a double worker");

  /* 2. libkernel helpers (syscall stub / pthread_create / usleep) */
  intptr_t lks[3];
  int hk = find_libkernel_syms(h->pid, lks);
  if (!hk) {
    h->istate = INS_FAILED;
    snprintf(h->note, sizeof(h->note), "libkernel syms not found");
    plog("  FAILED: syscall/pthread_create/usleep unresolved");
    return;
  }
  plogf("  libkernel hk=0x%x getpid=0x%012" PRIx64 " pthread_create=0x%012" PRIx64
        " usleep=0x%012" PRIx64,
        hk, (uint64_t)lks[0], (uint64_t)lks[1], (uint64_t)lks[2]);

  /* 2b. mono fntab + ctl patch BEFORE the attach: kernel_dynlib_dlsym is a
   *     kernel-memory helper - it does NOT need the target stopped (the
   *     /rescan scan resolves the same table on a live process).  OnionHEN
   *     lesson (injector.c:256): "We can't stuck sceshellui for too long or
   *     the system will kill it's process" - every dlsym inside the freeze
   *     window stretched it pointlessly.  The ctl block is patched directly
   *     INSIDE our own blob image (zeroed at load time): the single PT_IO
   *     copyin below then carries everything, the dmap WRITE path stays
   *     completely unused. */
  int miss = 0;
  uint64_t fntab[MF_COUNT];
  for (int i = 0; i < MF_COUNT; i++) {
    if (!kMonoFns[i]) { /* slot 15 = usleep, resolved from libkernel */
      fntab[i] = (uint64_t)lks[2];
      if (!lks[2]) {
        miss++;
        plog("  MISS usleep (libkernel) - thread poll loop needs it");
      }
      continue;
    }
    errno = 0;
    intptr_t a = kernel_dynlib_dlsym(h->pid, h->h_mono, kMonoFns[i]);
    fntab[i] = (a > 0) ? (uint64_t)a : 0;
    if (a <= 0) {
      miss++;
      plogf("  MISS %s (errno=%d)", kMonoFns[i], errno);
    }
  }
  if (miss)
    plog("  %d/%d fns missing (degraded reader)", miss, MF_COUNT);
  {
    uint8_t *ctl = g_blob + CTL_BLOB_OFF; /* zeroed at load time */
    uint64_t v64;
    uint32_t v32;
    v64 = WORKER_MAGIC;
    memcpy(ctl + CTL_MAGIC, &v64, sizeof(v64));
    v32 = WORKER_VERSION;
    memcpy(ctl + CTL_VERSION, &v32, sizeof(v32));
    v32 = (uint32_t)MF_COUNT;
    memcpy(ctl + CTL_FN_COUNT, &v32, sizeof(v32));
    memcpy(ctl + CTL_FNTAB, fntab, sizeof(fntab));
    v32 = (uint32_t)WORKER_LOG_LEN;
    memcpy(ctl + CTL_LOG_LEN, &v32, sizeof(v32));
    /* fake/persist/dump words stay 0 (thread mode does not use them) */
    v32 = THR_CMD_NONE;
    memcpy(ctl + CTL_THR_CMD, &v32, sizeof(v32));
    memcpy(ctl + CTL_THR_DONE, &v32, sizeof(v32));
    memcpy(ctl + CTL_FLAGS2, &v32, sizeof(v32));
    v64 = h->map_ta;
    memcpy(ctl + CTL_MAPTA, &v64, sizeof(v64));
    v64 = h->map_mono;
    memcpy(ctl + CTL_MAPMONO, &v64, sizeof(v64));
  }
  plog("  ctl patched into blob image (fntab %d/%d, thread idle)",
       MF_COUNT - miss, MF_COUNT);

  /* 3. elevate to PTRACE_AUTHID for the whole inject window */
  uint64_t saved_authid = kernel_get_ucred_authid(getpid());
  if (kernel_set_ucred_authid(getpid(), PTRACE_AUTHID) != 0) {
    h->istate = INS_FAILED;
    snprintf(h->note, sizeof(h->note), "authid swap failed");
    plog("  FAILED: authid swap errno=%d", errno);
    return;
  }

  /* 4. attach (stops the target; also the liveness proof) */
  if (pt_attach(h->pid) != 0) {
    int e = errno;
    kernel_set_ucred_authid(getpid(), saved_authid);
    h->istate = INS_FAILED;
    snprintf(h->note, sizeof(h->note), "ptrace attach failed");
    plog("  FAILED: ptrace attach errno=%d", e);
    return;
  }
  plog("  attached (ShellUI stopped)");

  const char *err = NULL;
  uint64_t map_len = ((BLOB_FOOTPRINT + 0xFFFULL) & ~0xFFFULL) + 0x1000;
  uint64_t blob_va = 0;
  int e = 0;

  /* 5. remote mmap RW: blob footprint + one page for stager+pthread_t.
   *    RW only, like the OnionHEN bootstrap (injector.c:169): v4.3 proved
   *    a plain mmap PROT_EXEC is accepted but the X does NOT take effect
   *    on FW 11.20 - the stager died EIO.  Exec comes from kernel_mprotect
   *    in step 8 - the exact call OnionHEN itself uses for the executable
   *    bootstrap (injector.c:182) and X-elf-segments (elfldr.c:298).
   *    HINT in the normal mapping range; without MAP_FIXED addr is only
   *    a hint. */
  errno = 0;
  intptr_t mi = pt_mmap(h->pid, (intptr_t)0x00000810000000ULL, map_len,
                        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1,
                        0, lks[0] + 0xa);
  if (mi <= 0 || mi == (intptr_t)-1) {
    err = "remote mmap failed";
    e = errno;
    goto out_err;
  }
  blob_va = (uint64_t)mi;
  h->blob_va = blob_va; /* ctl_write/tail use the field - set EARLY */
  plogf("  mmap RW blob=0x%012" PRIx64 " len=0x%" PRIx64, blob_va, map_len);

  /* 6. fntab + ctl were resolved and patched BEFORE the attach (see 2b):
   *    the copyin below carries the ready-to-run blob - the freeze window
   *    holds only mmap/copyin/mprotect/stager. */
  plogf("  ctl pre-patched (fntab %d/%d, thread idle)", MF_COUNT - miss,
        MF_COUNT);

  /* 7. copy the worker blob in via PT_IO (target stopped) and verify,
   *    ctl magic included */
  errno = 0;
  if (pt_copyin(h->pid, g_blob, (intptr_t)blob_va, g_blob_len) != 0) {
    err = "blob PT_IO copyin failed";
    e = errno;
    goto out_err;
  }
  {
    uint8_t rb[32], cv[16];
    uint64_t magic_v = WORKER_MAGIC;
    if (pt_copyout(h->pid, (intptr_t)blob_va, rb, sizeof(rb)) != 0 ||
        memcmp(rb, g_blob, sizeof(rb)) != 0) {
      err = "blob verify failed";
      e = errno;
      goto out_err;
    }
    if (pt_copyout(h->pid, (intptr_t)(blob_va + CTL_BLOB_OFF), cv,
                   sizeof(cv)) != 0 ||
        memcmp(cv, &magic_v, sizeof(magic_v)) != 0) {
      err = "ctl magic verify failed (PT_IO)";
      e = errno;
      goto out_err;
    }
  }
  plogf("  blob copied+verified (%zu bytes via PT_IO, ctl magic OK)",
        g_blob_len);

  /* 8. exec over the whole mapping - the SAME call OnionHEN uses for the
   *    executable bootstrap (injector.c:182) and X-elf-segments
   *    (elfldr.c:298).  v4.3 lesson: a plain mmap PROT_EXEC is accepted
   *    but the X does NOT take effect on FW 11.20 (stager died EIO).
   *    v4.7: pt_msync DROPPED - the freeze rounds started exactly when it
   *    was added (v4.5), OnionHEN's ShellUI path (create_remote_thread)
   *    does NOT msync, and v4.2 ran the stager fine without it. */
  errno = 0;
  if (kernel_mprotect(h->pid, (intptr_t)blob_va, map_len, 7) != 0) {
    err = "kernel mprotect RWX failed";
    e = errno;
    goto out_err;
  }

  /* 9. spawn the worker thread the OnionHEN create_remote_thread way
   *    (injector.c:313 - the path whose comment warns about not freezing
   *    sceshellui): pthread_create is called DIRECTLY via pt_call and
   *    single-stepped to its own ret - NO stager, NO int3, NO extra
   *    SIGTRAP events (the v4.5/v4.6 stager flow froze the whole process
   *    after the detach: thread created, never ran). */
  uint64_t stage_va = blob_va + ((BLOB_FOOTPRINT + 0xFFFULL) & ~0xFFFULL);
  uint64_t entry_va = blob_va + THREAD_ENTRY_OFF;
  uint64_t scratch_va = stage_va + 0x80; /* pthread_t lands here */
  errno = 0;
  long pc_ret = pt_call(h->pid, (intptr_t)lks[1], scratch_va, 0, entry_va, 0,
                        0, 0);
#if 0 /* v4.7: stager removed - OnionHEN create_remote_thread path */
  uint8_t stage[64];
  size_t so = 0;
  stage[so++] = 0x55;                       /* push rbp                  */
  stage[so++] = 0x48, stage[so++] = 0x89, stage[so++] = 0xE5; /* mov rbp,rsp */
  stage[so++] = 0x48, stage[so++] = 0xBF;   /* movabs rdi, scratch       */
  memcpy(stage + so, &scratch_va, 8), so += 8; /* (&tid in OUR page, not
                                             * the interrupted stack)   */
  stage[so++] = 0x31, stage[so++] = 0xF6;   /* xor esi,esi (attr=NULL)   */
  stage[so++] = 0x48, stage[so++] = 0xB8;   /* movabs rdx, entry         */
  memcpy(stage + so, &entry_va, 8), so += 8;
  stage[so++] = 0x31, stage[so++] = 0xC9;   /* xor ecx,ecx (arg=NULL)    */
  stage[so++] = 0x45, stage[so++] = 0x31,
      stage[so++] = 0xC0;                   /* xor r8d,r8d (name=NULL)   */
  stage[so++] = 0x4D, stage[so++] = 0x31,
      stage[so++] = 0xC9;                   /* xor r9,r9 (arg5=NULL)     */
  stage[so++] = 0x48, stage[so++] = 0xB8;   /* movabs rax, pthread_create*/
  memcpy(stage + so, &lks[1], 8), so += 8;
  stage[so++] = 0xFF, stage[so++] = 0xD0;   /* call rax                  */
  stage[so++] = 0x48, stage[so++] = 0xB9;   /* movabs rcx, scratch+8     */
  {
    uint64_t rv = scratch_va + 8;
    memcpy(stage + so, &rv, 8), so += 8;
  }
  stage[so++] = 0x89, stage[so++] = 0x01;   /* mov [rcx], eax (retval)   */
  stage[so++] = 0x31, stage[so++] = 0xC0;   /* xor eax,eax               */
  stage[so++] = 0xC9;                       /* leave                     */
  stage[so++] = 0xCC;                       /* int3 (sync point)         */
  /* rip AFTER the int3 executes - the ONLY valid sync-point signature
   * (a pthread_create inside the traced process births an LWP whose
   * SIGTRAP stop is indistinguishable from the int3 by signal alone) */
#endif /* v4.7 stager removed */

  {
    uint64_t tid = 0;
    errno = 0;
    if (pt_copyout(h->pid, (intptr_t)scratch_va, &tid, sizeof(tid)) != 0) {
      err = "tid copyout failed";
      e = errno;
      goto out_err;
    }
    if (pc_ret == -1) {
      err = "pt_call pthread_create failed";
      e = errno;
      goto out_err;
    }
    plogf("  pthread_create retval=%ld tid=0x%012" PRIx64 " (%s)", pc_ret,
          tid, (pc_ret == 0 && tid != 0) ? "thread created" : "NOT CREATED");
  }

  /* 10. detach + restore authid */
  errno = 0;
  if (pt_detach(h->pid, 0) != 0)
    plog("  WARNING: pt_detach failed errno=%d", errno);
  kernel_set_ucred_authid(getpid(), saved_authid);
  plog("  detached; authid restored");

  /* 11. read-path probe: the SAME 16 ctl bytes through BOTH channels.
   *     Decides whether the dmap walk and the mdbg memop tell the truth
   *     for the blob VA (reads are safe; the garbage /status fields came
   *     exactly from this ambiguity).  Want: WORKER_MAGIC LE on both. */
  {
    uint8_t pd[16], pm[16];
    uint64_t magic_v = WORKER_MAGIC;
    const uint8_t *mw = (const uint8_t *)&magic_v;
    /* 2026-11-15: the mdbg leg is gated by a PTE check - a foreign mdbg
     * read memop is proxied by the kernel into a thread of the target
     * process, so an unmapped VA must never reach it (ShellUI "proxied
     * exception" crash verdict). */
    uint64_t pa1 = 0, plen1 = 0;
    int pte1 = proc_getpaddr(h->pid, h->blob_va + CTL_BLOB_OFF, &pa1, &plen1);
    errno = 0;
    int dm = proc_read_dmap(h->pid, h->blob_va + CTL_BLOB_OFF, pd, 16);
    int mb = (pte1 == 0 && plen1 >= 16)
                 ? proc_read_mdbg(h->pid, h->blob_va + CTL_BLOB_OFF, pm, 16)
                 : -1;
    plogf("  probe dmap rc=%d %02x %02x %02x %02x %02x %02x %02x %02x | "
          "mdbg rc=%d %02x %02x %02x %02x %02x %02x %02x %02x | want "
          "%02x %02x %02x %02x %02x %02x %02x %02x",
          dm, pd[0], pd[1], pd[2], pd[3], pd[4], pd[5], pd[6], pd[7], mb,
          pm[0], pm[1], pm[2], pm[3], pm[4], pm[5], pm[6], pm[7], mw[0],
          mw[1], mw[2], mw[3], mw[4], mw[5], mw[6], mw[7]);
  }

  /* 12. liveness check: the worker logs "W thr start" immediately.
   *     dmap-direct reads - mdbg lies for the blob VA. */
  sleep(2);
  {
    uint64_t lpos = 0;
    uint32_t tdone = 0;
    proc_read_dmap(h->pid, h->blob_va + CTL_BLOB_OFF + CTL_LOG_POS, &lpos,
                   sizeof(lpos));
    proc_read_dmap(h->pid, h->blob_va + CTL_BLOB_OFF + CTL_THR_DONE, &tdone,
                   sizeof(tdone));
    if (lpos > 0)
      plogf("  worker log moving (log_pos=%" PRIu64 ", thr_done=%u) - alive",
            lpos, (unsigned)tdone);
    else
      plog("  WARNING: worker log empty after 2s (see tail for errors)");
  }

  h->hooked = true;
  h->istate = INS_INSTALLED;
  snprintf(h->note, sizeof(h->note), "worker thread injected (ptrace)");
  plog("  DONE: injected (no .text patches; worker thread live)");
  return;

out_err:
  e = e ? e : errno;
  errno = 0;
  pt_detach(h->pid, 0); /* best effort - the stop may already be gone */
  kernel_set_ucred_authid(getpid(), saved_authid);
  h->istate = INS_FAILED;
  snprintf(h->note, sizeof(h->note), "%s", err ? err : "inject failed");
  plog("  FAILED: %s (errno=%d)", err ? err : "?", e);
}

/* ------------------------------------------------------------------ */
/* merge-fix: GetUserRecordLocalQuery.Execute (0x346C0)                 */
/*                                                                      */
/* The function allocates a FRESH UserRecord (r12) and merges ONLY the  */
/* four counters of the T1+T2 sub-records; Level/Progress/Tier stay 0   */
/* forever, so a local account never shows a level.  Fix WITHOUT        */
/* touching the getters: redirect the LAST counter store of the T2      */
/* pass (0x34873, mov [r12+24h],eax - exactly 5 bytes, sole xref is     */
/* the fallthrough) into a cave in the module's RW PT_LOAD linker       */
/* padding (zero-filled at load, nothing lives there).  The cave        */
/* re-emits the displaced store and then, for every fake slot, loads    */
/* the payload-maintained value from the fake block (MERGE_BLOCK_OFF)   */
/* and stores it into the merged record:                                */
/*   lvl/prog/tier: fake!=0 -> fake, else copy [r15+field] (T2 real);   */
/*   counts:        fake!=0 -> overwrite the T1+T2 sum, else copy the   */
/*                  T2 sub-record's own counter (v2 - the "leave the    */
/*                  sum" arm summed the T1 record's REF fields whenever */
/*                  a fresh T1 stub had not been zeroed yet: sv=ptr_lo, */
/*                  br=ptr_hi=8, pt/gd=0 - the garbage the UI showed).  */
/*   accountId:     slot 7 (block pad) != 0 -> store the qword pointer  */
/*                  at MERGE_ACC_PTR_OFF into r12+0x10 - a LIVE cache-  */
/*                  key MonoString refreshed every tick (variant B: the */
/*                  R23 payload-built fake string crashed SceShellUI).  */
/*                  The PSN parser fills AccountId, the local merges    */
/*                  never do, and the trophy app/profile render the     */
/*                  level as "-" for a NULL accountId (R23).            */
/* r15 = the T2 sub-record - live only on the success path: the         */
/* bool-check jz enters at 0x34878 and BYPASSES the seam, so a failed   */
/* query never copies garbage.  Enforcement happens INSIDE Execute on   */
/* every query - the live cache churn/rebuild race (UI reads fresh      */
/* objects before the ticker rewrites them) cannot drop the fake.       */

/* 5 displaced + 3x19 lpt + 4x19 counts (v2: fake-or-copy-T2, see
 * fake_offsets.h) + 22 acc (slot 7) + 5 jmp = 165 */
#define MF_CAVE_LEN 165
#define MF_BLOCK_LEN 32
_Static_assert(MF_CAVE_LEN == MERGE_CAVE_LEN, "cave size drift");
_Static_assert(MF_BLOCK_LEN == MERGE_BLOCK_LEN, "block size drift");
/* cave #2: 1 push + 6 displaced + 10 klass teach + 3x14 (fake-or-leave)
 * + 20 acc + 1 pop + 5 jmp = 85 */
_Static_assert(UR1_CAVE_LEN == 85, "cave2 size drift");

/* emit mov eax,[rip+disp32] reading the fake block field (6 bytes);
 * insn_va is the ADDRESS OF THIS INSTRUCTION (rip after it = insn_va+6) */
static size_t mf_emit_fake_load(uint8_t *c, uint64_t insn_va,
                                uint64_t field_va) {
  int32_t rel = (int32_t)(field_va - (insn_va + 6));
  c[0] = 0x8b;
  c[1] = 0x05;
  memcpy(c + 2, &rel, 4);
  return 6;
}

/* lvl/prog/tier: fake!=0 -> fake, else copy the T2 field */
static size_t mf_emit_lpt(uint8_t *c, size_t o, uint64_t cave_va,
                          uint64_t blk_va, uint64_t blk_off, uint8_t src_disp,
                          uint8_t dst_disp) {
  o += mf_emit_fake_load(c + o, cave_va + o, blk_va + blk_off);
  c[o++] = 0x85; c[o++] = 0xc0; /* test eax,eax */
  c[o++] = 0x75; c[o++] = 0x04; /* jne .store (skip the 4-byte copy) */
  c[o++] = 0x41; c[o++] = 0x8b; c[o++] = 0x47; c[o++] = src_disp;
  /* .store: mov [r12+dst_disp],eax */
  c[o++] = 0x41; c[o++] = 0x89; c[o++] = 0x44; c[o++] = 0x24; c[o++] = dst_disp;
  return o;
}

/* counts (v2): fake!=0 -> overwrite the summed field with the fake;
 * else copy the LIVE T2 sub-record's own counter (r15) over the sum.
 * The old "leave the sum" arm summed the T1 record's REF fields as
 * counters whenever the ticker had not zeroed a fresh T1 stub yet -
 * sv = string-pointer low dword, br = its high dword (8), pt/gd = 0. */
static size_t mf_emit_cnt(uint8_t *c, size_t o, uint64_t cave_va,
                          uint64_t blk_va, uint64_t blk_off, uint8_t disp) {
  return mf_emit_lpt(c, o, cave_va, blk_va, blk_off, disp, disp);
}

/* slot 7 (MF_BLK_ACC) != 0 -> store the qword MonoString pointer read
 * from MERGE_ACC_PTR_OFF (a LIVE cache-key string, refreshed every tick
 * by the ticker) into the merged record +0x10.  rax is saved/restored,
 * so the emitter is transparent to the surrounding AOT code; 22 bytes.
 * The flag check comes FIRST, the ptr load sits BEHIND it: the slot is
 * 0 until the ticker's first successful refresh, and an unchecked
 * `mov rax,[0]` crashed SceShellUI on the first post-install query
 * (R25 - the v5-b4 "baseline" crash).  base_va is the ABSOLUTE VA of
 * this emitter (cave_va + current offset) - same rule as
 * mf_emit_fake_load (the R22 rip-relative lesson). */
static size_t mf_emit_acc(uint8_t *c, uint64_t base_va, uint64_t blk_va) {
  size_t o = 0;
  c[o++] = 0x50; /* push rax */
  size_t s_cmp = o;
  c[o++] = 0x83; c[o++] = 0x3d; /* cmp dword [rip+d32], 0 */
  int32_t rel_acc = (int32_t)((blk_va + MF_BLK_ACC) - (base_va + s_cmp + 7));
  memcpy(c + o, &rel_acc, 4); o += 4;
  c[o++] = 0x00;                /* imm8 0 */
  c[o++] = 0x74; c[o++] = 0x0b; /* je .skip (over the load + store) */
  size_t s_ld = o;
  c[o++] = 0x48; c[o++] = 0x8b; c[o++] = 0x05; /* mov rax,[rip+d32] */
  int32_t rel_str = (int32_t)((blk_va + (MERGE_ACC_PTR_OFF - MERGE_BLOCK_OFF)) -
                              (base_va + s_ld + 7));
  memcpy(c + o, &rel_str, 4); o += 4;
  c[o++] = 0x49; c[o++] = 0x89; c[o++] = 0x41; c[o++] = 0x10; /* mov [r12+10h],rax */
  c[o++] = 0x58;                /* .skip: pop rax */
  return o;
}

/* reference copies of the cave bodies for wd_bytes_locked.  The emitted
 * bytes are host-INDEPENDENT (every rel/disp is module-relative, the
 * mapbase cancels out), so one reference per cave arms every host:
 * the watchdog byte-compares the live cave against these and restores
 * verbatim when the page was rebuilt under it. */
static uint8_t g_mf_cave_ref[MF_CAVE_LEN];
static bool g_mf_cave_ref_ok;
static uint8_t g_mf2_cave_ref[UR1_CAVE_LEN];
static bool g_mf2_cave_ref_ok;

/* RX-tail write policy (2026-11-22): every exec area we write must read
 * back all-zero (fresh module mapping - the .text tail is linker
 * padding) or already match our own bytes (engine re-arm on a live
 * host).  Anything else means the module layout differs from the build
 * this engine was compiled for - never write (the thunk/seam signature
 * checks do not cover the tail bytes). */
static bool rx_area_ok(struct mono_host *h, uint64_t va, const uint8_t *want,
                       size_t n, const char *tag) {
  uint8_t rb[512];
  if (n == 0 || n > sizeof(rb) ||
      proc_read_dmap(h->pid, (uintptr_t)va, rb, n) != 0)
    return false;
  if (memcmp(rb, want, n) == 0)
    return true; /* already ours */
  for (size_t i = 0; i < n; i++) {
    if (rb[i] != 0) {
      plogf("%s pid=%d: RX area @0x%012" PRIx64 " NOT zero/ours (byte %zu) - "
            "abort",
            tag, h->pid, va, i);
      return false;
    }
  }
  return true; /* all-zero */
}

/* build the cave; ret_va is the instruction after the seam (0x34878) */
static void mf_build_cave(uint8_t *c, uint64_t cave_va, uint64_t blk_va,
                          uint64_t ret_va) {
  size_t o = 0;
  /* displaced store: mov [r12+24h],eax */
  c[o++] = 0x41; c[o++] = 0x89; c[o++] = 0x44; c[o++] = 0x24; c[o++] = 0x24;
  o = mf_emit_lpt(c, o, cave_va, blk_va, MF_BLK_LVL, 0x28, 0x28);
  o = mf_emit_lpt(c, o, cave_va, blk_va, MF_BLK_PROG, 0x2c, 0x2c);
  o = mf_emit_lpt(c, o, cave_va, blk_va, MF_BLK_TIER, 0x30, 0x30);
  o = mf_emit_cnt(c, o, cave_va, blk_va, MF_BLK_PT, 0x18);
  o = mf_emit_cnt(c, o, cave_va, blk_va, MF_BLK_GD, 0x1c);
  o = mf_emit_cnt(c, o, cave_va, blk_va, MF_BLK_SV, 0x20);
  o = mf_emit_cnt(c, o, cave_va, blk_va, MF_BLK_BR, 0x24);
  o += mf_emit_acc(c + o, cave_va + o, blk_va);
  int32_t rel = (int32_t)(ret_va - (cave_va + o + 5));
  c[o++] = 0xe9; /* jmp ret_va */
  memcpy(c + o, &rel, 4);
  o += 4;
  if (o != MF_CAVE_LEN)
    plogf("mf: INTERNAL cave size %zu != %d", o, MF_CAVE_LEN);
}

static bool mf_install(struct mono_host *h) {
  if (h->mf_ok)
    return true; /* already armed (re-arm of the same host) */
  uint64_t seam = h->map_ta + RVA_UR_LOCALQ_LASTSTORE;
  uint64_t cave = h->map_ta + MF_CAVE_CODE_OFF;
  uint64_t blk = h->map_ta + MERGE_BLOCK_OFF;
  static const uint8_t want[5] = {0x41, 0x89, 0x44, 0x24, 0x24};
  uint8_t orig[5];
  if (proc_read_dmap(h->pid, (uintptr_t)seam, orig, sizeof(orig)) != 0) {
    plogf("mf pid=%d: seam @0x%012" PRIx64 " unreadable", h->pid, seam);
    return false;
  }
  /* build the cave image first - the bytes are host-independent
   * (module-relative), so the RX area check below can recognize our own
   * leftover from a previous engine run */
  uint8_t c[MF_CAVE_LEN];
  mf_build_cave(c, cave, blk, seam + 5);
  /* stash the reference for wd_bytes_locked */
  memcpy(g_mf_cave_ref, c, sizeof(c));
  g_mf_cave_ref_ok = true;
  bool adopt = false;
  if (memcmp(orig, want, sizeof(want)) != 0) {
    /* not the stock store - is it OUR OWN previous E9 (the payload was
     * redeployed without /quit, so the old patch is still live in the
     * host)?  Then adopt it: drop the old patch and re-arm at the RX
     * tail.  A legacy pre-RX-tail run left an E9 into the retired RW
     * page (MERGE_CAVE_OFF) - adopt that too. */
    if (orig[0] == 0xe9) {
      int32_t rel;
      memcpy(&rel, orig + 1, 4);
      uint64_t tgt = (uint64_t)((int64_t)seam + 5 + rel);
      if (tgt == cave || tgt == h->map_ta + MERGE_CAVE_OFF)
        adopt = true;
    }
    if (!adopt) {
      plogf("mf pid=%d: seam @0x%012" PRIx64 " unexpected bytes", h->pid,
            seam);
      return false;
    }
    plogf("mf pid=%d: adopting seam left by a previous payload run", h->pid);
    memcpy(orig, want, sizeof(orig)); /* the true original is known */
    /* stop new cave entries while the seam is re-armed; in-flight
     * threads inside the retired RW-page cave still read the block
     * (zeroed below = fake off) and return through 0x34878 */
    if (proc_write_dmap(h->pid, (uintptr_t)seam, orig, sizeof(orig)) != 0) {
      plogf("mf pid=%d: adopt seam restore failed", h->pid);
      return false;
    }
  }
  /* the fake DATA block lives in RW linker padding - on a fresh install
   * it MUST read back as zero; on adopt it holds our own previous fake
   * values (kept - the zero write below re-inits it) */
  if (!adopt) {
    uint8_t bchk[MF_BLOCK_LEN];
    if (proc_read_dmap(h->pid, (uintptr_t)blk, bchk, sizeof(bchk)) != 0) {
      plogf("mf pid=%d: block @0x%012" PRIx64 " unreadable", h->pid, blk);
      return false;
    }
    for (size_t i = 0; i < sizeof(bchk); i++) {
      if (bchk[i] != 0) {
        plogf("mf pid=%d: block @0x%012" PRIx64 " NOT zero (byte %zu) - abort",
              h->pid, blk, i);
        return false;
      }
    }
  }
  /* the cave CODE area is in the .text RX tail - never write over
   * foreign bytes (layout mismatch guard) */
  if (!rx_area_ok(h, cave, c, sizeof(c), "mf"))
    return false;
  /* 2026-11-22: no kernel_mprotect anymore - the .text mapping is
   * already executable (entry prot R|X survives mapping rebuilds, the
   * old RW-page X lived only in the leaf PTE and was lost on every
   * rebuild).  Log the arm-time baseline so any future lost-X on the RX
   * page is provable. */
  {
    uint64_t pa, plen, pte;
    if (proc_getpte(h->pid, (uintptr_t)(cave & ~(uintptr_t)0xfff), &pa, &plen,
                    &pte) == 0)
      plogf("mf pid=%d: RX leaf pte=%016" PRIx64 " NX=%d RW=%d PS=%d", h->pid,
            pte, (int)((pte & PROC_PG_NX) != 0),
            (int)((pte & PROC_PG_RW) != 0), (int)((pte & PROC_PG_PS) != 0));
    else
      plogf("mf pid=%d: RX leaf pte probe failed (page not resident)", h->pid);
  }
  /* 7 slot dwords + acc pad + the qword acc ptr slot: the cave must
   * never see a stale/garbage pointer there (R25) */
  static const int32_t zero_block[CF_SLOTS + 3] = {0};
  if (proc_write_dmap(h->pid, (uintptr_t)blk, zero_block,
                      sizeof(zero_block)) != 0) {
    plogf("mf pid=%d: block zero write failed", h->pid);
    return false;
  }
  if (proc_write_dmap(h->pid, (uintptr_t)cave, c, sizeof(c)) != 0) {
    plogf("mf pid=%d: cave write failed", h->pid);
    return false;
  }
  uint8_t rb[MF_CAVE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)cave, rb, sizeof(rb)) != 0 ||
      memcmp(rb, c, sizeof(c)) != 0) {
    plogf("mf pid=%d: cave verify failed", h->pid);
    return false;
  }
  uint8_t jmp[5];
  int32_t rel = (int32_t)(cave - (seam + 5));
  jmp[0] = 0xe9;
  memcpy(jmp + 1, &rel, 4);
  if (proc_write_dmap(h->pid, (uintptr_t)seam, jmp, sizeof(jmp)) != 0) {
    plogf("mf pid=%d: seam patch write failed", h->pid);
    return false;
  }
  uint8_t srb[5];
  if (proc_read_dmap(h->pid, (uintptr_t)seam, srb, sizeof(srb)) != 0 ||
      memcmp(srb, jmp, sizeof(jmp)) != 0) {
    plogf("mf pid=%d: seam verify failed", h->pid);
    return false;
  }
  h->mf_seam = seam;
  memcpy(h->mf_orig, orig, sizeof(orig));
  memset(h->mf_cur, 0, sizeof(h->mf_cur));
  h->mf_acc_cur = 0;
  h->mf_acc_ptr = 0;
  h->mf_any = false;
  h->mf_ok = true;
  plogf("mf pid=%d: Execute merge-fix armed (seam 0x%012" PRIx64
        " -> RX cave 0x%012" PRIx64 ", block 0x%012" PRIx64
        ", fake enforced on every query)",
        h->pid, seam, cave, blk);
  return true;
}

/* ---- cave #2: single-tier UserRecord producer (sub_3ECD0, R27) -----
 * The record is in rax at the seam and `mov eax,[rip+d32]` zero-extends,
 * destroying the pointer - so rax is saved on entry and every fake
 * store goes through r15 (= the record, set by the displaced reload).
 * 75 bytes: push rax; 2 displaced (6B); 3x fake-or-leave (18B);
 * accountId block (20B); pop rax; jmp rel32.  Reads the SAME block as
 * the merge cave, so the /set slots drive both. */
static void mf2_build_cave(uint8_t *c, uint64_t cave_va, uint64_t blk_va,
                           uint64_t ret_va, uint64_t kls_va) {
  size_t o = 0;
  c[o++] = 0x50; /* push rax - save the record pointer */
  /* displaced: mov [rax+24h],ecx ; mov r15,rax */
  c[o++] = 0x89; c[o++] = 0x48; c[o++] = 0x24;
  c[o++] = 0x4c; c[o++] = 0x8b; c[o++] = 0xf8;
  /* klass teach: mov r10,[r15] ; mov [rip+RVA_UR_KLASS_SLOT],r10 - the
   * SH stub's klass gate reads this slot, so writing it here (r15 = the
   * record set by the displaced reload; r10 is dead across the seam -
   * the producer returns right after) makes the gate pass on the SAME
   * GetOrCreate activation -> the first record is born fully fake. */
  {
    int32_t rel_kls = (int32_t)(kls_va - (cave_va + 17));
    c[o++] = 0x4d; c[o++] = 0x8b; c[o++] = 0x17; /* mov r10,[r15] (REX.WRB:
                                                    B=1 selects r15 as rm) */
    c[o++] = 0x4c; c[o++] = 0x89; c[o++] = 0x15; /* mov [rip+d32],r10 */
    memcpy(c + o, &rel_kls, 4); o += 4;
  }
  /* fake lvl/prog/tier: fake!=0 -> [r15+disp],eax ; else leave 0 */
  static const uint8_t lpt_disp[3] = {0x28, 0x2c, 0x30};
  static const uint32_t blk_off[3] = {MF_BLK_LVL, MF_BLK_PROG, MF_BLK_TIER};
  for (int i = 0; i < 3; i++) {
    int32_t rel = (int32_t)((blk_va + blk_off[i]) - (cave_va + o + 6));
    c[o++] = 0x8b; c[o++] = 0x05; /* mov eax,[rip+d32] */
    memcpy(c + o, &rel, 4); o += 4;
    c[o++] = 0x85; c[o++] = 0xc0; /* test eax,eax */
    c[o++] = 0x74; c[o++] = 0x04; /* jz .leave (skip the 4B store) */
    c[o++] = 0x41; c[o++] = 0x89; c[o++] = 0x47; /* mov [r15+disp],eax */
    c[o++] = lpt_disp[i];
  }
  /* accountId: slot-7 flag -> [r15+10h] = MERGE_ACC_PTR_OFF qword */
  {
    int32_t rel_acc = (int32_t)((blk_va + MF_BLK_ACC) - (cave_va + o + 7));
    c[o++] = 0x83; c[o++] = 0x3d; /* cmp dword [rip+d32],0 */
    memcpy(c + o, &rel_acc, 4); o += 4;
    c[o++] = 0x00;
    c[o++] = 0x74; c[o++] = 0x0b; /* je .skip (over 7B load + 4B store) */
    int32_t rel_ptr =
        (int32_t)((blk_va + (MERGE_ACC_PTR_OFF - MERGE_BLOCK_OFF)) -
                  (cave_va + o + 7));
    c[o++] = 0x48; c[o++] = 0x8b; c[o++] = 0x05; /* mov rax,[rip+d32] */
    memcpy(c + o, &rel_ptr, 4); o += 4;
    c[o++] = 0x49; c[o++] = 0x89; c[o++] = 0x47; c[o++] = 0x10; /* [r15+10h] */
  }
  c[o++] = 0x58; /* pop rax - restore the record pointer */
  int32_t rel = (int32_t)(ret_va - (cave_va + o + 5));
  c[o++] = 0xe9; /* jmp ret_va */
  memcpy(c + o, &rel, 4);
  o += 4;
  if (o != UR1_CAVE_LEN)
    plogf("mf2: INTERNAL cave size %zu != %d", o, UR1_CAVE_LEN);
}

static bool mf2_install(struct mono_host *h) {
  if (h->mf2_ok)
    return true;
  if (!h->mf_ok)
    return false; /* the block arming belongs to the merge cave */
  uint64_t seam = h->map_ta + RVA_UR1_SEAM;
  uint64_t cave = h->map_ta + UR1_CAVE_CODE_OFF;
  static const uint8_t want[6] = {0x89, 0x48, 0x24, 0x4c, 0x8b, 0xf8};
  uint8_t orig[6];
  if (proc_read_dmap(h->pid, (uintptr_t)seam, orig, sizeof(orig)) != 0) {
    plogf("mf2 pid=%d: seam @0x%012" PRIx64 " unreadable", h->pid, seam);
    return false;
  }
  /* build the cave image first (host-independent, see mf_install) */
  uint8_t c[UR1_CAVE_LEN];
  mf2_build_cave(c, cave, h->map_ta + MERGE_BLOCK_OFF, seam + 6,
                 h->map_ta + RVA_UR_KLASS_SLOT);
  /* stash the reference for wd_bytes_locked */
  memcpy(g_mf2_cave_ref, c, sizeof(c));
  g_mf2_cave_ref_ok = true;
  bool adopt = false;
  if (memcmp(orig, want, sizeof(want)) != 0) {
    if (orig[0] == 0xe9) {
      int32_t rel;
      memcpy(&rel, orig + 1, 4);
      /* The CPU leaves a 5-byte E9 at seam+5.  Accept our own seam
       * (target == the RX-tail cave) and HEAL a legacy seam: a
       * pre-RX-tail run pointed at the retired RW page (0xFFD00), a
       * stale 1.0.5 run at cave-1 (0xFFCFF, the off-by-one that killed
       * ShellUI).  All three are restored to stock below and re-armed
       * at the RX tail. */
      uint64_t tgt = (uint64_t)((int64_t)seam + 5 + rel);
      if (tgt == cave) {
        adopt = true;
      } else if (tgt == h->map_ta + UR1_CAVE_OFF ||
                 tgt == h->map_ta + UR1_CAVE_OFF - 1) {
        plogf("mf2 pid=%d: legacy RW-page seam (E9 -> 0x%05llx) - healing",
              h->pid, (unsigned long long)(tgt - h->map_ta));
        adopt = true;
      }
    }
    if (!adopt) {
      plogf("mf2 pid=%d: seam @0x%012" PRIx64 " unexpected bytes", h->pid,
            seam);
      return false;
    }
    plogf("mf2 pid=%d: adopting seam left by a previous payload run",
          h->pid);
    memcpy(orig, want, sizeof(orig));
    if (proc_write_dmap(h->pid, (uintptr_t)seam, orig, sizeof(orig)) != 0) {
      plogf("mf2 pid=%d: adopt seam restore failed", h->pid);
      return false;
    }
  }
  /* the cave CODE area is in the .text RX tail - never write over
   * foreign bytes (layout mismatch guard, see rx_area_ok) */
  if (!rx_area_ok(h, cave, c, sizeof(c), "mf2"))
    return false;
  /* no kernel_mprotect anymore - the .text mapping is already
   * executable (see mf_install); arm-time PTE baseline stays */
  {
    uint64_t pa, plen, pte;
    if (proc_getpte(h->pid, (uintptr_t)(cave & ~(uintptr_t)0xfff), &pa, &plen,
                    &pte) == 0)
      plogf("mf2 pid=%d: RX leaf pte=%016" PRIx64 " NX=%d RW=%d PS=%d", h->pid,
            pte, (int)((pte & PROC_PG_NX) != 0),
            (int)((pte & PROC_PG_RW) != 0), (int)((pte & PROC_PG_PS) != 0));
    else
      plogf("mf2 pid=%d: RX leaf pte probe failed (page not resident)",
            h->pid);
  }
  if (proc_write_dmap(h->pid, (uintptr_t)cave, c, sizeof(c)) != 0) {
    plogf("mf2 pid=%d: cave write failed", h->pid);
    return false;
  }
  uint8_t rb[UR1_CAVE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)cave, rb, sizeof(rb)) != 0 ||
      memcmp(rb, c, sizeof(c)) != 0) {
    plogf("mf2 pid=%d: cave verify failed", h->pid);
    return false;
  }
  uint8_t jmp[5];
  /* 5-byte E9: the CPU resumes at seam+5, so the displacement must reach
   * `cave` from seam+5.  1.0.5 computed it from seam+6 and the jump landed
   * on cave-1 (0xFFCFF) -> SIGSEGV on `add [rax+0x89],dl` (rax=0) the first
   * time the single-tier producer ran the seam (crash-report RIP
   * ta+0xFFCFF, 2026-11-18).  NOTE: seam+6 stays the cave's RETURN address
   * (6 displaced bytes: mov [rax+24h],ecx + mov r15,rax); only the E9
   * displacement is 5-based. */
  int32_t rel = (int32_t)(cave - (seam + 5));
  jmp[0] = 0xe9;
  memcpy(jmp + 1, &rel, 4);
  if (proc_write_dmap(h->pid, (uintptr_t)seam, jmp, sizeof(jmp)) != 0) {
    plogf("mf2 pid=%d: seam patch write failed", h->pid);
    return false;
  }
  uint8_t srb[6];
  if (proc_read_dmap(h->pid, (uintptr_t)seam, srb, sizeof(srb)) != 0 ||
      memcmp(srb, jmp, 5) != 0) {
    plogf("mf2 pid=%d: seam verify failed", h->pid);
    return false;
  }
  h->mf2_seam = seam;
  memcpy(h->mf2_orig, orig, sizeof(orig));
  h->mf2_ok = true;
  plogf("mf2 pid=%d: single-tier producer cave armed (seam 0x%012" PRIx64
        " -> RX cave 0x%012" PRIx64 ", fake lvl/prog/tier + acc on every "
        "fresh UserRecord)",
        h->pid, seam, cave);
  return true;
}

/* ---- cave #3: RN GetUserRecord catch hijack (v2) --------------------- */
/* see fake_offsets.h for the full rationale.  61 bytes:
 *   inc dword [rip+CNT]    DIAG: catch activations
 *   mov r15,[rip+d32]      <- UR_RN_PTR_OFF (ticker-published fake)
 *   test r15,r15 ; jz .go  <- empty slot: r15 stays 0
 *   movabs rax,<klass_ur> ; cmp [r15],rax ; jne .bad
 *   cmp dword [r15+0x20],1e6 ; ja .bad   <- body sanity: a dying record
 *   cmp dword [r15+0x24],1e6 ; ja .bad     passes the klass check on its
 *                                          stale header but carries
 *                                          freelist garbage in its body
 * .go: jmp RN_RVA_SUCCESS  <- sub_750(rdi=r15): null-check @0x771 makes
 *                             r15=0 a safe null response
 * .bad: xor r15d,r15d ; fallthrough into .go
 * Layout (61B): inc(6) mov r15(7) test+jz(5) movabs(10) cmp+jne(5)
 * cmp+ja(10) cmp+ja(10) xor(3) jmp(5); all four jumps target 53/56.
 * The displaced catch-entry stores (mov [rbp-0x38/-0x28],rax) are NOT
 * re-emitted: the success path (0x2FD76..) and the common tail
 * (0x2FDE9+) never read var_38/var_28 (verified in the disassembly). */
static void rn_build_cave(uint8_t *c, uint64_t cave_va, uint64_t slot_va,
                          uint64_t ret_va, uint64_t klass,
                          uint64_t cnt_va) {
  size_t o = 0;
  int32_t rel = (int32_t)(cnt_va - (cave_va + o + 6));
  c[o++] = 0xff;
  c[o++] = 0x05; /* inc dword [rip+d32] */
  memcpy(c + o, &rel, 4);
  o += 4;
  rel = (int32_t)(slot_va - (cave_va + o + 7));
  c[o++] = 0x4c;
  c[o++] = 0x8b;
  c[o++] = 0x05; /* mov r15,[rip+d32] */
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0x4d;
  c[o++] = 0x85;
  c[o++] = 0xff; /* test r15,r15 */
  c[o++] = 0x74;
  c[o++] = 0x26; /* jz -> o=56 (.go jmp; xor sits at 53..55) */
  c[o++] = 0x48;
  c[o++] = 0xb8; /* movabs rax,<klass> */
  memcpy(c + o, &klass, 8);
  o += 8;
  c[o++] = 0x49;
  c[o++] = 0x39;
  c[o++] = 0x07; /* cmp [r15],rax */
  c[o++] = 0x75;
  c[o++] = 0x14; /* jne -> o=53 (.bad xor) */
  c[o++] = 0x41;
  c[o++] = 0x81;
  c[o++] = 0x7f;
  c[o++] = 0x20; /* cmp dword [r15+0x20],imm32 */
  rel = 1000000;
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0x77;
  c[o++] = 0x0a; /* ja -> o=53 (.bad xor) */
  c[o++] = 0x41;
  c[o++] = 0x81;
  c[o++] = 0x7f;
  c[o++] = 0x24; /* cmp dword [r15+0x24],imm32 */
  rel = 1000000;
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0x77;
  c[o++] = 0x00; /* ja -> o=53 (.bad xor; fallthrough = xor itself) */
  /* .bad: */
  c[o++] = 0x45;
  c[o++] = 0x31;
  c[o++] = 0xff; /* xor r15d,r15d */
  /* .go: */
  rel = (int32_t)(ret_va - (cave_va + o + 5));
  c[o++] = 0xe9; /* jmp ret_va */
  memcpy(c + o, &rel, 4);
  o += 4;
  if (o != RN_CAVE_LEN - 3)
    plogf("rn: INTERNAL cave size %zu != %d", o, RN_CAVE_LEN - 3);
}

/* ---- cave #4: RN GetUserRecord success splice ------------------------ */
/* see fake_offsets.h for the full rationale.  91 bytes (padded to 96):
 * the displaced call to the unwrap PLT stub runs first (rdi = result
 * wrapper from 0x2FD67, r10 = method-table const from 0x2FD60 - both
 * still live), then the returned record is klass-checked against a
 * payload-writable slot and the fake's 7 field dwords are copied over
 * the record's own (+0x18..+0x33) right before the sub_750 marshal:
 *   call RN_RVA_UNWRAP       rax = unwrapped record (or null)
 *   test rax,rax ; jz .ret   null unwrap: pass through untouched
 *   mov rcx,[rax]            object header = klass pointer
 *   mov [rip+KLS],rcx        DIAG: klass as seen at the splice
 *   mov [rip+OBJ],rax        DIAG: the result object itself
 *   mov rdx,[rip+EXP]        expected klass (0 = inert passthrough)
 *   test rdx,rdx ; jz .ret
 *   cmp rcx,rdx ; jne .mis   class mismatch: leave the record alone
 *   mov rdx,[rip+FAKEP]      fake UserRecord source (0 = inert)
 *   test rdx,rdx ; jz .ret
 *   lea rdi,[rax+0x18] / lea rsi,[rdx+0x18] / mov ecx,7 / rep movsd
 * .ret: jmp RN_RVA_SPLICE_RET (0x2FD73 mov r15,rax)
 * .mis: mov [rip+MIS],rcx ; jmp .ret   DIAG: what the unwrap handed
 *                                      back when it was NOT a record
 * rdi/rsi/rcx/rdx are caller-saved scratch and DF=0 per the ABI; the
 * success path after the splice (0x2FD73..0x2FD88) only reads rax
 * (r15<-rax, r14<-r15, rdi<-r14), so the clobbering is invisible.
 * NOTE: mov r64,[rip+d32] is 7 bytes (3+4), not 8 - the short-jump
 * displacements were first generated from a wrong size table and
 * landed 2 bytes past the final jmp (v1 runtime bug). */
static void rn_build_splice(uint8_t *c, uint64_t cave_va, uint64_t unwrap_va,
                            uint64_t ret_va, uint64_t diag_kls_va,
                            uint64_t diag_obj_va, uint64_t exp_va,
                            uint64_t fakep_va, uint64_t mis_va) {
  size_t o = 0;
  int32_t rel = (int32_t)(unwrap_va - (cave_va + o + 5));
  c[o++] = 0xe8; /* call unwrap_va */
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0x48;
  c[o++] = 0x85;
  c[o++] = 0xc0; /* test rax,rax */
  c[o++] = 0x74;
  c[o++] = 0x43; /* jz -> o=77 (.ret) */
  c[o++] = 0x48;
  c[o++] = 0x8b;
  c[o++] = 0x08; /* mov rcx,[rax] */
  rel = (int32_t)(diag_kls_va - (cave_va + o + 7));
  c[o++] = 0x48;
  c[o++] = 0x89;
  c[o++] = 0x0d; /* mov [rip+d32],rcx */
  memcpy(c + o, &rel, 4);
  o += 4;
  rel = (int32_t)(diag_obj_va - (cave_va + o + 7));
  c[o++] = 0x48;
  c[o++] = 0x89;
  c[o++] = 0x05; /* mov [rip+d32],rax */
  memcpy(c + o, &rel, 4);
  o += 4;
  rel = (int32_t)(exp_va - (cave_va + o + 7));
  c[o++] = 0x48;
  c[o++] = 0x8b;
  c[o++] = 0x15; /* mov rdx,[rip+d32] - expected klass */
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0x48;
  c[o++] = 0x85;
  c[o++] = 0xd2; /* test rdx,rdx */
  c[o++] = 0x74;
  c[o++] = 0x26; /* jz -> o=77 (no expected klass yet) */
  c[o++] = 0x48;
  c[o++] = 0x39;
  c[o++] = 0xd1; /* cmp rcx,rdx */
  c[o++] = 0x75;
  c[o++] = 0x26; /* jne -> o=82 (.mis) */
  rel = (int32_t)(fakep_va - (cave_va + o + 7));
  c[o++] = 0x48;
  c[o++] = 0x8b;
  c[o++] = 0x15; /* mov rdx,[rip+d32] - fake record source */
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0x48;
  c[o++] = 0x85;
  c[o++] = 0xd2; /* test rdx,rdx */
  c[o++] = 0x74;
  c[o++] = 0x15; /* jz -> o=77 (no fake published yet) */
  c[o++] = 0x48;
  c[o++] = 0x8d;
  c[o++] = 0xb8;
  c[o++] = 0x18;
  c[o++] = 0x00;
  c[o++] = 0x00;
  c[o++] = 0x00; /* lea rdi,[rax+0x18] */
  c[o++] = 0x48;
  c[o++] = 0x8d;
  c[o++] = 0xb6;
  c[o++] = 0x18;
  c[o++] = 0x00;
  c[o++] = 0x00;
  c[o++] = 0x00; /* lea rsi,[rdx+0x18] */
  c[o++] = 0xb9;
  c[o++] = 0x07;
  c[o++] = 0x00;
  c[o++] = 0x00;
  c[o++] = 0x00; /* mov ecx,7 */
  c[o++] = 0xf3;
  c[o++] = 0xa5; /* rep movsd: fake fields -> record fields */
  /* .ret: */
  rel = (int32_t)(ret_va - (cave_va + o + 5));
  c[o++] = 0xe9; /* jmp ret_va */
  memcpy(c + o, &rel, 4);
  o += 4;
  /* .mis: publish the mismatched klass, then take the same exit */
  rel = (int32_t)(mis_va - (cave_va + o + 7));
  c[o++] = 0x48;
  c[o++] = 0x89;
  c[o++] = 0x0d; /* mov [rip+d32],rcx */
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0xeb;
  c[o++] = 0xf2; /* jmp .ret (o=77) */
  if (o != RN2_CAVE_LEN - 5)
    plogf("rn2: INTERNAL cave size %zu != %d", o, RN2_CAVE_LEN - 5);
}

static bool rn2_arm(struct mono_host *h, uint64_t klass, uint64_t fakep);
static bool rn5_arm(struct mono_host *h, uint64_t klass);

static bool rn_install(struct mono_host *h, uint64_t klass) {
  if (h->rn_ok) {
    /* already armed - but a previously failed splice or converter guard
     * can be retried here (page 0xFF000 is already RWX from the first
     * install) */
    if (!h->rn2_ok && klass)
      rn2_arm(h, klass, h->map_ta + UR_FAKE_OFF);
    if (!h->rn5_ok && klass)
      rn5_arm(h, klass);
    return true;
  }
  if (!klass) {
    plogf("rn pid=%d: UserRecord klass not learned yet", h->pid);
    return false;
  }
  /* resolve the RN module on first use (same process as TrophyAccessor) */
  if (!h->rn_base) {
    uint32_t hk = 0;
    if (module_handle(h->pid, "ReactNative.Modules.Vsh.Trophy.dll.sprx",
                      NULL, &hk) != 0 ||
        hk == 0) {
      plogf("rn pid=%d: ReactNative.Modules.Vsh.Trophy.dll.sprx not loaded",
            h->pid);
      return false;
    }
    intptr_t mb = kernel_dynlib_mapbase_addr(h->pid, hk);
    if (mb <= 0) {
      plogf("rn pid=%d: RN mapbase lookup failed", h->pid);
      return false;
    }
    h->rn_base = (uint64_t)mb;
    plogf("rn pid=%d: RN module base 0x%012" PRIx64, h->pid, h->rn_base);
  }
  uint64_t seam = h->rn_base + RN_RVA_CATCHPATCH;
  uint64_t cave = h->map_ta + RN_CAVE_OFF;
  uint64_t slot = h->map_ta + UR_RN_PTR_OFF;
  static const uint8_t want[RN_CATCH_LEN] = {
      0x48, 0x89, 0x45, 0xc8, 0x48, 0x89, 0x45, 0xd8, 0x48, 0x8b, 0x45, 0x88};
  uint8_t orig[RN_CATCH_LEN], chk[RN_CAVE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)seam, orig, sizeof(orig)) != 0) {
    plogf("rn pid=%d: seam @0x%012" PRIx64 " unreadable", h->pid, seam);
    return false;
  }
  bool adopt = false;
  if (memcmp(orig, want, sizeof(want)) != 0) {
    /* not the stock catch entry - is it OUR OWN previous E9 (the payload
     * was redeployed without /quit)?  Then adopt and rebuild the cave. */
    if (orig[0] == 0xe9) {
      int32_t rel;
      memcpy(&rel, orig + 1, 4);
      if ((uint64_t)((int64_t)seam + 5 + rel) == cave)
        adopt = true;
    }
    if (!adopt) {
      plogf("rn pid=%d: seam @0x%012" PRIx64 " unexpected bytes", h->pid,
            seam);
      return false;
    }
    plogf("rn pid=%d: adopting seam left by a previous payload run", h->pid);
    memcpy(orig, want, sizeof(orig));
    if (proc_write_dmap(h->pid, (uintptr_t)seam, orig, sizeof(orig)) != 0) {
      plogf("rn pid=%d: adopt seam restore failed", h->pid);
      return false;
    }
  }
  /* the cave lives in linker padding - on a fresh install it must read
   * back as zero, or as OUR OWN leftover bytes from a previous run
   * (/rnunarm restores the seam but deliberately leaves the cave bytes:
   * in-flight threads may still be executing inside them).  Rebuild the
   * cave image first and compare - anything else is foreign data. */
  uint8_t c[RN_CAVE_LEN];
  memset(c, 0, sizeof(c)); /* builder fills 61B; the tail must stay zero */
  rn_build_cave(c, cave, slot, h->rn_base + RN_RVA_SUCCESS, klass,
                h->map_ta + RN3_CNT_OFF);
  if (proc_read_dmap(h->pid, (uintptr_t)cave, chk, sizeof(chk)) != 0) {
    plogf("rn pid=%d: cave @0x%012" PRIx64 " unreadable", h->pid, cave);
    return false;
  }
  if (!adopt) {
    bool zero = true, ours = true;
    for (size_t i = 0; i < sizeof(chk); i++) {
      if (chk[i] != 0)
        zero = false;
      if (chk[i] != c[i])
        ours = false;
    }
    if (!zero && !ours) {
      plogf("rn pid=%d: cave @0x%012" PRIx64
            " neither zero nor our own image - abort",
            h->pid, cave);
      return false;
    }
  }
  /* seed the static fake UserRecord (module padding, payload-owned):
   * klass for the cave check, everything else 0 - accountId stays NULL,
   * exactly like the real records; the ticker fills the fields every
   * tick (rn_update_fake) */
  {
    static const uint8_t seed[UR_FAKE_LEN] = {0};
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + UR_FAKE_OFF), seed,
                        sizeof(seed)) != 0 ||
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + UR_FAKE_OFF),
                        &klass, 8) != 0) {
      plogf("rn pid=%d: fake seed write failed", h->pid);
      return false;
    }
  }
  /* the persisted real store (g_real) is NOT reset here: learned real
   * values survive re-arms and engine restarts by design */
  memset(h->rn_fake_cur, 0, sizeof(h->rn_fake_cur));
  h->rn_slot_cur = 0;
  /* exec permission for the padding page (same kernel call as the merge
   * caves; the page is already RWX when mf is armed) */
  if (kernel_mprotect(h->pid, (intptr_t)(cave & ~(uintptr_t)0xfff), 0x1000,
                      7) != 0) {
    plogf("rn pid=%d: mprotect RWX failed (cave page)", h->pid);
    return false;
  }
  if (proc_write_dmap(h->pid, (uintptr_t)cave, c, sizeof(c)) != 0) {
    plogf("rn pid=%d: cave write failed", h->pid);
    return false;
  }
  uint8_t rb[RN_CAVE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)cave, rb, sizeof(rb)) != 0 ||
      memcmp(rb, c, sizeof(c)) != 0) {
    plogf("rn pid=%d: cave verify failed", h->pid);
    return false;
  }
  /* point the cave's slot at the static fake (constant - no tick
   * refresh needed, the GC can never touch module padding) */
  uint64_t fakep = h->map_ta + UR_FAKE_OFF;
  if (proc_write_dmap(h->pid, (uintptr_t)slot, &fakep, 8) != 0) {
    plogf("rn pid=%d: slot write failed", h->pid);
    return false;
  }
  h->rn_slot_cur = fakep;
  uint8_t jmp[5];
  int32_t rel = (int32_t)(cave - (seam + 5));
  jmp[0] = 0xe9;
  memcpy(jmp + 1, &rel, 4);
  if (proc_write_dmap(h->pid, (uintptr_t)seam, jmp, sizeof(jmp)) != 0) {
    plogf("rn pid=%d: seam patch write failed", h->pid);
    return false;
  }
  uint8_t srb[RN_CATCH_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)seam, srb, sizeof(srb)) != 0 ||
      memcmp(srb, jmp, sizeof(jmp)) != 0) {
    plogf("rn pid=%d: seam verify failed", h->pid);
    return false;
  }
  h->rn_seam = seam;
  memcpy(h->rn_orig, orig, sizeof(orig));
  h->rn_ok = true;
  plogf("rn pid=%d: RN catch hijack armed (seam 0x%012" PRIx64
        " -> cave 0x%012" PRIx64 ", klass 0x%012" PRIx64
        ", fake UserRecord -> success path)",
        h->pid, seam, cave, klass);
  /* cave #4: success splice - the catch is never reached when GetUserRecord
   * succeeds with the genuine level=0 record; a splice failure must not
   * undo the (working) catch hijack, so its result is only logged.
   * cave #5: converter guard at the sub_750 entry - closes the deliver
   * (sub_49E0) and NID-export marshal paths the splice cannot reach,
   * same failure policy (log only). */
  rn2_arm(h, klass, fakep);
  rn5_arm(h, klass);
  return true;
}

/* arm cave #4 - called from rn_install with cave #3 already armed (the
 * padding page is RWX by then: both caves share page 0xFF000) */
static bool rn2_arm(struct mono_host *h, uint64_t klass, uint64_t fakep) {
  uint64_t seam2 = h->rn_base + RN_RVA_SPLICE;
  uint64_t cave2 = h->map_ta + RN2_CAVE_OFF;
  uint64_t unwrap = h->rn_base + RN_RVA_UNWRAP;
  /* stock bytes: E8 rel32 -> the unwrap PLT stub (fully reconstructible,
   * so a previous run's E9 can be adopted without a backup) */
  uint8_t want[RN_SPLICE_LEN];
  want[0] = 0xe8;
  int32_t wrel = (int32_t)(unwrap - (seam2 + 5));
  memcpy(want + 1, &wrel, 4);
  uint8_t orig[RN_SPLICE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)seam2, orig, sizeof(orig)) != 0) {
    plogf("rn2 pid=%d: seam @0x%012" PRIx64 " unreadable", h->pid, seam2);
    return false;
  }
  bool adopt = false;
  if (memcmp(orig, want, sizeof(want)) != 0) {
    if (orig[0] == 0xe9) {
      int32_t rel;
      memcpy(&rel, orig + 1, 4);
      if ((uint64_t)((int64_t)seam2 + 5 + rel) == cave2)
        adopt = true;
    }
    if (!adopt) {
      plogf("rn2 pid=%d: seam @0x%012" PRIx64 " unexpected bytes", h->pid,
            seam2);
      return false;
    }
    plogf("rn2 pid=%d: adopting splice seam left by a previous payload run",
          h->pid);
    memcpy(orig, want, sizeof(orig));
  }
  /* fresh install: the cave must read back as zero (linker padding) or
   * as OUR OWN leftover bytes from a previous run (/rnunarm restores the
   * seam but leaves the cave; the skeleton mask ignores rel8/rel32/imm
   * payload bytes, so an older build of the same cave also matches) */
  uint8_t c[RN2_CAVE_LEN];
  static const uint8_t m[RN2_CAVE_LEN] = {
      /* 0x00: e8 rel32            */ 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x05: test rax,rax        */ 0xff, 0xff, 0xff,
      /* 0x08: jz rel8             */ 0xff, 0x00,
      /* 0x0a: mov rcx,[rax]       */ 0xff, 0xff, 0xff,
      /* 0x0d: mov [rip+KLS],rcx   */ 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x14: mov [rip+OBJ],rax   */ 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x1b: mov rdx,[rip+EXP]   */ 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x22: test rdx,rdx        */ 0xff, 0xff, 0xff,
      /* 0x25: jz rel8             */ 0xff, 0x00,
      /* 0x27: cmp rcx,rdx         */ 0xff, 0xff, 0xff,
      /* 0x2a: jne rel8            */ 0xff, 0x00,
      /* 0x2c: mov rdx,[rip+FAKEP] */ 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x33: test rdx,rdx        */ 0xff, 0xff, 0xff,
      /* 0x36: jz rel8             */ 0xff, 0x00,
      /* 0x38: lea rdi,[rax+0x18]  */ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      /* 0x3f: lea rsi,[rdx+0x18]  */ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      /* 0x46: mov ecx,7           */ 0xff, 0xff, 0xff, 0xff, 0xff,
      /* 0x4b: rep movsd           */ 0xff, 0xff,
      /* 0x4d: e9 rel32            */ 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x52: mov [rip+MIS],rcx   */ 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x59: eb rel8             */ 0xff, 0x00,
      /* 0x5b..0x5f: zero padding  */ 0};
  memset(c, 0, sizeof(c)); /* tail stays zero for a clean verify */
  rn_build_splice(c, cave2, unwrap, h->rn_base + RN_RVA_SPLICE_RET,
                  h->map_ta + RN2_DIAG_KLS_OFF, h->map_ta + RN2_DIAG_OBJ_OFF,
                  h->map_ta + RN2_EXP_OFF, h->map_ta + RN2_FAKEP_OFF,
                  h->map_ta + RN2_DIAG_MIS_OFF);
  if (!adopt) {
    uint8_t chk[RN2_CAVE_LEN];
    if (proc_read_dmap(h->pid, (uintptr_t)cave2, chk, sizeof(chk)) != 0) {
      plogf("rn2 pid=%d: cave @0x%012" PRIx64 " unreadable", h->pid, cave2);
      return false;
    }
    bool zero = true, ours = true;
    for (size_t i = 0; i < sizeof(chk); i++) {
      if (chk[i] != 0)
        zero = false;
      if ((chk[i] & m[i]) != (c[i] & m[i]))
        ours = false;
    }
    if (!zero && !ours) {
      plogf("rn2 pid=%d: cave @0x%012" PRIx64
            " neither zero nor our own image - abort",
            h->pid, cave2);
      return false;
    }
  }
  if (proc_write_dmap(h->pid, (uintptr_t)cave2, c, sizeof(c)) != 0) {
    plogf("rn2 pid=%d: cave write failed", h->pid);
    return false;
  }
  uint8_t rb[RN2_CAVE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)cave2, rb, sizeof(rb)) != 0 ||
      memcmp(rb, c, sizeof(c)) != 0) {
    plogf("rn2 pid=%d: cave verify failed", h->pid);
    return false;
  }
  /* slots: zero the diag pairs (fresh run), seed the expected klass and
   * the fake source - EXP=0 would leave the cave permanently inert */
  static const uint8_t z16[16] = {0};
  proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + RN2_DIAG_KLS_OFF), z16, 16);
  /* RN3_CNT_OFF (cave #3 activation counter) + RN2_DIAG_MIS_OFF pair */
  proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + RN3_CNT_OFF), z16, 16);
  if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + RN2_EXP_OFF), &klass,
                      8) != 0 ||
      proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + RN2_FAKEP_OFF), &fakep,
                      8) != 0) {
    plogf("rn2 pid=%d: slot seed write failed", h->pid);
    return false;
  }
  h->rn2_exp = klass;
  h->rn2_kls_seen = 0;
  h->rn3_cnt_seen = 0;
  h->rn2_mis_seen = 0;
  uint8_t jmp[RN_SPLICE_LEN];
  int32_t rel = (int32_t)(cave2 - (seam2 + 5));
  jmp[0] = 0xe9;
  memcpy(jmp + 1, &rel, 4);
  if (proc_write_dmap(h->pid, (uintptr_t)seam2, jmp, sizeof(jmp)) != 0) {
    plogf("rn2 pid=%d: seam patch write failed", h->pid);
    return false;
  }
  uint8_t srb[RN_SPLICE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)seam2, srb, sizeof(srb)) != 0 ||
      memcmp(srb, jmp, sizeof(jmp)) != 0) {
    plogf("rn2 pid=%d: seam verify failed", h->pid);
    return false;
  }
  h->rn2_seam = seam2;
  memcpy(h->rn2_orig, orig, sizeof(orig));
  h->rn2_ok = true;
  plogf("rn2 pid=%d: RN success splice armed (seam 0x%012" PRIx64
        " -> cave 0x%012" PRIx64 ", klass 0x%012" PRIx64
        ", fake 0x%012" PRIx64 ", diag kls/obj 0x%012" PRIx64
        "/0x%012" PRIx64 ")",
        h->pid, seam2, cave2, klass, fakep, h->map_ta + RN2_DIAG_KLS_OFF,
        h->map_ta + RN2_DIAG_OBJ_OFF);
  return true;
}
static bool rn2_unarm(struct mono_host *h) {
  if (!h->rn2_ok)
    return true;
  if (proc_write_dmap(h->pid, (uintptr_t)h->rn2_seam, h->rn2_orig,
                      RN_SPLICE_LEN) != 0) {
    plogf("rn2 pid=%d: seam restore FAILED (patch left in place)", h->pid);
    return false;
  }
  uint8_t srb[RN_SPLICE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)h->rn2_seam, srb, sizeof(srb)) != 0 ||
      memcmp(srb, h->rn2_orig, RN_SPLICE_LEN) != 0) {
    plogf("rn2 pid=%d: seam restore verify failed", h->pid);
    return false;
  }
  /* disarm the cave's decision inputs too: EXP=0/FAKEP=0 make any stale
   * E9 (adopted on the next run) inert even before it is rebuilt */
  static const uint8_t z16[16] = {0};
  proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + RN2_EXP_OFF), z16, 16);
  h->rn2_exp = 0;
  h->rn2_kls_seen = 0;
  h->rn2_ok = false;
  plogf("rn2 pid=%d: RN success splice disarmed (seam restored)", h->pid);
  return true;
}

/* ---- cave #5: converter guard at the sub_750 entry -------------------- */
/* see fake_offsets.h for the full rationale.  88 bytes (padded to 96):
 * the displaced 14-byte prologue (pure pushes - no rip-relative access,
 * no rdi use) runs first, then the guard:
 *   inc dword [rip+CNT]      DIAG: every converter activation
 *   mov rax,[rip+EXP]        expected klass (0 = inert passthrough)
 *   test rax,rax ; jz .go
 *   test rdi,rdi ; jz .go    sub_750 null-checks rdi itself later, so a
 *                            NULL record must not fault on our [rdi] read
 *   mov rcx,[rdi]            object header = klass pointer
 *   cmp rcx,rax ; jne .mis
 *   mov rdx,[rip+FAKEP]      fake UserRecord source (0 = inert)
 *   test rdx,rdx ; jz .go
 *   push rdi ; lea rdi,[rdi+0x18] ; lea rsi,[rdx+0x18] ; mov ecx,7
 *   rep movsd ; pop rdi      the fake's 7 field dwords over the record's
 *                            (+0x18..+0x33) BEFORE the marshal reads them
 * .go: jmp 0x75E             original prologue tail (cmp byte [rip],0;
 *                            mov r12,rdi @0x765 ...)
 * .mis: mov [rip+MIS],rcx ; jmp .go   DIAG: what the converter was fed
 *                                     when it was NOT the expected class
 * rdi must reach mov r12,rdi @0x765 intact (push/pop around the copy);
 * rax/rcx/rdx/rsi are caller-saved scratch the original code writes
 * before its first use (rax<-calls @0x783/0x78e, rdx<-0x7b7,
 * rcx<-0x7be, rsi<-0x7c9), the pushed rax (alignment pad @0x75d) is
 * already on the stack before we run, and flags die at the very next
 * insn (cmp byte [rip],0 @0x75e).  DF=0 per the ABI. */
static void rn5_build_cave(uint8_t *c, const uint8_t *orig, uint64_t cave_va,
                           uint64_t ret_va, uint64_t exp_va,
                           uint64_t fakep_va, uint64_t cnt_va,
                           uint64_t mis_va) {
  size_t o = 0;
  memcpy(c, orig, RN5_ORIG_LEN); /* displaced prologue (pushes) */
  o = RN5_ORIG_LEN;
  int32_t rel = (int32_t)(cnt_va - (cave_va + o + 6));
  c[o++] = 0xff;
  c[o++] = 0x05; /* inc dword [rip+d32] */
  memcpy(c + o, &rel, 4);
  o += 4;
  rel = (int32_t)(exp_va - (cave_va + o + 7));
  c[o++] = 0x48;
  c[o++] = 0x8b;
  c[o++] = 0x05; /* mov rax,[rip+d32] - expected klass */
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0x48;
  c[o++] = 0x85;
  c[o++] = 0xc0; /* test rax,rax */
  c[o++] = 0x74;
  c[o++] = 0x2a; /* jz -> o=74 (.go) */
  c[o++] = 0x48;
  c[o++] = 0x85;
  c[o++] = 0xff; /* test rdi,rdi */
  c[o++] = 0x74;
  c[o++] = 0x25; /* jz -> o=74 (.go) */
  c[o++] = 0x48;
  c[o++] = 0x8b;
  c[o++] = 0x0f; /* mov rcx,[rdi] */
  c[o++] = 0x48;
  c[o++] = 0x39;
  c[o++] = 0xc1; /* cmp rcx,rax */
  c[o++] = 0x75;
  c[o++] = 0x22; /* jne -> o=79 (.mis) */
  rel = (int32_t)(fakep_va - (cave_va + o + 7));
  c[o++] = 0x48;
  c[o++] = 0x8b;
  c[o++] = 0x15; /* mov rdx,[rip+d32] - fake record source */
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0x48;
  c[o++] = 0x85;
  c[o++] = 0xd2; /* test rdx,rdx */
  c[o++] = 0x74;
  c[o++] = 0x11; /* jz -> o=74 (.go) */
  c[o++] = 0x57; /* push rdi */
  c[o++] = 0x48;
  c[o++] = 0x8d;
  c[o++] = 0x7f;
  c[o++] = 0x18; /* lea rdi,[rdi+0x18] */
  c[o++] = 0x48;
  c[o++] = 0x8d;
  c[o++] = 0x72;
  c[o++] = 0x18; /* lea rsi,[rdx+0x18] */
  c[o++] = 0xb9;
  c[o++] = 0x07;
  c[o++] = 0x00;
  c[o++] = 0x00;
  c[o++] = 0x00; /* mov ecx,7 */
  c[o++] = 0xf3;
  c[o++] = 0xa5; /* rep movsd: fake fields -> record fields */
  c[o++] = 0x5f; /* pop rdi */
  /* .go: */
  rel = (int32_t)(ret_va - (cave_va + o + 5));
  c[o++] = 0xe9; /* jmp ret_va (0x75E, prologue tail) */
  memcpy(c + o, &rel, 4);
  o += 4;
  /* .mis: publish the mismatched klass, then take the same exit */
  rel = (int32_t)(mis_va - (cave_va + o + 7));
  c[o++] = 0x48;
  c[o++] = 0x89;
  c[o++] = 0x0d; /* mov [rip+d32],rcx */
  memcpy(c + o, &rel, 4);
  o += 4;
  c[o++] = 0xeb;
  c[o++] = 0xf2; /* jmp .go (o=74) */
  if (o != RN5_CAVE_LEN - 8)
    plogf("rn5: INTERNAL cave size %zu != %d", o, RN5_CAVE_LEN - 8);
}

/* arm cave #5 - called from rn_install after rn2_arm (the padding page
 * is RWX by then, and the splice's EXP/FAKEP slots are seeded: the
 * guard shares them, arming it first would leave it logging mismatches
 * while permanently inert) */
static bool rn5_arm(struct mono_host *h, uint64_t klass) {
  uint64_t seam5 = h->rn_base + RN_RVA_CONVERTER;
  uint64_t cave5 = h->map_ta + RN5_CAVE_OFF;
  uint64_t ret5 = h->rn_base + RN_RVA_CONVERTER + RN5_ORIG_LEN;
  /* stock prologue: 14 bytes of pushes (fully reconstructible, so a
   * previous run's E9 can be adopted without a backup) */
  static const uint8_t want[RN5_ORIG_LEN] = {
      0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
      0x41, 0x55, 0x41, 0x54, 0x53, 0x50};
  uint8_t orig[RN5_ORIG_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)seam5, orig, sizeof(orig)) != 0) {
    plogf("rn5 pid=%d: seam @0x%012" PRIx64 " unreadable", h->pid, seam5);
    return false;
  }
  bool adopt = false;
  if (memcmp(orig, want, sizeof(want)) != 0) {
    if (orig[0] == 0xe9) {
      int32_t rel;
      memcpy(&rel, orig + 1, 4);
      if ((uint64_t)((int64_t)seam5 + 5 + rel) == cave5)
        adopt = true;
    }
    if (!adopt) {
      plogf("rn5 pid=%d: seam @0x%012" PRIx64 " unexpected bytes", h->pid,
            seam5);
      return false;
    }
    plogf("rn5 pid=%d: adopting converter seam left by a previous payload "
          "run",
          h->pid);
    memcpy(orig, want, sizeof(orig));
  }
  /* fresh install: the cave must read back as zero (linker padding) or
   * as our own leftover bytes from a previous run; the skeleton mask
   * ignores rel8/rel32/imm payload bytes so an older build of the same
   * cave also matches (same policy as rn2_arm) */
  uint8_t c[RN5_CAVE_LEN];
  static const uint8_t m[RN5_CAVE_LEN] = {
      /* 0x00: displaced prologue (14B stock pushes) */
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff,
      /* 0x0e: inc dword [rip+CNT]  */ 0xff, 0x00, 0x00, 0x00, 0x00, 0x00,
      /* 0x14: mov rax,[rip+EXP]    */ 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x1b: test rax,rax         */ 0xff, 0xff, 0xff,
      /* 0x1e: jz rel8              */ 0xff, 0x00,
      /* 0x20: test rdi,rdi         */ 0xff, 0xff, 0xff,
      /* 0x23: jz rel8              */ 0xff, 0x00,
      /* 0x25: mov rcx,[rdi]        */ 0xff, 0xff, 0xff,
      /* 0x28: cmp rcx,rax          */ 0xff, 0xff, 0xff,
      /* 0x2b: jne rel8             */ 0xff, 0x00,
      /* 0x2d: mov rdx,[rip+FAKEP]  */ 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x34: test rdx,rdx         */ 0xff, 0xff, 0xff,
      /* 0x37: jz rel8              */ 0xff, 0x00,
      /* 0x39: push rdi             */ 0xff,
      /* 0x3a: lea rdi,[rdi+0x18]   */ 0xff, 0xff, 0xff, 0xff,
      /* 0x3e: lea rsi,[rdx+0x18]   */ 0xff, 0xff, 0xff, 0xff,
      /* 0x42: mov ecx,7            */ 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x47: rep movsd            */ 0xff, 0xff,
      /* 0x49: pop rdi              */ 0xff,
      /* 0x4a: e9 rel32             */ 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x4f: mov [rip+MIS],rcx    */ 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      /* 0x56: eb rel8              */ 0xff, 0x00,
      /* 0x58..0x5f: zero padding   */ 0};
  memset(c, 0, sizeof(c)); /* tail stays zero for a clean verify */
  rn5_build_cave(c, orig, cave5, ret5, h->map_ta + RN2_EXP_OFF,
                 h->map_ta + RN2_FAKEP_OFF, h->map_ta + RN5_CNT_OFF,
                 h->map_ta + RN5_MIS_OFF);
  if (!adopt) {
    uint8_t chk[RN5_CAVE_LEN];
    if (proc_read_dmap(h->pid, (uintptr_t)cave5, chk, sizeof(chk)) != 0) {
      plogf("rn5 pid=%d: cave @0x%012" PRIx64 " unreadable", h->pid, cave5);
      return false;
    }
    bool zero = true, ours = true;
    for (size_t i = 0; i < sizeof(chk); i++) {
      if (chk[i] != 0)
        zero = false;
      if ((chk[i] & m[i]) != (c[i] & m[i]))
        ours = false;
    }
    if (!zero && !ours) {
      plogf("rn5 pid=%d: cave @0x%012" PRIx64
            " neither zero nor our own image - abort",
            h->pid, cave5);
      return false;
    }
  }
  /* exec permission for the padding page (idempotent; cave #3 armed it
   * already, but rn5 can be (re-)armed on its own retry path) */
  if (kernel_mprotect(h->pid, (intptr_t)(cave5 & ~(uintptr_t)0xfff), 0x1000,
                      7) != 0) {
    plogf("rn5 pid=%d: mprotect RWX failed (cave page)", h->pid);
    return false;
  }
  if (proc_write_dmap(h->pid, (uintptr_t)cave5, c, sizeof(c)) != 0) {
    plogf("rn5 pid=%d: cave write failed", h->pid);
    return false;
  }
  uint8_t rb[RN5_CAVE_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)cave5, rb, sizeof(rb)) != 0 ||
      memcmp(rb, c, sizeof(c)) != 0) {
    plogf("rn5 pid=%d: cave verify failed", h->pid);
    return false;
  }
  /* zero the diag pair (CNT + MIS) for a fresh run */
  static const uint8_t z16[16] = {0};
  proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + RN5_CNT_OFF), z16, 16);
  h->rn5_cnt_seen = 0;
  h->rn5_mis_seen = 0;
  uint8_t jmp[5];
  int32_t rel = (int32_t)(cave5 - (seam5 + 5));
  jmp[0] = 0xe9;
  memcpy(jmp + 1, &rel, 4);
  if (proc_write_dmap(h->pid, (uintptr_t)seam5, jmp, sizeof(jmp)) != 0) {
    plogf("rn5 pid=%d: seam patch write failed", h->pid);
    return false;
  }
  uint8_t srb[sizeof(jmp)];
  if (proc_read_dmap(h->pid, (uintptr_t)seam5, srb, sizeof(srb)) != 0 ||
      memcmp(srb, jmp, sizeof(jmp)) != 0) {
    plogf("rn5 pid=%d: seam verify failed", h->pid);
    return false;
  }
  h->rn5_seam = seam5;
  memcpy(h->rn5_orig, orig, sizeof(orig));
  h->rn5_ok = true;
  plogf("rn5 pid=%d: converter guard armed (seam 0x%012" PRIx64
        " -> cave 0x%012" PRIx64 ", ret 0x%012" PRIx64
        ", klass 0x%012" PRIx64 ", fake 0x%012" PRIx64 ")",
        h->pid, seam5, cave5, ret5, klass, h->map_ta + RN2_FAKEP_OFF);
  return true;
}
static bool rn5_unarm(struct mono_host *h) {
  if (!h->rn5_ok)
    return true;
  if (proc_write_dmap(h->pid, (uintptr_t)h->rn5_seam, h->rn5_orig,
                      RN5_ORIG_LEN) != 0) {
    plogf("rn5 pid=%d: seam restore FAILED (patch left in place)", h->pid);
    return false;
  }
  uint8_t srb[RN5_ORIG_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)h->rn5_seam, srb, sizeof(srb)) != 0 ||
      memcmp(srb, h->rn5_orig, RN5_ORIG_LEN) != 0) {
    plogf("rn5 pid=%d: seam restore verify failed", h->pid);
    return false;
  }
  /* zero the diag pair too (a stale counter would log a phantom fire on
   * the next arm; the policy slots stay rn2-owned) */
  static const uint8_t z16[16] = {0};
  proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + RN5_CNT_OFF), z16, 16);
  h->rn5_cnt_seen = 0;
  h->rn5_mis_seen = 0;
  h->rn5_ok = false;
  plogf("rn5 pid=%d: converter guard disarmed (seam restored)", h->pid);
  return true;
}

/* cave #4 self-learn: the cave publishes the klass it actually sees at
 * [rax] into RN2_DIAG_KLS_OFF.  When that differs from the expected klass
 * the splice stays inert (passthrough), so adopt the observed klass - the
 * record class produced on the RN side can differ from the one learned
 * from the TrophyAccessor cache.  A sanity gate keeps obviously wrong
 * objects (small boxes, strings, envelopes) from being adopted: the fake
 * field copy must never land outside a real UserRecord. */
static void rn2_tick(struct mono_host *h) {
  /* cave #3 activation counter (diag): the catch hijack actually fired */
  if (h->rn_ok) {
    uint32_t cnt;
    if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + RN3_CNT_OFF), &cnt,
                       sizeof(cnt)) == 0 && cnt != h->rn3_cnt_seen) {
      plogf("rn pid=%d: catch hijack fired %u time(s)", h->pid, cnt);
      h->rn3_cnt_seen = cnt;
    }
  }
  /* cave #5 diag: converter activations + non-matching klass at sub_750
   * (must report even when the splice is down - the guard covers the
   * deliver/NID paths that never touch the splice seam) */
  if (h->rn5_ok) {
    uint32_t cnt;
    if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + RN5_CNT_OFF), &cnt,
                       sizeof(cnt)) == 0 && cnt != h->rn5_cnt_seen) {
      plogf("rn5 pid=%d: converter guard fired %u time(s)", h->pid, cnt);
      h->rn5_cnt_seen = cnt;
    }
    uint64_t mis;
    if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + RN5_MIS_OFF), &mis,
                       sizeof(mis)) == 0 && mis != 0 &&
        mis != h->rn5_mis_seen) {
      plogf("rn5 pid=%d: converter MISMATCH klass 0x%012" PRIx64
            " (exp 0x%012" PRIx64 ")",
            h->pid, mis, h->rn2_exp);
      h->rn5_mis_seen = mis;
    }
  }
  if (!h->rn2_ok)
    return;
  /* cave #4 mismatch diag: the unwrap handed back a non-UserRecord */
  {
    uint64_t mis;
    if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + RN2_DIAG_MIS_OFF),
                       &mis, sizeof(mis)) == 0 && mis != 0 &&
        mis != h->rn2_mis_seen) {
      plogf("rn2 pid=%d: splice MISMATCH klass 0x%012" PRIx64
            " (exp 0x%012" PRIx64 ")",
            h->pid, mis, h->rn2_exp);
      h->rn2_mis_seen = mis;
    }
  }
  uint64_t seen[2]; /* [0] = KLS, [1] = OBJ (adjacent slots) */
  if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + RN2_DIAG_KLS_OFF), seen,
                     sizeof(seen)) != 0 ||
      seen[0] == 0 || seen[0] == h->rn2_kls_seen)
    return;
  h->rn2_kls_seen = seen[0];
  plogf("rn2 pid=%d: splice saw klass 0x%012" PRIx64 " obj 0x%012" PRIx64
        " (exp 0x%012" PRIx64 ")",
        h->pid, seen[0], seen[1], h->rn2_exp);
  if (seen[0] == h->rn2_exp)
    return;
  /* sanity: obj+0x10.. must decode as a UserRecord-shaped payload */
  uint8_t f[0x24];
  if (seen[1] == 0 ||
      proc_read_dmap(h->pid, (uintptr_t)(seen[1] + 0x10), f, sizeof(f)) != 0) {
    plogf("rn2 pid=%d: object unreadable - klass NOT adopted", h->pid);
    return;
  }
  int32_t pt, gd, sv, br, lvl, prg, tier;
  memcpy(&pt, f + 0x08, 4);  /* obj+0x18 */
  memcpy(&gd, f + 0x0c, 4);  /* obj+0x1c */
  memcpy(&sv, f + 0x10, 4);  /* obj+0x20 */
  memcpy(&br, f + 0x14, 4);  /* obj+0x24 */
  memcpy(&lvl, f + 0x18, 4); /* obj+0x28 */
  memcpy(&prg, f + 0x1c, 4); /* obj+0x2c */
  memcpy(&tier, f + 0x20, 4);/* obj+0x30 */
  bool sane = pt >= 0 && gd >= 0 && sv >= 0 && br >= 0 && lvl >= 0 &&
              lvl <= 10000 && prg >= 0 && prg <= 100 && tier >= 0 &&
              tier <= 10;
  if (!sane) {
    plogf("rn2 pid=%d: fields pt=%d gd=%d sv=%d br=%d lvl=%d prg=%d "
          "tier=%d look wrong - klass NOT adopted",
          h->pid, pt, gd, sv, br, lvl, prg, tier);
    return;
  }
  if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + RN2_EXP_OFF), &seen[0],
                      8) == 0) {
    h->rn2_exp = seen[0];
    plogf("rn2 pid=%d: expected klass adopted -> 0x%012" PRIx64
          " (next GetUserRecord gets the fake fields)",
          h->pid, seen[0]);
  }
}

static bool rn_unarm(struct mono_host *h) {
  /* disarm in reverse order: the converter guard first (it shares the
   * splice's EXP/FAKEP slots - rn2_unarm zeroes them), then the splice,
   * then the catch hijack; a failed restore must not skip the others */
  bool ok = rn5_unarm(h);
  if (!rn2_unarm(h))
    ok = false;
  if (!h->rn_ok)
    return ok;
  if (proc_write_dmap(h->pid, (uintptr_t)h->rn_seam, h->rn_orig,
                      RN_CATCH_LEN) != 0) {
    plogf("rn pid=%d: seam restore FAILED (patch left in place)", h->pid);
    return false;
  }
  uint8_t srb[RN_CATCH_LEN];
  if (proc_read_dmap(h->pid, (uintptr_t)h->rn_seam, srb, sizeof(srb)) != 0 ||
      memcmp(srb, h->rn_orig, RN_CATCH_LEN) != 0) {
    plogf("rn pid=%d: seam restore verify failed", h->pid);
    return false;
  }
  static const uint64_t zero8 = 0;
  proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + UR_RN_PTR_OFF), &zero8, 8);
  h->rn_slot_cur = 0;
  h->rn_ok = false;
  plogf("rn pid=%d: RN catch hijack disarmed (seam restored)", h->pid);
  return ok;
}

/* push the effective fake values into the block the cave reads */
static void mf_set_fake(struct mono_host *h, const int32_t v[CF_SLOTS]) {
  if (!h->mf_ok || memcmp(h->mf_cur, v, sizeof(h->mf_cur)) == 0)
    return;
  if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + MERGE_BLOCK_OFF), v,
                      7 * sizeof(int32_t)) != 0)
    return; /* keep the old block; the next tick retries */
  memcpy(h->mf_cur, v, sizeof(h->mf_cur));
  h->mf_any = false;
  for (int i = 0; i < CF_SLOTS; i++)
    h->mf_any = h->mf_any || v[i] != 0;
}

static void mf_restore(struct mono_host *h) {
  if (!h->mf_ok)
    return;
  /* neutralize the block first (off everywhere), then the seam: new
   * entries run the original path; threads already inside the cave
   * still run it (bytes stay, jmp-back target untouched) */
  /* 7 slot dwords + acc pad + the qword acc ptr slot: the cave must
   * never see a stale/garbage pointer there (R25) */
  static const int32_t zero_block[CF_SLOTS + 3] = {0};
  proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + MERGE_BLOCK_OFF),
                  zero_block, sizeof(zero_block));
  if (proc_write_dmap(h->pid, (uintptr_t)h->mf_seam, h->mf_orig,
                      sizeof(h->mf_orig)) == 0)
    plogf("mf pid=%d: seam restored", h->pid);
  else
    plogf("mf pid=%d: seam restore FAILED", h->pid);
  h->mf_ok = false;
  h->mf_seam = 0;
  memset(h->mf_cur, 0, sizeof(h->mf_cur));
  h->mf_acc_cur = 0;
  h->mf_acc_ptr = 0;
  h->mf_any = false;
  /* cave #2 shares the block (zeroed above) - restore its seam too */
  if (h->mf2_ok) {
    if (proc_write_dmap(h->pid, (uintptr_t)h->mf2_seam, h->mf2_orig,
                        sizeof(h->mf2_orig)) == 0)
      plogf("mf2 pid=%d: seam restored", h->pid);
    else
      plogf("mf2 pid=%d: seam restore FAILED", h->pid);
    h->mf2_ok = false;
    h->mf2_seam = 0;
  }
}

/* ------------------------------------------------------------------ */
/* 0.6 slot-hook: PLT redirect at the GetOrCreate funnels (Дополнение 7) */
/*                                                                      */
/* The .bss slots TA_SLOT_UR / TA_SLOT_TR are the ONE choke-point each  */
/* for UserRecord / TitleRecord creation (8 call sites each).  The      */
/* stubs below live in the TA .text RX tail (2026-11-22 rebuild-proof   */
/* migration; see fake_offsets.h) and do: counter++, align the stack,   */
/* call [SH_ORIG_*], then - only when the result is non-null, its       */
/* klass matches and enable is set - rep-copy the effective fake image  */
/* fields.  The cache stores the SAME object, so the fake is born into  */
/* the cache: no external heap race, no monitoring loop.  Volatile-only */
/* registers (rax/r10/r11/rsi/rdi/rcx), DF is clear at call boundaries  */
/* (SysV), and the sub rsp,8 keeps the original body's stack alignment. */
/* The klass compare reads TA's own runtime-filled slot (RVA_UR_KLASS_  */
/* SLOT) for UR and the engine-written SH_KLS_TR for TR (0 = inert), so */
/* a wrong funnel mapping degrades to a no-op, never to a bad write.    */

static uint8_t sh_ur_stub[0x80];
static uint8_t sh_tr_stub[0x70];
/* emitted lengths (sh_build_stubs): the arrays are rounded up to a
 * power-friendly size, but write/read-back must touch EXACTLY what was
 * emitted - UR 0x78 emitted in a 0x80 slot and the trailing zero tail
 * of the array overlaps the TR stub's RX-tail slot (SH_TR_CODE_OFF =
 * 0x75D80) if written blindly. */
static size_t sh_ur_len, sh_tr_len;
static bool sh_built;

/* rip-relative disp32 helper: every address is module-relative, the
 * mapbase cancels out, so the same bytes arm every host */
#define SH_RIP32(buf, o, target, stub_off)                                     \
  do {                                                                         \
    int32_t sh_d_ = (int32_t)((int64_t)(target) -                              \
                              (int64_t)((stub_off) + (o) + 4));                \
    memcpy((buf) + (o), &sh_d_, 4);                                            \
    (o) += 4;                                                                  \
  } while (0)

/* same, for the 83 /7 ib forms (cmp [rip+d32], imm8): the imm8 sits
 * AFTER the disp32, so the displacement resolves against the END of
 * the whole instruction - one byte further than SH_RIP32 assumes.
 * Using SH_RIP32 there reads [target+1] (bytes 1..3 of the dword plus
 * the next field's low byte) - for the enable gate that meant "always
 * zero".  Every imm8 form in the stubs MUST use this macro. */
#define SH_RIP32I(buf, o, target, stub_off)                                    \
  do {                                                                         \
    int32_t sh_d_ = (int32_t)((int64_t)(target) -                              \
                              (int64_t)((stub_off) + (o) + 5));                \
    memcpy((buf) + (o), &sh_d_, 4);                                            \
    (o) += 4;                                                                  \
  } while (0)

/* same, for the C7 /0 id32 form (mov dword [rip+d32],imm32): the imm32
 * (4B) sits after the disp32, so rip resolves 8 past the disp32
 * position (insn total 10 = 2 opcode + 4 disp + 4 imm). */
#define SH_RIP32W(buf, o, target, stub_off)                                    \
  do {                                                                         \
    int32_t sh_d_ = (int32_t)((int64_t)(target) -                              \
                              (int64_t)((stub_off) + (o) + 8));                \
    memcpy((buf) + (o), &sh_d_, 4);                                            \
    (o) += 4;                                                                  \
  } while (0)

static void sh_build_stubs(void) {
  size_t o, j0, j1, j2, j3, j4, j5, done;

  /* ---- UserRecord stub ---- */
  o = 0;
  sh_ur_stub[o++] = 0xFF;
  sh_ur_stub[o++] = 0x05; /* inc dword [rip+SH_CNT_UR] */
  SH_RIP32(sh_ur_stub, o, SH_CNT_UR, SH_UR_CODE_OFF);
  sh_ur_stub[o++] = 0x48;
  sh_ur_stub[o++] = 0x83;
  sh_ur_stub[o++] = 0xEC;
  sh_ur_stub[o++] = 0x08; /* sub rsp,8 - keep the body's alignment */
  sh_ur_stub[o++] = 0xFF;
  sh_ur_stub[o++] = 0x15; /* call qword [rip+SH_ORIG_UR] */
  SH_RIP32(sh_ur_stub, o, SH_ORIG_UR, SH_UR_CODE_OFF);
  sh_ur_stub[o++] = 0x48;
  sh_ur_stub[o++] = 0x85;
  sh_ur_stub[o++] = 0xC0; /* test rax,rax */
  /* gate order: enable is checked BEFORE the [rax] deref, plus two rax
   * plausibility guards - while inert the stub is a pure trampoline
   * (zero game-visible reads), and a wrong funnel mapping degrades to
   * a passthrough even while enabled (garbage rax never derefs) */
  j0 = o;
  sh_ur_stub[o++] = 0x74;
  sh_ur_stub[o++] = 0; /* je done (null result) */
  sh_ur_stub[o++] = 0x83;
  sh_ur_stub[o++] = 0x3D; /* cmp dword [rip+SH_EN_UR],0 - imm8 AFTER the
                           * disp32: must use SH_RIP32I */
  SH_RIP32I(sh_ur_stub, o, SH_EN_UR, SH_UR_CODE_OFF);
  sh_ur_stub[o++] = 0x00;
  j1 = o;
  sh_ur_stub[o++] = 0x74;
  sh_ur_stub[o++] = 0; /* je done (fake disabled -> pure trampoline) */
  sh_ur_stub[o++] = 0xA8;
  sh_ur_stub[o++] = 0x07; /* test al,7 - mono objects are 8-aligned */
  j2 = o;
  sh_ur_stub[o++] = 0x75;
  sh_ur_stub[o++] = 0; /* jne done (rax is not an object) */
  sh_ur_stub[o++] = 0x48;
  sh_ur_stub[o++] = 0x3D;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[o++] = 0x10;
  sh_ur_stub[o++] = 0x00; /* cmp rax,0x100000 (floor) */
  j3 = o;
  sh_ur_stub[o++] = 0x72;
  sh_ur_stub[o++] = 0; /* jb done (rax implausible) */
  sh_ur_stub[o++] = 0x4C;
  sh_ur_stub[o++] = 0x8B;
  sh_ur_stub[o++] = 0x50;
  sh_ur_stub[o++] = 0x00; /* mov r10,[rax] - klass */
  sh_ur_stub[o++] = 0x4C;
  sh_ur_stub[o++] = 0x3B;
  sh_ur_stub[o++] = 0x15; /* cmp r10,[rip+RVA_UR_KLASS_SLOT] */
  SH_RIP32(sh_ur_stub, o, RVA_UR_KLASS_SLOT, SH_UR_CODE_OFF);
  j4 = o;
  sh_ur_stub[o++] = 0x75;
  sh_ur_stub[o++] = 0; /* jne done (not a UserRecord) */
  /* real-capture (37B): stash the genuine +0x18..+0x33 (28B) into
   * SH_REAL_UR and raise SH_CAP_UR BEFORE the fake copy - the payload
   * walk picks it up and writes real.json.  Flag-gated (once per fresh
   * birth); rax is only read, rsi/rdi/rcx are re-initialised by the
   * fake copy below. */
  sh_ur_stub[o++] = 0x83;
  sh_ur_stub[o++] = 0x3D; /* cmp dword [rip+SH_CAP_UR],0 */
  SH_RIP32I(sh_ur_stub, o, SH_CAP_UR, SH_UR_CODE_OFF);
  sh_ur_stub[o++] = 0x00;
  j5 = o;
  sh_ur_stub[o++] = 0x75;
  sh_ur_stub[o++] = 0; /* jne skip (already captured) */
  sh_ur_stub[o++] = 0x48;
  sh_ur_stub[o++] = 0x8D;
  sh_ur_stub[o++] = 0x70;
  sh_ur_stub[o++] = 0x18; /* lea rsi,[rax+0x18] */
  sh_ur_stub[o++] = 0x48;
  sh_ur_stub[o++] = 0x8D;
  sh_ur_stub[o++] = 0x3D; /* lea rdi,[rip+SH_REAL_UR] */
  SH_RIP32(sh_ur_stub, o, SH_REAL_UR, SH_UR_CODE_OFF);
  sh_ur_stub[o++] = 0xB9;
  sh_ur_stub[o++] = 28;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[o++] = 0x00; /* mov ecx,28 */
  sh_ur_stub[o++] = 0xF3;
  sh_ur_stub[o++] = 0xA4; /* rep movsb (the real 28B) */
  sh_ur_stub[o++] = 0xC7;
  sh_ur_stub[o++] = 0x05; /* mov dword [rip+SH_CAP_UR],1 */
  SH_RIP32W(sh_ur_stub, o, SH_CAP_UR, SH_UR_CODE_OFF);
  sh_ur_stub[o++] = 0x01;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[j5 + 1] = (uint8_t)(o - (j5 + 2));
  sh_ur_stub[o++] = 0x48;
  sh_ur_stub[o++] = 0x8D;
  sh_ur_stub[o++] = 0x35; /* lea rsi,[rip+SH_FAKE_UR] */
  SH_RIP32(sh_ur_stub, o, SH_FAKE_UR, SH_UR_CODE_OFF);
  sh_ur_stub[o++] = 0x48;
  sh_ur_stub[o++] = 0x8D;
  sh_ur_stub[o++] = 0x78;
  sh_ur_stub[o++] = 0x18; /* lea rdi,[rax+0x18] */
  sh_ur_stub[o++] = 0xB9;
  sh_ur_stub[o++] = 28;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[o++] = 0x00;
  sh_ur_stub[o++] = 0x00; /* mov ecx,28 */
  sh_ur_stub[o++] = 0xF3;
  sh_ur_stub[o++] = 0xA4; /* rep movsb (28B: pt/gd/sv/br + lvl/prog/tier,
                           * block is pre-permuted to record order) */
  done = o;
  sh_ur_stub[j0 + 1] = (uint8_t)(done - (j0 + 2));
  sh_ur_stub[j1 + 1] = (uint8_t)(done - (j1 + 2));
  sh_ur_stub[j2 + 1] = (uint8_t)(done - (j2 + 2));
  sh_ur_stub[j3 + 1] = (uint8_t)(done - (j3 + 2));
  sh_ur_stub[j4 + 1] = (uint8_t)(done - (j4 + 2));
  sh_ur_stub[o++] = 0x48;
  sh_ur_stub[o++] = 0x83;
  sh_ur_stub[o++] = 0xC4;
  sh_ur_stub[o++] = 0x08; /* add rsp,8 */
  sh_ur_stub[o++] = 0xC3;
  if (o > sizeof(sh_ur_stub))
    return; /* cannot happen (115B); keeps the array sized honestly */
  sh_ur_len = o; /* exact emitted size - sh_try_locked writes/verifies
                  * only these bytes (the array tail overlaps the TR
                  * stub's slot and must never reach the host) */

  /* ---- TitleRecord stub (inert until SH_KLS_TR != 0) ---- */
  o = 0;
  sh_tr_stub[o++] = 0xFF;
  sh_tr_stub[o++] = 0x05; /* inc dword [rip+SH_CNT_TR] */
  SH_RIP32(sh_tr_stub, o, SH_CNT_TR, SH_TR_CODE_OFF);
  sh_tr_stub[o++] = 0x48;
  sh_tr_stub[o++] = 0x83;
  sh_tr_stub[o++] = 0xEC;
  sh_tr_stub[o++] = 0x08; /* sub rsp,8 */
  sh_tr_stub[o++] = 0xFF;
  sh_tr_stub[o++] = 0x15; /* call qword [rip+SH_ORIG_TR] */
  SH_RIP32(sh_tr_stub, o, SH_ORIG_TR, SH_TR_CODE_OFF);
  sh_tr_stub[o++] = 0x48;
  sh_tr_stub[o++] = 0x85;
  sh_tr_stub[o++] = 0xC0; /* test rax,rax */
  /* same gate order as UR; the SH_KLS_TR==0 gate (= inert) also exits
   * before the deref, so a disabled TR hook never touches game memory */
  j0 = o;
  sh_tr_stub[o++] = 0x74;
  sh_tr_stub[o++] = 0; /* je done (null result) */
  sh_tr_stub[o++] = 0x83;
  sh_tr_stub[o++] = 0x3D; /* cmp dword [rip+SH_EN_TR],0 */
  SH_RIP32I(sh_tr_stub, o, SH_EN_TR, SH_TR_CODE_OFF);
  sh_tr_stub[o++] = 0x00;
  j1 = o;
  sh_tr_stub[o++] = 0x74;
  sh_tr_stub[o++] = 0; /* je done */
  sh_tr_stub[o++] = 0x48;
  sh_tr_stub[o++] = 0x83;
  sh_tr_stub[o++] = 0x3D; /* cmp qword [rip+SH_KLS_TR],0 */
  SH_RIP32I(sh_tr_stub, o, SH_KLS_TR, SH_TR_CODE_OFF);
  sh_tr_stub[o++] = 0x00;
  j2 = o;
  sh_tr_stub[o++] = 0x74;
  sh_tr_stub[o++] = 0; /* je done (klass not taught yet) */
  sh_tr_stub[o++] = 0xA8;
  sh_tr_stub[o++] = 0x07; /* test al,7 */
  j3 = o;
  sh_tr_stub[o++] = 0x75;
  sh_tr_stub[o++] = 0; /* jne done */
  sh_tr_stub[o++] = 0x48;
  sh_tr_stub[o++] = 0x3D;
  sh_tr_stub[o++] = 0x00;
  sh_tr_stub[o++] = 0x00;
  sh_tr_stub[o++] = 0x10;
  sh_tr_stub[o++] = 0x00; /* cmp rax,0x100000 */
  j4 = o;
  sh_tr_stub[o++] = 0x72;
  sh_tr_stub[o++] = 0; /* jb done */
  sh_tr_stub[o++] = 0x4C;
  sh_tr_stub[o++] = 0x8B;
  sh_tr_stub[o++] = 0x50;
  sh_tr_stub[o++] = 0x00; /* mov r10,[rax] */
  sh_tr_stub[o++] = 0x4C;
  sh_tr_stub[o++] = 0x3B;
  sh_tr_stub[o++] = 0x15; /* cmp r10,[rip+SH_KLS_TR] */
  SH_RIP32(sh_tr_stub, o, SH_KLS_TR, SH_TR_CODE_OFF);
  j5 = o;
  sh_tr_stub[o++] = 0x75;
  sh_tr_stub[o++] = 0; /* jne done */
  sh_tr_stub[o++] = 0x48;
  sh_tr_stub[o++] = 0x8D;
  sh_tr_stub[o++] = 0x35; /* lea rsi,[rip+SH_FAKE_TR] */
  SH_RIP32(sh_tr_stub, o, SH_FAKE_TR, SH_TR_CODE_OFF);
  sh_tr_stub[o++] = 0x48;
  sh_tr_stub[o++] = 0x8D;
  sh_tr_stub[o++] = 0x78;
  sh_tr_stub[o++] = 0x20; /* lea rdi,[rax+0x20] */
  sh_tr_stub[o++] = 0xB9;
  sh_tr_stub[o++] = 20;
  sh_tr_stub[o++] = 0x00;
  sh_tr_stub[o++] = 0x00;
  sh_tr_stub[o++] = 0x00; /* mov ecx,20 */
  sh_tr_stub[o++] = 0xF3;
  sh_tr_stub[o++] = 0xA4; /* rep movsb (pt gd sv br progress) */
  sh_tr_stub[o++] = 0x44;
  sh_tr_stub[o++] = 0x8B;
  sh_tr_stub[o++] = 0x1D; /* mov r11d,[rip+SH_HID_TR] */
  SH_RIP32(sh_tr_stub, o, SH_HID_TR, SH_TR_CODE_OFF);
  sh_tr_stub[o++] = 0x44;
  sh_tr_stub[o++] = 0x88;
  sh_tr_stub[o++] = 0x58;
  sh_tr_stub[o++] = 0x34; /* mov [rax+0x34],r11b (byte store) */
  done = o;
  sh_tr_stub[j0 + 1] = (uint8_t)(done - (j0 + 2));
  sh_tr_stub[j1 + 1] = (uint8_t)(done - (j1 + 2));
  sh_tr_stub[j2 + 1] = (uint8_t)(done - (j2 + 2));
  sh_tr_stub[j3 + 1] = (uint8_t)(done - (j3 + 2));
  sh_tr_stub[j4 + 1] = (uint8_t)(done - (j4 + 2));
  sh_tr_stub[j5 + 1] = (uint8_t)(done - (j5 + 2));
  sh_tr_stub[o++] = 0x48;
  sh_tr_stub[o++] = 0x83;
  sh_tr_stub[o++] = 0xC4;
  sh_tr_stub[o++] = 0x08; /* add rsp,8 */
  sh_tr_stub[o++] = 0xC3;
  if (o > sizeof(sh_tr_stub))
    return;
  sh_tr_len = o; /* exact emitted size (same reason as sh_ur_len) */

  sh_built = true;
}

/* arm (or retry arming) the slot redirects.  Idempotent and cheap once
 * fully armed (three bool checks).  The stubs are transparent until the
 * ticker raises SH_EN_UR, so arming during the 0.5.2 hold follows the
 * mf-cave regime: code present, values inert. */
static void sh_try_locked(struct mono_host *h) {
  static const uint8_t sig[2][5] = {TA_THUNK_SIG_UR, TA_THUNK_SIG_TR};
  static const uint64_t slot_off[2] = {TA_SLOT_UR, TA_SLOT_TR};
  static const uint64_t thunk_off[2] = {TA_THUNK_UR, TA_THUNK_TR};
  static const uint64_t stub_off[2] = {SH_UR_CODE_OFF, SH_TR_CODE_OFF};
  /* retired RW-page stub addresses (pre-RX-tail payloads): a live host
   * updated without a ShellUI restart still has its slots pointed there */
  static const uint64_t legacy_stub_off[2] = {SH_UR_OFF, SH_TR_OFF};
  static const uint64_t orig_off[2] = {SH_ORIG_UR, SH_ORIG_TR};
  static const char *sh_name[2] = {"UR", "TR"};

  if (h->dead || !h->map_ta)
    return;
  if (h->sh_ok && h->sh_armed[0] && h->sh_armed[1])
    return; /* fully armed - per-tick work happens in sh_push_locked */

  /* zombie/stale vmspace must never see a write (2026-11-15 lesson);
   * fully-armed hosts exit above, so this only runs while arming - the
   * hold branch has no host_sane gate of its own */
  if (!host_sane(h))
    return;

  if (!sh_built)
    sh_build_stubs();
  if (!sh_built)
    return;

  /* thunk sanity: the engine is compiled against one TA build (11.20);
   * a different firmware layout must never get our redirects */
  for (int t = 0; t < 2; t++) {
    uint8_t tb[5];
    if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + thunk_off[t]), tb,
                       sizeof(tb)) != 0 ||
        memcmp(tb, sig[t], sizeof(tb)) != 0) {
      if (!h->sh_sig_logged) {
        h->sh_sig_logged = true;
        plogf("sh pid=%d: thunk @0x%05llx signature mismatch - module "
              "layout differs, slot-hook not installed",
              h->pid, (unsigned long long)thunk_off[t]);
      }
      return;
    }
  }

  if (!h->sh_ok) {
    /* fresh install: neutralize everything the stubs read (the orig
     * slots are written per-slot below) */
    static const uint32_t zero32;
    static const uint64_t zero64;
    static const uint8_t zero28[28];
    static const uint8_t zero20[20];
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_EN_UR), &zero32,
                        4) != 0 ||
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_EN_TR), &zero32,
                        4) != 0 ||
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_KLS_TR), &zero64,
                        8) != 0 ||
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_FAKE_UR), zero28,
                        sizeof(zero28)) != 0 ||
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_FAKE_TR), zero20,
                        sizeof(zero20)) != 0 ||
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_HID_TR), &zero32,
                        4) != 0 ||
        /* real-capture scratch: a fresh install starts the capture cycle
         * from zero (no pending real values, flag down) */
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_REAL_UR), zero28,
                        sizeof(zero28)) != 0 ||
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_CAP_UR), &zero32,
                        4) != 0 ||
        /* counters too: after a re-arm the first fill log line must not
         * show a stale "+N" jump left over from the previous run */
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_CNT_UR), &zero64,
                        8) != 0)
      return; /* unreadable host - retry on the next tick */
    /* no kernel_mprotect anymore (2026-11-22): the stub CODE moved into
     * the .text RX tail (already executable, rebuild-proof - see
     * fake_offsets.h); the data block stays on the RW page where dmap
     * writes do not care about protections */
    /* RX-tail layout guard: the stub areas must read all-zero (fresh
     * module) or already match our own bytes (re-arm on a live host) */
    if (!rx_area_ok(h, h->map_ta + SH_UR_CODE_OFF, sh_ur_stub, sh_ur_len,
                    "sh") ||
        !rx_area_ok(h, h->map_ta + SH_TR_CODE_OFF, sh_tr_stub, sh_tr_len,
                    "sh"))
      return;
    /* write + verify the EXACT emitted lengths: the arrays are padded
     * (0x80/0x70) and the UR array's zero tail would overlap the TR
     * stub's slot and corrupt the read-back compare */
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_UR_CODE_OFF),
                        sh_ur_stub, sh_ur_len) != 0 ||
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_TR_CODE_OFF),
                        sh_tr_stub, sh_tr_len) != 0)
      return;
    {
      uint8_t rb[0x80];
      if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + SH_UR_CODE_OFF), rb,
                         sh_ur_len) != 0 ||
          memcmp(rb, sh_ur_stub, sh_ur_len) != 0)
        return;
    }
    {
      uint8_t rb[0x80];
      if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + SH_TR_CODE_OFF), rb,
                         sh_tr_len) != 0 ||
          memcmp(rb, sh_tr_stub, sh_tr_len) != 0)
        return;
    }
    memset(h->sh_cur, 0, sizeof(h->sh_cur));
    h->sh_en_cur[0] = false;
    h->sh_en_cur[1] = false;
    h->sh_cnt_seen[0] = 0;
    h->sh_cnt_seen[1] = 0;
    h->sh_ok = true;
    plogf("sh pid=%d: RX stubs written (UR @0x%05llx, TR @0x%05llx), "
          "slots pending",
          h->pid, (unsigned long long)SH_UR_CODE_OFF,
          (unsigned long long)SH_TR_CODE_OFF);
  }

  for (int t = 0; t < 2; t++) {
    uint64_t v, stub_va = h->map_ta + stub_off[t], orig;
    uint8_t body[16];
    if (h->sh_armed[t])
      continue;
    if (rd_u64(h->pid, (uintptr_t)(h->map_ta + slot_off[t]), &v) != 0)
      return;
    if (v == stub_va || v == h->map_ta + legacy_stub_off[t]) {
      /* a previous engine run left the redirect live: adopt it (the
       * data block with the saved orig survives in the host).  legacy =
       * a pre-RX-tail payload pointed the slot at the retired RW-page
       * stub (0xFFB00/0xFFB78) - re-point it at the RX-tail stub. */
      if (rd_u64(h->pid, (uintptr_t)(h->map_ta + orig_off[t]), &orig) != 0 ||
          !(orig >= h->map_ta + TA_TEXT_LO && orig < h->map_ta + TA_TEXT_HI)) {
        if (!h->sh_wait_logged) {
          h->sh_wait_logged = true;
          plogf("sh pid=%d: %s slot already redirected but the saved orig "
                "is implausible - leaving the previous stub alone",
                h->pid, sh_name[t]);
        }
        return;
      }
      h->sh_orig[t] = orig;
      if (v != stub_va) {
        if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + slot_off[t]),
                            &stub_va, 8) != 0)
          return;
        {
          uint64_t rb;
          if (rd_u64(h->pid, (uintptr_t)(h->map_ta + slot_off[t]), &rb) != 0 ||
              rb != stub_va)
            return;
        }
        h->sh_armed[t] = true;
        plogf("sh pid=%d: %s legacy slot re-pointed -> RX stub 0x%05llx "
              "(orig 0x%012" PRIx64 ")",
              h->pid, sh_name[t], (unsigned long long)stub_off[t], orig);
        continue;
      }
      h->sh_armed[t] = true;
      plogf("sh pid=%d: %s slot already ours (adopt), orig 0x%012" PRIx64,
            h->pid, sh_name[t], orig);
      continue;
    }
    if (!(v >= h->map_ta + TA_TEXT_LO && v < h->map_ta + TA_TEXT_HI)) {
      /* the AOT image init has not resolved the slot yet (0 / 0xFFFF..)
       * - never redirect an unresolved slot, retry on the next tick */
      if (!h->sh_wait_logged) {
        h->sh_wait_logged = true;
        plogf("sh pid=%d: %s slot unresolved (0x%016llx) - waiting for the "
              "AOT image init",
              h->pid, sh_name[t], (unsigned long long)v);
      }
      return;
    }
    /* the slot holds a plausible body: verify it is readable and log
     * its first bytes once (offline sanity of the funnel mapping) */
    if (proc_read_dmap(h->pid, (uintptr_t)v, body, sizeof(body)) != 0)
      return;
    orig = v;
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + orig_off[t]), &orig,
                        8) != 0)
      return;
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + slot_off[t]), &stub_va,
                        8) != 0)
      return;
    {
      uint64_t rb;
      if (rd_u64(h->pid, (uintptr_t)(h->map_ta + slot_off[t]), &rb) != 0 ||
          rb != stub_va) {
        /* roll back: never leave the slot pointing at a half-installed
         * hook */
        proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + slot_off[t]), &orig,
                        8);
        return;
      }
    }
    h->sh_orig[t] = orig;
    h->sh_armed[t] = true;
    plogf("sh pid=%d: %s slot 0x%05llx -> 0x%012" PRIx64
          " (orig 0x%012" PRIx64 ", body %02x %02x %02x %02x %02x %02x %02x %02x"
          " %02x %02x %02x %02x %02x %02x %02x %02x)",
          h->pid, sh_name[t], (unsigned long long)slot_off[t], stub_va, orig,
          body[0], body[1], body[2], body[3], body[4], body[5], body[6],
          body[7], body[8], body[9], body[10], body[11], body[12], body[13],
          body[14], body[15]);
  }
}

/* mirror the effective fake image into the SH block (the stub copies it
 * over every record born after this tick) + stream the funnel counters */
static void sh_push_locked(struct mono_host *h, const int32_t eff[CF_SLOTS]) {
  if (!h->sh_ok || !h->sh_armed[0])
    return;
  /* eff[] is engine-slot order (0 lvl, 1 prog, 2 tier, 3 pt, 4 gd,
   * 5 sv, 6 br); the stub rep-copies the block verbatim over the fresh
   * record's [+0x18..+0x33], which is RECORD order: pt gd sv br lvl
   * prog tier (fake_offsets.h layout).  Permute here so the stub needs
   * no index logic at runtime. */
  static const uint8_t kUrFieldOrder[CF_SLOTS] = {3, 4, 5, 6, 0, 1, 2};
  int32_t img[CF_SLOTS];
  for (int i = 0; i < CF_SLOTS; i++)
    img[i] = eff[kUrFieldOrder[i]];
  bool want = false;
  for (int i = 0; i < CF_SLOTS; i++)
    want = want || img[i] != 0;
  /* flip order: 1->0 first (records born untouched immediately), 0->1
   * only after the image write landed - a racing stub must never see
   * enable=1 with a half-written image.  A torn image read (enable
   * raised mid-write of the 28 bytes) costs one record with mixed
   * old/new fakes - self-heals on the next creation. */
  if (!want && h->sh_en_cur[0]) {
    static const uint32_t zero32;
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_EN_UR), &zero32,
                        4) == 0)
      h->sh_en_cur[0] = false;
  }
  if (memcmp(h->sh_cur, img, sizeof(h->sh_cur)) != 0) {
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_FAKE_UR), img,
                        sizeof(h->sh_cur)) == 0)
      memcpy(h->sh_cur, img, sizeof(h->sh_cur));
  }
  if (want && !h->sh_en_cur[0]) {
    const uint32_t on = 1;
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_EN_UR), &on, 4) == 0)
      h->sh_en_cur[0] = true;
  }
  /* TR stays inert until a per-title fake exists: SH_EN_TR and
   * SH_KLS_TR are never raised by this engine version */
  /* counters: the funnel event stream - one 8-byte read covers both */
  uint64_t pair;
  if (rd_u64(h->pid, (uintptr_t)(h->map_ta + SH_CNT_UR), &pair) == 0) {
    uint32_t c0 = (uint32_t)(pair & 0xFFFFFFFFu);
    uint32_t c1 = (uint32_t)(pair >> 32);
    if (c0 != h->sh_cnt_seen[0] || c1 != h->sh_cnt_seen[1]) {
      plogf("sh pid=%d: fill UR #%u (+%u), TR #%u (+%u)", h->pid, c0,
            c0 - h->sh_cnt_seen[0], c1, c1 - h->sh_cnt_seen[1]);
      h->sh_cnt_seen[0] = c0;
      h->sh_cnt_seen[1] = c1;
    }
  }
}

/* undo the slot redirects (the block goes inert; values may stay - the
 * stubs become unreachable) */
static void sh_restore(struct mono_host *h) {
  static const uint64_t slot_off[2] = {TA_SLOT_UR, TA_SLOT_TR};
  static const char *sh_name[2] = {"UR", "TR"};

  if (!h->sh_ok)
    return;
  for (int t = 0; t < 2; t++) {
    if (!h->sh_armed[t])
      continue;
    uint64_t orig = h->sh_orig[t];
    if (orig && proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + slot_off[t]),
                                &orig, 8) == 0)
      plogf("sh pid=%d: %s slot restored -> 0x%012" PRIx64, h->pid, sh_name[t],
            orig);
    else if (orig)
      plogf("sh pid=%d: %s slot restore FAILED", h->pid, sh_name[t]);
    h->sh_armed[t] = false;
  }
  {
    static const uint32_t zero32;
    proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_EN_UR), &zero32, 4);
    proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_EN_TR), &zero32, 4);
  }
  h->sh_ok = false;
  h->sh_en_cur[0] = false;
  h->sh_en_cur[1] = false;
  memset(h->sh_cur, 0, sizeof(h->sh_cur));
}

static void restore_host_locked(struct mono_host *h) {
  if (!h->hooked)
    return;
  /* merge-fix: the Execute seam patch lives in the target's .text -
   * undo it even on the cachefake (blob-less) hosts */
  mf_restore(h);
  /* 0.6: undo the slot redirects BEFORE any early return below - a
   * half-disarmed hook must never outlive the restore path */
  sh_restore(h);
  if (!h->blob_va) {
    /* v5-b cachefake host: the cache chain itself was never patched
     * (the merge-fix seam, if any, was undone above) - just forget
     * it (the ticker stops touching it once hooked is false) */
    h->hooked = false;
    h->istate = INS_NONE;
    snprintf(h->note, sizeof(h->note), "restore: cachefake disarmed");
    plog("restore pid=%d: cachefake disarmed (host was never patched)",
         h->pid);
    return;
  }
  if (!host_sane(h)) {
    plog("restore pid=%d: host not sane (zombie/stale), forget host", h->pid);
    h->hooked = false;
    return;
  }
  /* v4 scheme: nothing was patched in .text - just ask the worker thread
   * to exit and forget the host.  The RWX mapping stays (documented).
   * Write goes through PT_IO (dmap writes are banned). */
  ctl_write_u32_pt(h, CTL_THR_CMD, THR_CMD_EXIT);
  h->hooked = false;
  h->istate = INS_NONE;
  snprintf(h->note, sizeof(h->note), "restore: worker exit requested");
  plog("restore pid=%d: worker exit requested (blob mapping left in place)",
       h->pid);
}

/* ------------------------------------------------------------------ */
/* v5-b: live ObjectCache / UserRecord editing                          */
/*                                                                      */
/* NO injection at all: the ticker thread (in THIS payload) walks the    */
/* mono ObjectCache of the TrophyAccessor host from outside via dmap     */
/* reads/writes and rewrites int32 fields of the cached UserRecord       */
/* objects, so every downstream reader sees a consistent fake.           */
/* Level/progress/tier are recomputed from the trophy counts with the    */
/* official 2020-10 curve (15/30/90/300 pts; verified 20640 -> 212/66%). */
/* Off-slot semantics: turning a slot off stops ENFORCING it; the value   */
/* written earlier stays until the record is re-fetched from PSN (cache  */
/* expiry rebuilds the object with real data) or the slot goes on again. */

struct cf_state {
  bool on[CF_SLOTS];     /* slot fake active                            */
  int32_t val[CF_SLOTS]; /* fake value                                  */
  /* v0.4.9 transient revert intent - never persisted (config_save
   * serializes only auto/acc/on/val).  revert[i] is armed when slot i
   * goes on->off; the next full walk writes the preserved real value
   * (the persisted g_real store, real.json) back into every live
   * UserRecord and rev_done[i]
   * (per-apply scratch, filled by the walks) reports success back to
   * cf_apply_all, which then clears the intent.  Without this "real"
   * only stopped ENFORCING: the fake stayed in the object and every
   * later snapshot read it back as "real" (the "real profile shows
   * fake values" bug of 2026-11-15). */
  bool revert[CF_SLOTS];
  bool rev_done[CF_SLOTS];
  uint64_t klass_ur;     /* learned UserRecord klass (0 = not yet)      */
  bool auto_calc;        /* keep lvl/prog/tier recomputed from counts   */
  int32_t last_lvl, last_prog, last_tier;
  uint32_t ticks;
  char err[128];
};

static struct cf_state g_cf;
/* slot 7: intent to store an AccountId string into merged records
 * (block pad @+28).  Guarded by g_cf_mtx; the pad is raised only while
 * a fresh live-key pointer has been written this tick (mf_acc_ptr). */
static bool g_acc_want;
/* cave #3 intent: while set, the ticker publishes the live fake
 * UserRecord pointer into UR_RN_PTR_OFF every tick and keeps running
 * even when no other slot is active */
static volatile bool g_rn_want;
/* true while any host merge-fix block carries a nonzero value - keeps
 * one final ticker pass running after the last slot goes off (to write
 * the neutral block back) */
static bool g_mf_live;
static pthread_mutex_t g_cf_mtx = PTHREAD_MUTEX_INITIALIZER;

/* slot -> UserRecord field offset (fake_offsets.h) */
static const uint64_t kCfOff[CF_SLOTS] = {
    UR_LEVEL,          UR_PROGRESS,       UR_TIER,
    UR_NUMUNLOCKED_PT, UR_NUMUNLOCKED_GD, UR_NUMUNLOCKED_SV,
    UR_NUMUNLOCKED_BR};

/* points to go FROM level L to L+1 (2020-10-07 blog table; past 999 the
 * cost keeps growing by 45/level - psnprofiles "steadily increases") */
static uint64_t cf_width_of(uint32_t lvl) {
  if (lvl < 100)
    return 60;
  if (lvl < 200)
    return 90;
  if (lvl < 300)
    return 450;
  if (lvl < 400)
    return 900;
  if (lvl < 500)
    return 1350;
  if (lvl < 600)
    return 1800;
  if (lvl < 700)
    return 2250;
  if (lvl < 800)
    return 2700;
  if (lvl < 900)
    return 3150;
  if (lvl < 999)
    return 3600;
  return 3600 + (uint64_t)(lvl - 999) * 45;
}

/* tier by level - 2022 "Level tiers" (fandom "Current system"; the ten
 * icons in assets/tier-*.png are bound to these exact ranges):
 *   1-99 B1, 100-199 B2, 200-299 B3, 300-399 S1, 400-499 S2, 500-599 S3,
 *   600-699 G1, 700-799 G2, 800-998 G3, 999 platinum (exactly 999).
 * The FIELD stays 1-based, 0 = disable/unknown (user-confirmed after the
 * R26 matrix: tier does not cause the crashes; tier 0 renders NO badge
 * in the trophy app, the tile badge always derives from the level
 * alone). */
static int32_t cf_tier_of(uint32_t lvl) {
  if (lvl == 0)
    return 0;
  if (lvl >= 999)
    return 10;
  if (lvl >= 800)
    return 9;
  return (int32_t)(lvl / 100) + 1;
}

/* raw points -> level/progress.  width(L) is the cost of the transition
 * OUT of L, so level 1 starts with the whole budget.  User-verified:
 * 20640 pts -> 99*60 + 100*90 = 14940 -> level 200, rest 5700 ->
 * 12*450 = 5400 -> level 212, 300/450 = 66%. */
static void cf_calc_pts(uint64_t pts, int32_t *lvl, int32_t *prog) {
  uint32_t l = 1;
  while (l < CF_LEVEL_CAP) {
    uint64_t w = cf_width_of(l);
    if (pts < w)
      break;
    pts -= w;
    l++;
  }
  *lvl = (int32_t)l;
  *prog = (int32_t)(pts * 100 / cf_width_of(l));
  if (*prog > 100)
    *prog = 100;
}

/* trophy counts -> points -> level/progress/tier */
static void cf_calc_counts(int64_t pt, int64_t gd, int64_t sv, int64_t br,
                           int32_t *lvl, int32_t *prog, int32_t *tier) {
  if (pt < 0)
    pt = 0;
  if (gd < 0)
    gd = 0;
  if (sv < 0)
    sv = 0;
  if (br < 0)
    br = 0;
  uint64_t pts = (uint64_t)pt * TROPHY_PTS_PLATINUM +
                 (uint64_t)gd * TROPHY_PTS_GOLD +
                 (uint64_t)sv * TROPHY_PTS_SILVER +
                 (uint64_t)br * TROPHY_PTS_BRONZE;
  cf_calc_pts(pts, lvl, prog);
  *tier = cf_tier_of((uint32_t)*lvl);
}

/* ------------------------------------------------------------------ */
/* Profile settings persistence (LOG_DIR/config.json)                    */

#define CONFIG_PATH LOG_DIR "/config.json"
/* singleton pidfiles are selected at runtime by the variant switch:
 * g_pidfile_path (top of this file) starts as LOG_DIR "/engine.pid"
 * for the full build; ti_fake_set_variant(1) retargets it to
 * engine-auto.pid for the auto build (see the guard block below) */

/* serialize the fake state (slots + auto recalc + accountId flag) so the
 * profile survives payload restarts - applied again on every start, no
 * matter whether the payload was launched manually or by an autoloader.
 * Written atomically (tmp + rename) on every state change. */
/* config_save runs on every HTTP command thread (/set /real /calc /auto
 * /restore) - serialize the tmp+rename pair, otherwise a concurrent save
 * renames the shared tmp file out from under another caller and its rename
 * fails with ENOENT (observed 2026-11-15 during rapid /set bursts). */
static pthread_mutex_t g_config_mtx = PTHREAD_MUTEX_INITIALIZER;

static void config_save(void) {
  struct cf_state st;
  pthread_mutex_lock(&g_cf_mtx);
  st = g_cf;
  bool acc = g_acc_want;
  pthread_mutex_unlock(&g_cf_mtx);

  pthread_mutex_lock(&g_config_mtx);
  char tmp[64];
  snprintf(tmp, sizeof(tmp), "%s.tmp", CONFIG_PATH);
  FILE *f = fopen(tmp, "w");
  if (!f) {
    plog("config_save: cannot write %s (errno=%d)", tmp, errno);
    pthread_mutex_unlock(&g_config_mtx);
    return;
  }
  fprintf(f, "{\"auto\":%s,\"acc\":%s,\"isa\":%s,\"slots\":[",
          st.auto_calc ? "true" : "false", acc ? "true" : "false",
          g_isa_want ? "true" : "false");
  for (int i = 0; i < CF_SLOTS; i++)
    fprintf(f, "%s{\"i\":%d,\"on\":%s,\"val\":%d}", i ? "," : "", i,
            st.on[i] ? "true" : "false", st.val[i]);
  fprintf(f, "]}\n");
  fclose(f);
  if (rename(tmp, CONFIG_PATH) != 0)
    plog("config_save: rename failed (errno=%d)", errno);
  pthread_mutex_unlock(&g_config_mtx);
}

/* tiny reader for the config written by config_save(): a boolean "auto",
 * a boolean "acc", a boolean "isa" (re-apply the IsServerAvailable stub
 * after the init marker; default off - the stub is kstuff's job) and a
 * slots array of {"i":N,"on":B,"val":N} objects.  Unknown fields are
 * ignored (e.g. the 0.5.1 "grace" seconds key, or the 1.0.4-retired
 * "earlyfake" flag - a leftover "earlyfake":true in an old config.json
 * stays harmless and disappears on the next config_save); a missing file
 * leaves the defaults (everything off, isa off).  Called once at engine
 * start. */
static void config_load(void) {
  FILE *f = fopen(CONFIG_PATH, "r");
  if (!f)
    return; /* first boot: defaults */
  char buf[2048];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = 0;

  bool auto_calc = false, acc = false;
  bool on[CF_SLOTS] = {false};
  int32_t val[CF_SLOTS] = {0};

  const char *p = strstr(buf, "\"auto\"");
  if (p && (p = strchr(p + 6, ':')))
    auto_calc = (strncmp(p + 1, "true", 4) == 0);
  p = strstr(buf, "\"acc\"");
  if (p && (p = strchr(p + 5, ':')))
    acc = (strncmp(p + 1, "true", 4) == 0);
  p = strstr(buf, "\"isa\"");
  if (p && (p = strchr(p + 5, ':')))
    g_isa_want = (strncmp(p + 1, "true", 4) == 0);

  int n_on = 0;
  p = strstr(buf, "\"slots\"");
  if (p && (p = strchr(p, '['))) {
    const char *end = strchr(p, ']');
    p++;
    for (int guard = 0; guard < CF_SLOTS * 2 && (!end || p < end); guard++) {
      const char *obj = strchr(p, '{');
      if (!obj)
        break;
      const char *e = strchr(obj, '}');
      if (!e)
        break;
      const char *q = strstr(obj, "\"i\"");
      int idx = -1;
      if (q && q < e && (q = strchr(q + 3, ':')) && q < e)
        idx = (int)strtol(q + 1, NULL, 10);
      q = strstr(obj, "\"on\"");
      if (q && q < e && (q = strchr(q + 4, ':')) && q < e &&
          strncmp(q + 1, "true", 4) == 0 && idx >= 0 && idx < CF_SLOTS) {
        on[idx] = true;
        n_on++;
      }
      q = strstr(obj, "\"val\"");
      if (q && q < e && (q = strchr(q + 5, ':')) && q < e && idx >= 0 &&
          idx < CF_SLOTS)
        val[idx] = (int32_t)strtol(q + 1, NULL, 10);
      p = e + 1;
    }
  }

  /* same clamps as cmd_set(): a hand-edited or corrupted config.json
   * must not feed insane values straight into UserRecord fields
   * (audit 2026-11-14).  1.0.4: a level/tier slot enabled with a
   * non-positive value is the same class of corruption (the web Apply
   * once turned an empty level field into on=true,val=0) - PSN levels
   * start at 1 and tier is 1..10, and 0 is the "field not filled"
   * marker real_learn already filters, so force the slot off instead of
   * letting a broken profile reach the UI. */
  for (int i = 0; i < CF_SLOTS; i++) {
    if (val[i] < 0)
      val[i] = 0;
    if (i == CF_SLOT_LEVEL && val[i] > 9999)
      val[i] = 9999;
    if (i == CF_SLOT_PROG && val[i] > 100)
      val[i] = 100;
    if (i == CF_SLOT_TIER && val[i] > 10)
      val[i] = 10;
    if (i >= CF_SLOT_PT && val[i] > 100000)
      val[i] = 100000;
    if (on[i] && (i == CF_SLOT_LEVEL || i == CF_SLOT_TIER) && val[i] < 1) {
      on[i] = false;
      n_on--;
      plog("config: slot %d (%s) enabled with val=%d - forced off "
           "(level/tier start at 1)",
           i, i == CF_SLOT_LEVEL ? "level" : "tier", val[i]);
    }
  }

  pthread_mutex_lock(&g_cf_mtx);
  g_acc_want = acc;
  /* v0.7 fix: the parsed auto flag was logged but never stored - the
   * auto-recalc setting was silently lost on every engine restart */
  g_cf.auto_calc = auto_calc;
  for (int i = 0; i < CF_SLOTS; i++) {
    g_cf.on[i] = on[i];
    g_cf.val[i] = val[i];
  }
  pthread_mutex_unlock(&g_cf_mtx);
  plog("config: loaded %s (auto=%d acc=%d, %d slots on, "
       "isa=%d)",
       CONFIG_PATH, auto_calc, acc, n_on, (int)g_isa_want);
}

/* ------------------------------------------------------------------ */
/* v0.7 persisted REAL profile (LOG_DIR/real.json).                     */
/* The live trophy cache carries our own fakes after an engine restart  */
/* (fields persist until the cache re-fetches from PSN), so learning    */
/* "real" values from the cache is unreliable.  Instead every walk      */
/* records a field value that is PROVABLY not ours: a slot whose value  */
/* differs from the configured fake (or whose fake is off) is captured  */
/* here BEFORE/WHILE it is substituted, and the store survives restarts  */
/* in real.json.  The UI real-profile panel and the slot revert both    */
/* read from this store.                                                */

#define REAL_PATH LOG_DIR "/real.json"

static int32_t g_real[CF_SLOTS];
static bool g_real_ok[CF_SLOTS];
static pthread_mutex_t g_real_mtx = PTHREAD_MUTEX_INITIALIZER;

static void real_save_locked(void) {
  char tmp[64];
  snprintf(tmp, sizeof(tmp), "%s.tmp", REAL_PATH);
  FILE *f = fopen(tmp, "w");
  if (!f) {
    plog("real_save: cannot write %s (errno=%d)", tmp, errno);
    return;
  }
  fprintf(f, "{\"ts\":%ld", (long)time(NULL));
  static const char *const keys[CF_SLOTS] = {"lvl", "prog", "tier",
                                             "pt",  "gd",   "sv",
                                             "br"};
  for (int i = 0; i < CF_SLOTS; i++)
    if (g_real_ok[i])
      fprintf(f, ",\"%s\":%d", keys[i], g_real[i]);
  fprintf(f, "}\n");
  fclose(f);
  if (rename(tmp, REAL_PATH) != 0)
    plog("real_save: rename failed (errno=%d)", errno);
}

/* capture a candidate real value for one slot: called from the cache
 * walk for every field whose current value cannot be our fake */
static void real_learn(int i, int32_t v) {
  /* PSN levels start at 1 and tier is a pure function of level, so a
   * non-positive level/tier is the producer's "field not filled"
   * marker, never a real value (2026-11-17: a birth capture wiped
   * real.json lvl/prog/tier to 0 through this path) */
  if ((i == CF_SLOT_LEVEL || i == CF_SLOT_TIER) && v <= 0)
    return;
  pthread_mutex_lock(&g_real_mtx);
  if (!g_real_ok[i] || g_real[i] != v) {
    g_real[i] = v;
    g_real_ok[i] = true;
    real_save_locked();
  }
  pthread_mutex_unlock(&g_real_mtx);
}

static void real_load(void) {
  FILE *f = fopen(REAL_PATH, "r");
  if (!f)
    return; /* first run: nothing saved yet */
  char buf[512];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = 0;
  static const char *const keys[CF_SLOTS] = {"lvl", "prog", "tier",
                                             "pt",  "gd",   "sv",
                                             "br"};
  int any = 0;
  pthread_mutex_lock(&g_real_mtx);
  for (int i = 0; i < CF_SLOTS; i++) {
    char pat[16];
    snprintf(pat, sizeof(pat), "\"%s\":", keys[i]);
    const char *p = strstr(buf, pat);
    if (p) {
      g_real[i] = (int32_t)strtol(p + strlen(pat), NULL, 10);
      g_real_ok[i] = true;
      any++;
    }
  }
  pthread_mutex_unlock(&g_real_mtx);
  if (any)
    plog("real: loaded %s (%d slot(s))", REAL_PATH, any);
}

/* resolve the ObjectCache chain of one host via the honest dmap channel:
 *   box = *(ta+0x101C98); mgr = *box; cache = *(mgr+0x10);
 *   sentinel = *(cache+0x28) (Next=self only while the cache is empty).
 * returns 0 = ok, 1 = not built yet / transient (never a hard error).
 * verbose: log every step value / failure point (install + /cache). */
static int cf_chain_resolve(struct mono_host *h, bool verbose) {
  uint64_t box = 0, mgr = 0, cache = 0, sent = 0, nxt = 0;

  errno = 0;
  if (proc_read_dmap(h->pid, h->map_ta + TA_OFF_MGR_BOX, &box, 8) != 0) {
    if (verbose)
      plogf("cf chain pid=%d: slot read failed errno=%d", h->pid, errno);
    return 1;
  }
  if (box < 0x1000 || box > 0x0000800000000000ULL || (box & 7)) {
    if (verbose)
      plogf("cf chain pid=%d: slot insane (0x%012" PRIx64
            ") - cctor not run yet?",
            h->pid, box);
    return 1;
  }
  errno = 0;
  if (proc_read_dmap(h->pid, box, &mgr, 8) != 0) {
    if (verbose)
      plogf("cf chain pid=%d: *box read failed errno=%d", h->pid, errno);
    return 1;
  }
  if (mgr < 0x1000 || mgr > 0x0000800000000000ULL || (mgr & 7)) {
    if (verbose)
      plogf("cf chain pid=%d: mgr insane (0x%012" PRIx64 ")", h->pid, mgr);
    return 1;
  }
  errno = 0;
  if (proc_read_dmap(h->pid, mgr + MGR_OFF_CACHE, &cache, 8) != 0) {
    if (verbose)
      plogf("cf chain pid=%d: cache read failed errno=%d", h->pid, errno);
    return 1;
  }
  if (cache < 0x1000 || cache > 0x0000800000000000ULL || (cache & 7)) {
    if (verbose)
      plogf("cf chain pid=%d: cache insane (0x%012" PRIx64 ")", h->pid,
            cache);
    return 1;
  }
  errno = 0;
  if (proc_read_dmap(h->pid, cache + OC_OFF_SENTINEL, &sent, 8) != 0) {
    if (verbose)
      plogf("cf chain pid=%d: sentinel read failed errno=%d", h->pid, errno);
    return 1;
  }
  if (sent < 0x1000 || sent > 0x0000800000000000ULL || (sent & 7)) {
    if (verbose)
      plogf("cf chain pid=%d: sentinel insane (0x%012" PRIx64 ")", h->pid,
            sent);
    return 1;
  }
  errno = 0;
  /* sentinel.Next: self-loop only for an EMPTY cache; a populated ring
   * points at the first real entry - any sane heap pointer is fine, the
   * ring walk itself is the real validation */
  if (proc_read_dmap(h->pid, sent + EN_OFF_NEXT, &nxt, 8) != 0) {
    if (verbose)
      plogf("cf chain pid=%d: sentinel.Next read failed errno=%d", h->pid,
            errno);
    return 1;
  }
  if (nxt < 0x1000 || nxt > 0x0000800000000000ULL || (nxt & 7)) {
    if (verbose)
      plogf("cf chain pid=%d: sentinel.Next insane (0x%012" PRIx64 ")",
            h->pid, nxt);
    return 1;
  }
  if (verbose)
    plogf("cf chain pid=%d: complete sent=0x%012" PRIx64 " next=0x%012" PRIx64
          " (%s)",
          h->pid, sent, nxt, nxt == sent ? "empty" : "populated");

  h->cf_mgr = mgr;
  h->cf_cache = cache;
  h->cf_sent = sent;
  if (!h->cf_chain_ok) {
    h->cf_chain_ok = true;
    plogf("cf pid=%d: chain OK box=0x%012" PRIx64 " mgr=0x%012" PRIx64
          " cache=0x%012" PRIx64 " sentinel=0x%012" PRIx64,
          h->pid, box, mgr, cache, sent);
  }
  return 0;
}

/* cheap tick: re-read the live chain head and the level field of the
 * first cached record, comparing them against what the last full walk
 * left behind (~7 dmap reads vs ~10+4N for the ring walk).  The chain
 * is re-resolved every probe, so the reads always follow the CURRENT
 * cache object - a cleared/rebuilt cache changes the head or the field
 * and the walk re-runs.  Anything unreadable or insane means "walk"
 * (safe direction); proc_read_dmap is PTE-validated, so a dying object
 * can never fault. */
static bool cf_probe_unchanged(struct mono_host *h) {
  if (cf_chain_resolve(h, false) != 0)
    return false; /* chain gone / cctor not run yet */
  uint64_t nxt = 0;
  if (proc_read_dmap(h->pid, (uintptr_t)(h->cf_sent + EN_OFF_NEXT), &nxt, 8) !=
      0)
    return false;
  if (nxt != h->cf_probe_next)
    return false; /* head moved: cache cleared or rebuilt */
  if (nxt == h->cf_sent)
    return true; /* still empty */
  uint64_t obj = 0;
  int32_t lvl = 0;
  if (proc_read_dmap(h->pid, (uintptr_t)(nxt + EN_OFF_OBJ), &obj, 8) != 0 ||
      proc_read_dmap(h->pid, obj + kCfOff[CF_SLOT_LEVEL], &lvl, 4) != 0)
    return false;
  return lvl == h->cf_probe_lvl;
}

/* 0.5.2 init-marker probe: the state of this host's ObjectCache ring.
 *   CF_CACHE_POPULATED - at least one real record in the ring (the
 *                        trophy app loaded records; "sentinel.Next !=
 *                        sentinel").
 *   CF_CACHE_EMPTY     - chain resolved fine and Next == sentinel: the
 *                        cache is GENUINELY empty right now (start of
 *                        session, or a real clear on close).
 *   CF_CACHE_UNKNOWN   - chain unreadable / transient (cctor pending,
 *                        GC moving objects) - never a signal by itself.
 * Read-only: chain resolve + one dmap read (~7 PTE-validated reads), no
 * writes, safe on a dead host.  The first successful resolve also logs
 * the chain diagnostic (cf_chain_ok).  The cache starts empty on boot
 * and is only filled by the trophy app itself (the hub never fills it -
 * verified 2026-11-16). */
#define CF_CACHE_POPULATED 0
#define CF_CACHE_EMPTY     1
#define CF_CACHE_UNKNOWN   2

static int cf_cache_state(struct mono_host *h) {
  if (cf_chain_resolve(h, false) != 0)
    return CF_CACHE_UNKNOWN; /* chain not built yet (cctor pending) */
  uint64_t nxt = 0;
  if (proc_read_dmap(h->pid, (uintptr_t)(h->cf_sent + EN_OFF_NEXT), &nxt, 8) !=
      0)
    return CF_CACHE_UNKNOWN;
  if (nxt < 0x1000 || nxt > 0x0000800000000000ULL || (nxt & 7))
    return CF_CACHE_UNKNOWN;
  return nxt == h->cf_sent ? CF_CACHE_EMPTY : CF_CACHE_POPULATED;
}

/* slot 7 (block pad @+28): 1 = the cave stores the AccountId string
 * pointer into every merged UserRecord.  The flag is only raised while
 * a FRESH live-key pointer sits in MERGE_ACC_PTR_OFF (written this
 * tick), so the cave can trust flag != 0. */
static void mf_set_acc(struct mono_host *h, int32_t v) {
  if (!h->mf_ok || h->mf_acc_cur == v)
    return;
  if (proc_write_dmap(h->pid,
                      h->map_ta + MERGE_BLOCK_OFF + MF_BLK_ACC, &v,
                      sizeof(v)) != 0)
    return; /* keep the old flag; the next tick retries */
  h->mf_acc_cur = v;
  plogf("mf pid=%d: acc flag -> %d", h->pid, v);
}

/* variant B (R24): the cave stores a qword MonoString* read from
 * MERGE_ACC_PTR_OFF - a LIVE cache-key string from the GC heap (running
 * string klass), not a payload-built fake: the R23 fake object in module
 * padding crashed SceShellUI on the trophy-app open.  entry0's cache
 * key is used.  Refreshed EVERY tick while the flag is up: the ring
 * churns and a stale pointer would dangle; on any failure the caller
 * lowers the flag (cave inert) until a fresh pointer is written. */
static bool mf_acc_refresh(struct mono_host *h) {
  if (!h->mf_ok)
    return false;
  if (cf_chain_resolve(h, false) != 0)
    return false; /* chain not built yet - retry on the next tick */
  uint64_t ent = 0, key = 0, klass = 0;
  int32_t klen = 0;
  if (proc_read_dmap(h->pid, h->cf_sent + EN_OFF_NEXT, &ent, 8) != 0 ||
      ent < 0x1000 || ent > 0x0000800000000000ULL || (ent & 7) ||
      ent == h->cf_sent)
    return false; /* cache still empty */
  if (proc_read_dmap(h->pid, ent + EN_OFF_KEY, &key, 8) != 0 ||
      key < 0x1000 || key > 0x0000800000000000ULL || (key & 7))
    return false;
  if (proc_read_dmap(h->pid, key, &klass, 8) != 0 ||
      klass < 0x1000 || klass > 0x0000800000000000ULL || (klass & 7))
    return false;
  if (proc_read_dmap(h->pid, key + 0x10, &klen, 4) != 0 ||
      klen < 1 || klen > 64)
    return false; /* not a sane MonoString */
  if (key == h->mf_acc_ptr)
    return true; /* same live key, already in the pointer slot */
  if (proc_write_dmap(h->pid, h->map_ta + MERGE_ACC_PTR_OFF, &key,
                      sizeof(key)) != 0)
    return false;
  h->mf_acc_ptr = key;
  plogf("mf pid=%d: acc ptr -> 0x%012" PRIx64 " (klass 0x%012" PRIx64
        " len=%d)",
        h->pid, key, klass, klen);
  return true;
}

/* structurally recognise a cached UserRecord without mono APIs.
 * LIVE-VERIFIED (R16): the UR entry is the only size-50 object in the
 * ring, key "T2/UR/<commid:X8>/me"; counts at +0x18..+0x24 are the user's
 * global trophy counters (== sum over all TitleRecords), lvl/prog/tier at
 * +0x28/+0x2c/+0x30 may still be zero.  The AccountId string ref at +0x10
 * is NULL in the live record - the old string-based heuristic is gone. */
static bool cf_learn_userrecord(struct mono_host *h, uint64_t obj,
                                const uint8_t *o, int32_t esize,
                                struct cf_state *st) {
  int32_t counts[4], lvl, prog, tier;

  if (esize != 50)
    return false;
  for (int i = 0; i < 4; i++) {
    memcpy(&counts[i], o + UR_NUMUNLOCKED_PT + (uint64_t)i * 4, 4);
    if (counts[i] < 0 || counts[i] > 100000)
      return false;
  }
  memcpy(&lvl, o + UR_LEVEL, 4);
  if (lvl < 0 || lvl > 100000)
    return false;
  memcpy(&prog, o + UR_PROGRESS, 4);
  if (prog < 0 || prog > 100)
    return false;
  memcpy(&tier, o + UR_TIER, 4);
  if (tier < 0 || tier > 15)
    return false;

  if (st->klass_ur == 0) {
    memcpy(&st->klass_ur, o, 8);
    plogf("cf pid=%d: UserRecord LEARNED obj=0x%012" PRIx64
          " klass=0x%012" PRIx64 " size=%d pt=%d gd=%d sv=%d br=%d"
          " lvl=%d prog=%d tier=%d",
          h->pid, obj, st->klass_ur, esize, counts[0], counts[1], counts[2],
          counts[3], lvl, prog, tier);
  }
  return true;
}

/* write one int32 into the host object: canary re-read first (the object
 * must still hold the value we just saw - a freed/reused page fails
 * here), dmap write, readback verify.  0 = written, 1 = skipped (object
 * moved), -1 = io error.
 * KNOWN LIMIT (audit 2026-11-14): canary-check and write are not atomic
 * against the host GC - an object freed and reused between the two calls
 * could still take the write.  The canary keeps the window tiny (same
 * value must be re-observed) and the readback catches bad writes, so
 * this stays a documented compromise rather than a fix. */
static int cf_write_i32_checked(pid_t pid, uint64_t addr, int32_t oldv,
                                int32_t newv) {
  int32_t cur;
  if (proc_read_dmap(pid, (uintptr_t)addr, &cur, 4) != 0)
    return -1;
  if (cur != oldv)
    return 1;
  if (proc_write_dmap(pid, (uintptr_t)addr, &newv, 4) != 0)
    return -1;
  int32_t rb;
  if (proc_read_dmap(pid, (uintptr_t)addr, &rb, 4) != 0 || rb != newv)
    return -1;
  g_cc_last_write = time(NULL); /* /ccdump: write-age timeline */
  return 0;
}

/* v0.4.9: klass-guarded slot write.  cf_write_i32_checked only canaries
 * the FIELD value - a UserRecord freed and reused by the GC between the
 * walk's snapshot and the write would still take it (the write then
 * lands inside whatever object lives there now; a corrupted length or
 * pointer field detonates later as the delayed ShellUI SIGSEGV seen
 * ~15 s after APPLY on 2026-11-15).  Re-reading the object header
 * immediately before the write shrinks the race to two adjacent dmap
 * ops: a reused address virtually never keeps the same first qword, and
 * a klass match means the target really is a UserRecord again.  All
 * written offsets (UR_*, up to TIER+4 = 0x34) stay inside UR_SIZE
 * (0x38), so a klass-matched target cannot be overrun into its heap
 * neighbor.  0 = written, 1 = skipped (moved/reused), -1 = io error. */
static int cf_write_slot_guarded(struct mono_host *h, const struct cf_state *st,
                                 uint64_t obj, uint64_t off, int32_t oldv,
                                 int32_t newv) {
  if (st->klass_ur == 0)
    return 1; /* klass not learned yet - never write blind */
  uint64_t k;
  if (proc_read_dmap(h->pid, (uintptr_t)obj, &k, 8) != 0)
    return -1;
  if (k != st->klass_ur)
    return 1;
  return cf_write_i32_checked(h->pid, obj + off, oldv, newv);
}

/* read a MonoString (len@+0x10, UTF-16 chars@+0x14) into out; non-ASCII
 * becomes '?'.  false on insane pointer / read failure / huge length. */
static bool mono_read_str(pid_t pid, uint64_t sp, char *out, size_t cap) {
  if (cap == 0)
    return false;
  out[0] = 0;
  if (!(sp > 0x1000 && sp < 0x0000800000000000ULL && !(sp & 7)))
    return false;
  int32_t len;
  if (proc_read_dmap(pid, (uintptr_t)(sp + 0x10), &len, 4) != 0 || len < 0 ||
      len > 4096)
    return false;
  size_t want = (size_t)len < cap - 1 ? (size_t)len : cap - 1;
  uint16_t ch[512];
  if (want > sizeof(ch) / 2)
    want = sizeof(ch) / 2;
  if (want > 0 &&
      proc_read_dmap(pid, (uintptr_t)(sp + 0x14), ch, want * 2) != 0)
    return false;
  for (size_t i = 0; i < want; i++) {
    unsigned c = ch[i];
    out[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
  }
  out[want] = 0;
  return true;
}

/* key segment by index: "T2/UR/1E53A354/me" -> seg0="T2", seg1="UR" */
static void ur_key_seg(const char *key, int idx, char *out, size_t cap) {
  const char *p = key;
  for (int i = 0; i < idx; i++) {
    const char *s = strchr(p, '/');
    if (!s) {
      out[0] = 0;
      return;
    }
    p = s + 1;
  }
  const char *s = strchr(p, '/');
  size_t n = s ? (size_t)(s - p) : strlen(p);
  if (n >= cap)
    n = cap - 1;
  memcpy(out, p, n);
  out[n] = 0;
}

/* mirror the effective fake values into the static fake UserRecord
 * (UR_FAKE_OFF) that the RN catch cave marshals: slot value where the
 * slot is on, live T2 snapshot where off (zeros until a record has
 * been seen).  Runs every tick while the RN hijack is armed - the fake
 * is payload-owned module padding, so it never goes stale and the
 * cave's klass check always passes. */
static void rn_update_fake(struct mono_host *h, const struct cf_state *st) {
  int32_t v[CF_SLOTS];
  for (int i = 0; i < CF_SLOTS; i++) {
    if (st->on[i]) {
      v[i] = st->val[i];
      continue;
    }
    /* off-slot fallback: the persisted real store (g_real) - values
     * learned at substitution time survive restarts */
    pthread_mutex_lock(&g_real_mtx);
    v[i] = g_real_ok[i] ? g_real[i] : 0;
    pthread_mutex_unlock(&g_real_mtx);
  }
  if (st->auto_calc) {
    /* same rule as the ring walk: lvl/prog/tier recomputed from the
     * EFFECTIVE counts, explicit slot overrides win */
    int32_t lvl, prog, tier;
    cf_calc_counts(v[CF_SLOT_PT], v[CF_SLOT_GD], v[CF_SLOT_SV],
                   v[CF_SLOT_BR], &lvl, &prog, &tier);
    if (!st->on[CF_SLOT_LEVEL])
      v[CF_SLOT_LEVEL] = lvl;
    if (!st->on[CF_SLOT_PROG])
      v[CF_SLOT_PROG] = prog;
    if (!st->on[CF_SLOT_TIER])
      v[CF_SLOT_TIER] = tier;
  }
  if (!st->on[CF_SLOT_TIER] && (st->auto_calc || st->on[CF_SLOT_LEVEL]))
    v[CF_SLOT_TIER] = cf_tier_of((uint32_t)v[CF_SLOT_LEVEL]);
  /* nothing known at all (no record seen yet, no slot on): park the
   * slot at 0 so the cave goes inert (null response) instead of
   * marshaling an all-zero fake */
  pthread_mutex_lock(&g_real_mtx);
  bool have_any = g_real_ok[0] || g_real_ok[1] || g_real_ok[2] ||
                  g_real_ok[3] || g_real_ok[4] || g_real_ok[5] ||
                  g_real_ok[6];
  pthread_mutex_unlock(&g_real_mtx);
  for (int i = 0; i < CF_SLOTS && !have_any; i++)
    have_any = st->on[i];
  uint64_t slotv = have_any ? (h->map_ta + UR_FAKE_OFF) : 0;
  if (slotv != h->rn_slot_cur) {
    if (proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + UR_RN_PTR_OFF),
                        &slotv, 8) == 0) {
      h->rn_slot_cur = slotv;
      plogf("rn pid=%d: slot -> %s 0x%012" PRIx64, h->pid,
            slotv ? "fake" : "null", slotv);
    }
  }
  if (!have_any)
    return;
  /* field order in the object: pt gd sv br lvl prog tier */
  int32_t f[CF_SLOTS];
  f[0] = v[CF_SLOT_PT];
  f[1] = v[CF_SLOT_GD];
  f[2] = v[CF_SLOT_SV];
  f[3] = v[CF_SLOT_BR];
  f[4] = v[CF_SLOT_LEVEL];
  f[5] = v[CF_SLOT_PROG];
  f[6] = v[CF_SLOT_TIER];
  if (memcmp(f, h->rn_fake_cur, sizeof(f)) == 0)
    return;
  if (proc_write_dmap(h->pid,
                      (uintptr_t)(h->map_ta + UR_FAKE_OFF +
                                  UR_NUMUNLOCKED_PT),
                      f, sizeof(f)) != 0)
    return; /* keep the old values; the next tick retries */
  memcpy(h->rn_fake_cur, f, sizeof(f));
}

/* one pass over one host's cache ring.  Caller holds g_hosts_mtx. */
static void cf_apply_host_locked(struct mono_host *h, struct cf_state *st) {
  /* v0.7: one consistent snapshot of the persisted real store for this
   * pass - revert gates, restore writes and satisfaction checks all
   * read the same values (the store only changes via real_learn, which
   * is skipped for revert slots during this same pass). */
  int32_t rreal[CF_SLOTS];
  bool rok[CF_SLOTS];
  pthread_mutex_lock(&g_real_mtx);
  memcpy(rreal, g_real, sizeof(rreal));
  memcpy(rok, g_real_ok, sizeof(rok));
  pthread_mutex_unlock(&g_real_mtx);
  /* v0.4.9: a revert with no preserved real value cannot be written -
   * drop it (the pre-0.4.9 "stop enforcing" semantics then apply: the
   * fake stays until the record is re-fetched from PSN).  v0.7: the
   * source is the PERSISTED real store (real.json) - values captured
   * at substitution time survive engine restarts, so a revert after a
   * restart still restores the true profile.  Done first so an
   * unactionable revert can never keep the ticker walking forever. */
  for (int i = 0; i < CF_SLOTS; i++)
    if (st->revert[i] && !rok[i])
      st->rev_done[i] = true;
  /* a pending actionable revert forces the full walk even while the
   * cheap-tick probe still holds - the restore write must actually run */
  bool rvp = false;
  for (int i = 0; i < CF_SLOTS; i++)
    if (st->revert[i] && rok[i])
      rvp = true;
  /* cheap tick: the fake data never changes on its own - what changes
   * is the host side (UI close clears the cache, the next open rebuilds
   * the records).  While the desired state is unchanged and the live
   * chain still shows what the last walk left behind, skip the ring
   * walk; a safety walk every CF_PROBE_WALK_SEC covers the exotic cases
   * (middle-entry churn, head coincidence after a GC reuse). */
  if (st->klass_ur != 0 && !rvp && h->cf_probe_ok &&
      time(NULL) - h->cf_walk_last < CF_PROBE_WALK_SEC &&
      memcmp(st->on, h->cf_applied_on, sizeof(st->on)) == 0 &&
      memcmp(st->val, h->cf_applied_val, sizeof(st->val)) == 0 &&
      st->auto_calc == h->cf_applied_auto && cf_probe_unchanged(h))
    return;

  if (cf_chain_resolve(h, false) != 0) {
    snprintf(st->err, sizeof(st->err), "chain not ready (pid %d)", h->pid);
    return;
  }

  /* strict fake-at-birth drain: the SH UR stub stashed the REAL
   * +0x18..+0x33 of a fresh record into SH_REAL_UR before overwriting
   * it (SH_CAP_UR=1).  Learn every field into the persisted real store
   * (real.json), then re-arm the capture for the next birth.  Scratch
   * order = record order (pt gd sv br lvl prog tier). */
  {
    uint32_t cap = 0;
    if (rd_u32(h->pid, (uintptr_t)(h->map_ta + SH_CAP_UR), &cap) == 0 &&
        cap == 1) {
      uint8_t scr[28];
      if (proc_read_dmap(h->pid, (uintptr_t)(h->map_ta + SH_REAL_UR), scr,
                         sizeof(scr)) == 0) {
        static const int map[CF_SLOTS] = {
            CF_SLOT_PT, CF_SLOT_GD,       CF_SLOT_SV, CF_SLOT_BR,
            CF_SLOT_LEVEL, CF_SLOT_PROG,  CF_SLOT_TIER};
        int32_t lv[CF_SLOTS];
        for (int i = 0; i < CF_SLOTS; i++)
          memcpy(&lv[i], scr + i * 4, 4);
        /* R27 lesson (2026-11-17): the single-tier producer fills ONLY
         * the four counters on a fresh birth - lvl/prog/tier are
         * legitimately 0 there.  Learning those zeros as "real" wiped
         * the persisted store (real.json lvl/prog/tier -> 0).  The
         * counters are always genuine; the level trio only when the
         * record actually carries a level. */
        for (int i = 0; i < CF_SLOTS; i++) {
          if (i >= 4 && lv[4] <= 0)
            continue; /* lvl/prog/tier unfilled at birth - not real */
          /* v0.4.9 lesson: a value that matches the configured fake is
           * never trusted as real - the stub captures on every flag==0
           * GetOrCreate, and an existing record's body already carries
           * our fake from the previous birth. */
          if (st->on[i] && lv[i] == st->val[i])
            continue;
          real_learn(map[i], lv[i]);
        }
        plogf("sh pid=%d: real birth captured (pt=%d gd=%d sv=%d br=%d "
              "lvl=%d prg=%d tier=%d)",
              h->pid, lv[0], lv[1], lv[2], lv[3], lv[4], lv[5], lv[6]);
      }
      uint32_t zero = 0;
      proc_write_dmap(h->pid, (uintptr_t)(h->map_ta + SH_CAP_UR), &zero, 4);
    }
  }

  int entries = 0, patched = 0;
  int ur_seen = 0; /* klass-matched UserRecords seen this walk (v0.4.9) */
  /* start at the VALUE of sentinel.Next (first real entry, or the
   * sentinel itself for an empty cache) */
  uint64_t e;
  if (proc_read_dmap(h->pid, (uintptr_t)(h->cf_sent + EN_OFF_NEXT), &e, 8) !=
      0)
    return;
  for (uint32_t guard = 0; guard < CF_RING_MAX; guard++) {
    if (e == h->cf_sent)
      break;
    if (e < 0x1000 || e > 0x0000800000000000ULL || (e & 7)) {
      snprintf(st->err, sizeof(st->err), "ring corrupt @0x%012" PRIx64, e);
      break;
    }
    uint8_t eh[0x28]; /* Key, Obj, Next, Prev, Size */
    if (proc_read_dmap(h->pid, (uintptr_t)(e + EN_OFF_KEY), eh, sizeof(eh)) !=
        0)
      break;
    uint64_t obj, next, keyp;
    int32_t esize;
    memcpy(&keyp, eh, 8);
    memcpy(&obj, eh + 8, 8);
    memcpy(&next, eh + 16, 8);
    memcpy(&esize, eh + 0x20, 4);
    e = next;
    if (!(obj > 0x1000 && obj < 0x0000800000000000ULL && !(obj & 7)))
      continue;
    entries++;

    uint8_t o[0x38];
    if (proc_read_dmap(h->pid, (uintptr_t)obj, o, sizeof(o)) != 0)
      continue;
    uint64_t k;
    memcpy(&k, o, 8);

    /* v5-b2 x2-fix: the trophy UI SUMS both cached UserRecords (the real
     * T2 one and the empty T1 stub) - faking both doubled every counter
     * (live proof: fake 20/150/430/980 showed as 40/300/860/1960).  The
     * T1 stub is zeroed instead so the sum equals the fake exactly.
     * UR-only: T1/SR etc. have refs at +0x18 - do not touch them. */
    char ks[48];
    if (mono_read_str(h->pid, keyp, ks, sizeof(ks)) &&
        strncmp(ks, "T1/UR/", 6) == 0) {
      int t1p = 0;
      for (int i = 0; i < CF_SLOTS; i++) {
        int32_t cur;
        memcpy(&cur, o + kCfOff[i], 4);
        if (cur != 0) {
          int rc = cf_write_slot_guarded(h, st, obj, kCfOff[i], cur, 0);
          if (rc == 0) {
            patched++;
            t1p++;
          }
        }
      }
      if (t1p > 0)
        plogf("cf pid=%d: T1 stub 0x%012" PRIx64 " zeroed (%d field(s))",
              h->pid, obj, t1p);
      continue;
    }

    if (st->klass_ur == 0) {
      if (!cf_learn_userrecord(h, obj, o, esize, st))
        continue;
      k = st->klass_ur;
    }
    if (k != st->klass_ur)
      continue;
    ur_seen++;

    /* current field values (o covers +0..+0x38) */
    int32_t cur[CF_SLOTS];
    for (int i = 0; i < CF_SLOTS; i++)
      memcpy(&cur[i], o + kCfOff[i], 4);

    /* cave #3+#4 feed: snapshot the live T2 record - the static fake
     * UserRecord mirrors these values wherever a slot is off, so the
     * RN marshal passes real counts through and freezes at the last
     * seen values while the cache churns (live heap pointers go stale
     * within seconds here - GC frees and reuses the records).
     * SANITY GATE (runtime lesson 2026-11-12): a klass-matched T2/UR
     * object can transiently hold garbage in its body (dying nursery
     * object keeps its stale header until the next allocation overwrites
     * it) - such a snapshot once fed sv=0x8CCDB9D0/br=8 into the fake and
     * the splice marshaled it straight into the UI.  Insane values are
     * logged and dropped; the last sane snapshot stays in force. */
    if (strncmp(ks, "T2/UR/", 6) == 0) {
      bool sane = cur[CF_SLOT_LEVEL] >= 0 && cur[CF_SLOT_LEVEL] <= 10000 &&
                  cur[CF_SLOT_PROG] >= 0 && cur[CF_SLOT_PROG] <= 100 &&
                  cur[CF_SLOT_TIER] >= 0 && cur[CF_SLOT_TIER] <= 10 &&
                  cur[CF_SLOT_PT] >= 0 && cur[CF_SLOT_PT] <= 1000 &&
                  cur[CF_SLOT_GD] >= 0 && cur[CF_SLOT_GD] <= 10000 &&
                  cur[CF_SLOT_SV] >= 0 && cur[CF_SLOT_SV] <= 100000 &&
                  cur[CF_SLOT_BR] >= 0 && cur[CF_SLOT_BR] <= 200000;
      if (sane) {
        /* v0.4.9: per-slot snapshot.  The old all-fields memcpy took the
         * fake too: once a slot was enforced its field holds the FAKE
         * value, so the real-profile panel AND the off-slot fallback of
         * rn_update_fake was poisoned forever.  A field is only real
         * here when it is NOT currently enforced, was not enforced at
         * the last walk (the fake write for a fresh enforcement happens
         * AFTER this snapshot in the same pass) and has no restore
         * pending.  v0.7: learned values go into the PERSISTED global
         * store (real.json) via real_learn - the live cache carries our
         * own fakes after a restart, so the store must survive it. */
        for (int i = 0; i < CF_SLOTS; i++) {
          if (st->on[i] && h->cf_applied_on[i])
            continue; /* field carries our fake from an earlier walk */
          if (st->revert[i])
            continue; /* about to be restored - do not re-learn the fake */
          /* v0.7 fix ("real panel shows fake data"): on the FIRST walk
           * after an engine restart cf_applied_on[] is still empty, so
           * a record that still carries the fake written by the previous
           * session (fields persist until the cache re-fetches from PSN)
           * was learned as "real" before this session wrote anything.
           * A field that matches the configured fake exactly is never
           * trusted as real; once the cache rebuilds with genuine PSN
           * data (val != cur) learning resumes. */
          if (st->on[i] && cur[i] == st->val[i])
            continue;
          real_learn(i, cur[i]);
        }
      } else {
        plogf("rn pid=%d: insane T2/UR snapshot @0x%012" PRIx64
              " lvl=%d prg=%d tier=%d pt=%d gd=%d sv=%d br=%d - dropped",
              h->pid, obj, cur[0], cur[1], cur[2], cur[3], cur[4], cur[5],
              cur[6]);
      }
    }

    int32_t want[CF_SLOTS];
    bool touch[CF_SLOTS];
    for (int i = 0; i < CF_SLOTS; i++) {
      touch[i] = st->on[i];
      want[i] = st->on[i] ? st->val[i] : cur[i];
    }
    if (st->auto_calc) {
      /* recompute lvl/prog/tier from the EFFECTIVE counts (fake where on,
       * real otherwise); an explicit lvl/prog/tier override wins */
      int32_t lvl, prog, tier;
      cf_calc_counts(st->on[CF_SLOT_PT] ? st->val[CF_SLOT_PT] : cur[CF_SLOT_PT],
                     st->on[CF_SLOT_GD] ? st->val[CF_SLOT_GD] : cur[CF_SLOT_GD],
                     st->on[CF_SLOT_SV] ? st->val[CF_SLOT_SV] : cur[CF_SLOT_SV],
                     st->on[CF_SLOT_BR] ? st->val[CF_SLOT_BR] : cur[CF_SLOT_BR],
                     &lvl, &prog, &tier);
      int32_t auto_v[3] = {lvl, prog, tier};
      for (int i = 0; i < 3; i++) {
        if (st->on[i])
          continue;
        touch[i] = true;
        want[i] = auto_v[i];
      }
    }
    /* tier is a pure function of the EFFECTIVE level (fake override
     * included): 0 disable, 1-3 bronze, 4-6 silver, 7-9 gold,
     * 10 platinum = exactly 999 (2022 10-tier system, user-confirmed
     * 1-based field).  An explicit slot-2 value still wins; without
     * auto or a level fake the real tier is left alone. */
    if (!st->on[CF_SLOT_TIER] &&
        (st->auto_calc || st->on[CF_SLOT_LEVEL])) {
      int32_t lvl_eff = touch[CF_SLOT_LEVEL] ? want[CF_SLOT_LEVEL]
                                             : cur[CF_SLOT_LEVEL];
      touch[CF_SLOT_TIER] = true;
      want[CF_SLOT_TIER] = cf_tier_of((uint32_t)lvl_eff);
    }
    /* v0.4.9: pending reverts write the preserved real value back into
     * the live record; injected AFTER auto_calc/tier derivation on
     * purpose so the restore wins for this pass.  v0.7: gated per-slot
     * on the persisted store - only actually learned values are
     * restored. */
    for (int i = 0; i < CF_SLOTS; i++) {
      if (!st->revert[i] || !rok[i])
        continue;
      touch[i] = true;
      want[i] = rreal[i];
    }
    st->last_lvl = touch[CF_SLOT_LEVEL] ? want[CF_SLOT_LEVEL]
                                        : cur[CF_SLOT_LEVEL];
    st->last_prog = touch[CF_SLOT_PROG] ? want[CF_SLOT_PROG]
                                        : cur[CF_SLOT_PROG];
    st->last_tier = touch[CF_SLOT_TIER] ? want[CF_SLOT_TIER]
                                        : cur[CF_SLOT_TIER];

    for (int i = 0; i < CF_SLOTS; i++) {
      if (!touch[i])
        continue;
      if (want[i] == cur[i]) {
        /* nothing to write; a pending revert whose field already holds
         * the preserved real value is satisfied as well */
        if (st->revert[i] && rok[i])
          st->rev_done[i] = true;
        continue;
      }
      int rc = cf_write_slot_guarded(h, st, obj, kCfOff[i], cur[i], want[i]);
      if (rc == 0) {
        patched++;
        if (st->revert[i] && rok[i])
          st->rev_done[i] = true; /* restore write landed */
        plogf("cf pid=%d: obj=0x%012" PRIx64 " slot[%d] %d -> %d", h->pid,
              obj, i, cur[i], want[i]);
      } else if (rc < 0) {
        snprintf(st->err, sizeof(st->err),
                 "write slot %d failed (obj 0x%012" PRIx64 ")", i, obj);
      }
    }
  }

  /* v0.4.9: a pending revert with NO klass-matched UserRecord in the
   * cache at all is moot - the objects were freed and the next fetch
   * rebuilds real ones; do not keep the ticker walking for it */
  if (ur_seen == 0) {
    for (int i = 0; i < CF_SLOTS; i++)
      if (st->revert[i] && rok[i])
        st->rev_done[i] = true;
  }

  if (entries != h->cf_entries) {
    plogf("cf pid=%d: entries=%d patched=%d", h->pid, entries, patched);
    h->cf_entries = entries;
  } else if (patched > 0) {
    plogf("cf pid=%d: patched %d field(s)", h->pid, patched);
  }

  /* refresh the cheap-tick anchor: the walk's post-state of the live
   * chain head and of the first cached record's level field */
  h->cf_walk_last = time(NULL);
  memcpy(h->cf_applied_on, st->on, sizeof(st->on));
  memcpy(h->cf_applied_val, st->val, sizeof(st->val));
  h->cf_applied_auto = st->auto_calc;
  h->cf_probe_ok = false;
  if (cf_chain_resolve(h, false) == 0) {
    uint64_t nxt = 0, obj = 0;
    int32_t lvl = 0;
    if (proc_read_dmap(h->pid, (uintptr_t)(h->cf_sent + EN_OFF_NEXT), &nxt,
                       8) == 0) {
      h->cf_probe_next = nxt;
      if (nxt == h->cf_sent) {
        h->cf_probe_ok = true; /* empty cache: the self-loop is the anchor */
      } else if (proc_read_dmap(h->pid, (uintptr_t)(nxt + EN_OFF_OBJ), &obj,
                                8) == 0 &&
                 proc_read_dmap(h->pid, obj + kCfOff[CF_SLOT_LEVEL], &lvl,
                                4) == 0) {
        h->cf_probe_lvl = lvl;
        h->cf_probe_ok = true;
      }
    }
  }

  h->cf_patched = patched;
}

/* first-call fake (2026-11-19): the init marker = "ObjectCache
 * populated" fires ON the first query, so arming mf/mf2 at the marker
 * put the merge cave into the path only AFTER the first response - the
 * UI's first render always showed real data ("fake applies every other
 * open" in its last disguise).  The mf/mf2 seams are static .text
 * offsets and the caves are inert until called (fake-or-copy, zeroed
 * block, enable dwords 0), so arm them THE MOMENT the host is found -
 * during the hold too - and mirror the configured fake into the block
 * + raise the SH enables: the FIRST Execute then enforces the fake,
 * and records born after the slot redirect carry it from birth.
 * Idempotent: mf_install/mf2_install/sh_push_locked/mf_set_fake all
 * self-gate; retries are capped so a permanently mismatching seam
 * (foreign fw layout) cannot log 10 lines/s for the whole hold. */
static void early_arm_locked(struct mono_host *h) {
  if (!h->pid || h->dead || !h->map_ta || !host_sane(h))
    return;
  if ((!h->mf_ok || !h->mf2_ok) && h->early_tries >= 30)
    return;
  if (!h->mf_ok || !h->mf2_ok)
    h->early_tries++;
  if (!h->mf_ok)
    mf_install(h);
  if (!h->mf_ok)
    return; /* the merge cave IS the first-response path */
  mf2_install(h);
  pthread_mutex_lock(&g_cf_mtx);
  struct cf_state st = g_cf;
  pthread_mutex_unlock(&g_cf_mtx);
  int32_t eff[CF_SLOTS];
  for (int i = 0; i < CF_SLOTS; i++)
    eff[i] = st.on[i] ? st.val[i] : 0;
  mf_set_fake(h, eff);
  sh_push_locked(h, eff);
}

/* cave watchdog (definition below, after the NE block): per tick - leaf
 * PTE probe of the cave pages + RWX re-assert, byte-compare of the
 * static caves/stubs against reference copies */
static void wd_caves_locked(struct mono_host *h);

/* one full tick: snapshot the state, apply to every hooked host */
static void cf_apply_all(void) {
  struct cf_state st;
  bool acc_want;
  pthread_mutex_lock(&g_cf_mtx);
  st = g_cf;
  acc_want = g_acc_want;
  pthread_mutex_unlock(&g_cf_mtx);
  memset(st.rev_done, 0, sizeof(st.rev_done)); /* scratch, never stored */

  /* wd: PTE + byte watchdog runs EVERY tick, BEFORE the idle gate - its
   * whole point is the post-game memory-pressure window when the cache
   * work itself is idle but the installed caves must stay executable */
  pthread_mutex_lock(&g_hosts_mtx);
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    if (!h->pid || h->dead || !h->hooked || !host_sane(h))
      continue;
    wd_caves_locked(h);
  }
  pthread_mutex_unlock(&g_hosts_mtx);

  /* walk the ring while the UserRecord klass is unknown (discovery) or
   * while enforcing; once learned and idle there is nothing to do.
   * v0.4.9: pending reverts count as active too - the restore write
   * needs walks even after the last slot went off. */
  bool active = st.auto_calc || acc_want || g_rn_want;
  for (int i = 0; i < CF_SLOTS; i++)
    active = active || st.on[i] || st.revert[i];
  /* the merge-fix block keeps enforcing even while the cache work is
   * idle; one final pass is needed after the last slot goes off */
  if (st.klass_ur != 0 && !active && !g_mf_live)
    return;

  bool mf_live = false;
  pthread_mutex_lock(&g_hosts_mtx); /* kernel memops are not thread-safe */
  /* NOTE (audit 2026-11-14): st.last_* is refreshed by EVERY host's walk,
   * so with more than one host the eff[] below mixes hosts.  Harmless
   * today (ShellUI is the only host); revisit if a second mono host
   * ever becomes a real target. */
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    if (!h->hooked || h->dead || !host_sane(h))
      continue;
    cf_apply_host_locked(h, &st);
    /* merge-fix enforcement: push the effective fake into the block the
     * Execute cave reads - race-free, every query gets it whatever the
     * cache state (off slots read as 0 = "leave the real value") */
    int32_t eff[CF_SLOTS];
    for (int i = 0; i < CF_SLOTS; i++)
      eff[i] = st.on[i] ? st.val[i] : 0;
    if (st.auto_calc) {
      const int32_t last[3] = {st.last_lvl, st.last_prog, st.last_tier};
      for (int i = 0; i < 3; i++)
        if (!st.on[i])
          eff[i] = last[i];
    }
    /* 0.6 slot-hook: arm the redirects (idempotent no-op when live),
     * then mirror the effective image into the SH block - records born
     * from now on carry the fake fields from the stub itself, before
     * the caller or the cache ever see them */
    sh_try_locked(h);
    mf_set_fake(h, eff);
    sh_push_locked(h, eff);
    /* slot 7: refresh the live-key pointer EVERY tick, then raise the
     * block pad only while the refresh succeeded - a stale pointer must
     * never reach the cave (the R23 crash lesson).  When the cache is
     * gone (UI closed) the flag drops and the cave goes inert. */
    bool acc_ok = acc_want && mf_acc_refresh(h);
    mf_set_acc(h, acc_ok ? 1 : 0);
    mf_live = mf_live || h->mf_any || h->mf_acc_cur != 0;
    /* cave #3+#4 feed: refresh the static fake UserRecord even when the
     * ring walk bailed early (chain pending) - slots must reach it; the
     * splice also self-learns the klass it actually sees */
    if (g_rn_want && h->rn_ok) {
      rn_update_fake(h, &st);
      rn2_tick(h);
    }
  }
  pthread_mutex_unlock(&g_hosts_mtx);
  g_mf_live = mf_live;

  pthread_mutex_lock(&g_cf_mtx);
  if (st.klass_ur && !g_cf.klass_ur)
    g_cf.klass_ur = st.klass_ur;
  g_cf.last_lvl = st.last_lvl;
  g_cf.last_prog = st.last_prog;
  g_cf.last_tier = st.last_tier;
  /* v0.4.9: satisfied reverts drop their intent (the restore write
   * landed, the field already held the real value, or the records are
   * gone from the cache) */
  for (int i = 0; i < CF_SLOTS; i++)
    if (st.rev_done[i])
      g_cf.revert[i] = false;
  memcpy(g_cf.err, st.err, sizeof(g_cf.err));
  g_cf.ticks++;
  pthread_mutex_unlock(&g_cf_mtx);
}

/* the single-instance guard lives below (before ti_fake_engine_thread);
 * the ticker keeps its heartbeat fresh every ~20 s */
static void engine_pidfile_touch(void);

/* v0.7.1: the cf ticker runs the install itself on the marker tick
 * (forward decl - the body lives below, before ti_fake_engine_thread) */
static void try_installs_locked(void);

static void *cf_thread(void *arg) {
  (void)arg;
  plog("cf: ticker started (10 Hz cheap probe, full walk on change)");
  uint32_t hb = 0;
  bool arm_logged = false;
  while (g_http_run) {
    /* 10 Hz tick - but the fake data itself never changes: what changes
     * is the host side.  Closing the trophy UI clears the cache and the
     * next open rebuilds the UserRecord objects from the source, so the
     * fake has to be re-applied before the UI reads them ("fake applies
     * every other open" at the old 1 Hz).  Each tick just re-reads the
     * live chain head + one field (~7 dmap reads); the full ring walk
     * runs only when that changed, the desired state moved or the 5 s
     * safety interval elapsed.  The merge-fix cave keeps the query path
     * race-free regardless of the walk cadence. */
    usleep(100 * 1000);
    if (g_fwd_mode) {
      /* coexistence: the auto engine owns the host - hold EVERYTHING
       * (including the hold-probe branch below: sh_try_locked writes
       * stubs), keep only the singleton heartbeat alive */
      if (++hb >= 200) {
        hb = 0;
        engine_pidfile_touch();
      }
      continue;
    }
    if (patches_allowed()) {
      if (!arm_logged) {
        arm_logged = true;
        plog("hold over - automatic patchers armed");
        /* the stage-1/2 scan window (300 s) may have expired while the
         * hold was running: open a fresh one so the held installs
         * actually happen without a manual /rescan */
        g_scan_end = time(NULL) + SCAN_WINDOW_SEC;
      }
      cf_apply_all();
    } else {
      /* 0.7 hold: probe for the primary-init marker instead of writing
       * anything - a read-only event (~7 dmap reads per host per tick),
       * scanning keeps running:
       *   arm - ObjectCache seen POPULATED: the trophy app completed
       *         its first clean record load (the 8s dwell of 0.5.2 is
       *         removed - arming on the first populated probe is the
       *         same regime as the proven manual /rescan flow), OR the
       *         cache is later seen PROPERLY empty (real clear on
       *         close, if the firmware does that). */
      pthread_mutex_lock(&g_hosts_mtx); /* kernel memops are not thread-safe */
      for (size_t i = 0; i < g_nhosts && !g_init_seen; i++) {
        struct mono_host *h = &g_hosts[i];
        if (!h->pid)
          continue;
        /* 0.6: keep the SH stubs ready even while held - writing them
         * touches only the TA padding; the first-call fake (see
         * early_arm_locked) additionally arms mf/mf2 and raises the
         * enables during the hold so the FIRST query is already fake */
        sh_try_locked(h);
        early_arm_locked(h);
        /* wd runs during the hold too: sh_try/early_arm can arm the
         * caves/stubs before the host is hooked, and a page rebuilt
         * under memory pressure must not wait for the hold to end
         * before the X bit is back */
        if (h->map_ta && host_sane(h))
          wd_caves_locked(h);
        int cst = cf_cache_state(h);
        if (cst == CF_CACHE_POPULATED) {
          /* 0.7: the 8s dwell is removed - arm on the first populated
           * probe (by the time the cache reads populated the load is
           * post-init, the same regime as the proven /rescan flow) */
          if (!h->cf_init_latched) {
            h->cf_init_latched = true;
            plogf("hold: init marker - ObjectCache populated (pid=%d), "
                  "automatic patchers armed",
                  h->pid);
          }
          g_init_seen = true;
        } else if (cst == CF_CACHE_EMPTY && h->cf_init_latched) {
          g_init_seen = true;
          plogf("hold: init marker - cache cleared after a load (pid=%d), "
                "automatic patchers armed",
                h->pid);
        }
        /* CF_CACHE_UNKNOWN: transient (GC move, cctor pending) - keep
         * the latch, retry on the next tick */
      }
      /* v0.7.1: the marker was raised by THIS tick - run the install
       * right here under the same lock instead of waiting up to
       * SCAN_POLL_SEC for the main loop's next pass (observed
       * 2026-11-17: marker at +11 s, install at +21 s - for 10 s the
       * ticker's cf_apply_all skipped everything on the !hooked gate).
       * Idempotent: istate/attempts/host_sane gates. */
      if (g_init_seen)
        try_installs_locked();
      pthread_mutex_unlock(&g_hosts_mtx);
    }
    if (++hb >= 200) { /* every ~20 s: keep the engine heartbeat fresh */
      hb = 0;
      engine_pidfile_touch();
    }
  }
  plog("cf: ticker stopped");
  return NULL;
}

/* v5-b install: NO ptrace, NO mmap, NO code in the host.  Arms the host
 * right away and lets the payload-side ticker pick the ObjectCache chain
 * up whenever it appears (the cctor runs lazily on first trophy UI use).
 * The first attempt logs a full chain diagnostic (values of every step). */
static bool ne_install(struct mono_host *h); /* RNPS decrypt seam (below) */

static void install_cachefake(struct mono_host *h) {
  bool verbose = !h->cf_diag_done;
  h->cf_diag_done = true;
  plog("install pid=%d: v5-b cachefake (RX-tail exec caves, no injection)",
       h->pid);
  int rc = cf_chain_resolve(h, verbose);
  /* merge-fix: redirect Execute's last T2 store through the field-copy
   * cave (.text seam + slack cave, dmap writes) - independent of the
   * cache chain, safe to arm right here */
  mf_install(h);
  /* cave #2 (R27): the single-tier producer builds the fresh record the
   * trophy app/profile actually see - patch it in the same pass */
  mf2_install(h);
  /* 0.6 slot-hook: write the SH stubs into the TA padding and redirect
   * the GetOrCreate funnel slots once they hold plausible bodies.  The
   * stubs are transparent here (enable=0) - same regime as the mf
   * caves: code present, values inert. */
  sh_try_locked(h);
  /* decrypt seam: arm the RNPS-decrypt cave so HBC patches apply BEFORE
   * the Hermes engine ever sees the bundle (level/tier/progress gates) */
  ne_install(h);
  h->hooked = true;
  h->istate = INS_INSTALLED;
  if (rc == 0) {
    snprintf(h->note, sizeof(h->note), "cachefake armed (v5-b)");
    plog("  DONE: cachefake armed (ticker edits UserRecord objects)");
  } else {
    snprintf(h->note, sizeof(h->note), "cachefake armed (chain pending)");
    plog("  armed anyway - ticker will attach when the chain appears");
  }
}

/* ------------------------------------------------------------------ */
/* Stage 3: control commands                                            */

/* v5-b: fake slots 0..6 (0 lvl 1 prog 2 tier 3 pt 4 gd 5 sv 6 br);
 * v<0 turns the slot off.  Clamps keep written fields inside values the
 * UI tolerates.  Immediate apply - the 1 Hz ticker keeps enforcing. */
static void cmd_set(long slot, long val) {
  g_cc_last_cmd = time(NULL); /* /ccdump: command-age timeline */
  if (slot == 7) { /* accountId flag: on/off only, block pad @+28 */
    pthread_mutex_lock(&g_cf_mtx);
    g_acc_want = val >= 0;
    pthread_mutex_unlock(&g_cf_mtx);
    plog("cmd: set slot=7 val=%ld (accountid %s)", val,
         val >= 0 ? "on" : "off");
    cf_apply_all();
    config_save();
    return;
  }
  if (slot < 0 || slot >= CF_SLOTS) {
    plog("cmd: set slot %ld out of range (0..%d)", slot, CF_SLOTS - 1);
    return;
  }
  bool on = val >= 0;
  long v = val;
  switch (slot) {
  case CF_SLOT_LEVEL:
    if (v > 9999) {
      v = 9999;
      plog("cmd: level clamped to 9999");
    }
    break;
  case CF_SLOT_PROG:
    if (v > 100) {
      v = 100;
      plog("cmd: progress clamped to 100");
    }
    break;
  case CF_SLOT_TIER:
    if (v > 10) {
      v = 10;
      plog("cmd: tier clamped to 10 (1-3 bronze 4-6 silver 7-9 gold 10 platinum)");
    }
    break;
  default:
    if (v > 100000) {
      v = 100000;
      plog("cmd: count clamped to 100000");
    }
    break;
  }
  pthread_mutex_lock(&g_cf_mtx);
  /* v0.4.9: turning a slot off arms the revert (the next walk writes
   * the preserved real value back into the live record); turning it on
   * disarms any leftover intent */
  if (!on && g_cf.on[slot])
    g_cf.revert[slot] = true;
  if (on)
    g_cf.revert[slot] = false;
  g_cf.on[slot] = on;
  g_cf.val[slot] = (int32_t)v;
  pthread_mutex_unlock(&g_cf_mtx);
  plog("cmd: set slot=%ld val=%ld (%s)", slot, v, on ? "fake on" : "off");
  cf_apply_all();
  config_save();
}

static void cmd_real(long slot) {
  g_cc_last_cmd = time(NULL); /* /ccdump: command-age timeline */
  if (slot == 7) { /* accountId flag off */
    pthread_mutex_lock(&g_cf_mtx);
    g_acc_want = false;
    pthread_mutex_unlock(&g_cf_mtx);
    plog("cmd: real slot=7 (accountid off)");
    cf_apply_all();
    config_save();
    return;
  }
  if (slot < 0 || slot >= CF_SLOTS) {
    plog("cmd: real slot %ld out of range (0..%d)", slot, CF_SLOTS - 1);
    return;
  }
  pthread_mutex_lock(&g_cf_mtx);
  /* v0.4.9: arm the revert - the next walk writes the preserved real
   * value back into the live record instead of leaving the fake there */
  if (g_cf.on[slot])
    g_cf.revert[slot] = true;
  g_cf.on[slot] = false;
  pthread_mutex_unlock(&g_cf_mtx);
  /* NB (pre-0.4.9): the fake used to stay in the object until the
   * record was re-fetched from PSN and "off" only stopped enforcing it;
   * with the revert armed the preserved real value is written back on
   * the next walk (if one was ever snapshotted) */
  plog("cmd: real slot=%ld (stop enforcing)", slot);
  cf_apply_all();
  config_save();
}

static void cmd_dump(long id) {
  if (id < 0 || id >= HK_COUNT) {
    plog("cmd: dump id %ld out of range", id);
    return;
  }
  uint32_t seq = ++g_dump_seq;
  uint32_t cmd = ((uint32_t)id << 8) | seq;
  pthread_mutex_lock(&g_hosts_mtx);
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    if (!h->hooked || !h->blob_va || !host_sane(h))
      continue;
    ctl_write_u32_pt(h, CTL_DUMP_CMD, cmd);
  }
  pthread_mutex_unlock(&g_hosts_mtx);
  plog("cmd: dump id=%ld seq=%u queued (fires on next call)", id,
       (unsigned)seq);
}

/* forward decls used by the /mem route (defined next to the HTTP layer) */
static void reply(int fd, const char *body);
static int parse_int_after(const char *hay, const char *key, long *out);

/* queue the GC heap scan: cmd = (0xFF << 8) | seq - the worker executes
 * do_heapscan on the next hook tick of any kind */
static void cmd_scanheap(void) {
  uint32_t seq = ++g_dump_seq;
  uint32_t cmd = (0xFFu << 8) | seq;
  pthread_mutex_lock(&g_hosts_mtx);
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    if (!h->hooked || !h->blob_va || !host_sane(h))
      continue;
    ctl_write_u32_pt(h, CTL_DUMP_CMD, cmd);
  }
  pthread_mutex_unlock(&g_hosts_mtx);
  plog("cmd: scanheap seq=%u queued (fires on next tick)", (unsigned)seq);
}

/* /mem?addr=HEX&len=1..256 - raw memory read of the host (diagnostics) */
static void cmd_mem_http(int fd, const char *req) {
  const char *p = strstr(req, "addr=");
  if (!p) {
    reply(fd, "usage: /mem?addr=HEXADDR&len=1..256\n");
    return;
  }
  unsigned long long addr = strtoull(p + 5, NULL, 16);
  long len = 64;
  if (parse_int_after(req, "len=", &len) != 0 || len < 1)
    len = 64;
  if (len > 256)
    len = 256;

  uint8_t buf[256];
  int rc = -1;
  pthread_mutex_lock(&g_hosts_mtx); /* kernel_copyout is not thread-safe */
  struct mono_host *h = NULL;
  for (size_t k = 0; k < g_nhosts && !h; k++)
    if (g_hosts[k].hooked)
      h = &g_hosts[k];
  if (h)
    rc = rd_mem(h->pid, (uintptr_t)addr, buf, (size_t)len);
  pthread_mutex_unlock(&g_hosts_mtx);

  if (!h || rc != 0) {
    reply(fd, "MEM read failed\n");
    return;
  }
  char out[1400];
  size_t o = 0;
  o += (size_t)snprintf(out + o, sizeof(out) - o, "MEM 0x%012llx len=%ld\n",
                        addr, len);
  for (long off = 0; off < len; off += 16) {
    o += (size_t)snprintf(out + o, sizeof(out) - o, "  %04lx:", (unsigned long)off);
    for (long b = 0; b < 16 && off + b < len; b++)
      o += (size_t)snprintf(out + o, sizeof(out) - o, " %02x", buf[off + b]);
    o += (size_t)snprintf(out + o, sizeof(out) - o, "\n");
  }
  reply(fd, out);
}

/* /rnpsdec?in=PATH&out=PATH - decrypt a ReactNative .ps.bundle via the
 * kernel rnps driver (ioctl 0xC0105203 verifyDecryptRnpsBundle, same
 * trick as zecoxao/decrypt_rnps) and write the plaintext copy to out.
 * Purely additive diagnostics: unused until called over HTTP. */
struct rnps_ioctl_args { void *buffer; int size; int error; };

#define RNPSDEC_MAX (32u * 1024u * 1024u)

static void cmd_rnpsdec_http(int fd, const char *req) {
  char in[256] = "", out[256] = "";
  const char *p = strstr(req, "in=");
  if (p) {
    size_t n = 0;
    p += 3;
    while (*p && *p != '&' && *p != ' ' && *p != '\r' && *p != '\n' &&
           n + 1 < sizeof(in))
      in[n++] = *p++;
    in[n] = 0;
  }
  p = strstr(req, "out=");
  if (p) {
    size_t n = 0;
    p += 4;
    while (*p && *p != '&' && *p != ' ' && *p != '\r' && *p != '\n' &&
           n + 1 < sizeof(out))
      out[n++] = *p++;
    out[n] = 0;
  }
  if (!in[0] || !out[0]) {
    reply(fd, "usage: /rnpsdec?in=/system_ex/rnps/apps/NPXS40025/"
              "application.ps.bundle&out=/data/rnps_dec/NPXS40025.bin\n");
    return;
  }
  mkdir("/data/rnps_dec", 0777); /* best effort */

  int fi = open(in, O_RDONLY, 0);
  if (fi < 0) {
    char b[160];
    snprintf(b, sizeof(b), "RNPSDEC: open(%s) failed errno=%d\n", in, errno);
    reply(fd, b);
    return;
  }
  off_t fsz = lseek(fi, 0, SEEK_END);
  lseek(fi, 0, SEEK_SET);
  if (fsz <= 0 || (size_t)fsz > RNPSDEC_MAX) {
    char b[160];
    snprintf(b, sizeof(b), "RNPSDEC: bad size %lld\n", (long long)fsz);
    reply(fd, b);
    close(fi);
    return;
  }
  size_t total = (size_t)fsz;
  uint8_t *buf = (uint8_t *)malloc(total);
  if (!buf) {
    reply(fd, "RNPSDEC: malloc failed\n");
    close(fi);
    return;
  }
  size_t got = 0;
  while (got < total) {
    ssize_t r = read(fi, buf + got, total - got);
    if (r <= 0)
      break;
    got += (size_t)r;
  }
  close(fi);
  if (got != total) {
    char b[160];
    snprintf(b, sizeof(b), "RNPSDEC: short read %zu/%zu\n", got, total);
    reply(fd, b);
    free(buf);
    return;
  }

  struct rnps_ioctl_args args;
  args.buffer = buf;
  args.size = (int)total;
  args.error = 0x800F1225;
  int di = open("/dev/rnps", O_RDWR);
  if (di < 0) {
    char b[160];
    snprintf(b, sizeof(b), "RNPSDEC: open(/dev/rnps) failed errno=%d\n", errno);
    reply(fd, b);
    free(buf);
    return;
  }
  int irc = ioctl(di, 0xC0105203, &args);
  int ierr = errno;
  close(di);
  plog("rnpsdec: ioctl rc=%d args.error=0x%08x size=%zu errno=%d", irc,
       args.error, total, ierr);

  int fo = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fo < 0) {
    char b[160];
    snprintf(b, sizeof(b), "RNPSDEC: open(%s) failed errno=%d\n", out, errno);
    reply(fd, b);
    free(buf);
    return;
  }
  size_t written = 0;
  while (written < total) {
    ssize_t w = write(fo, buf + written, total - written);
    if (w <= 0)
      break;
    written += (size_t)w;
  }
  close(fo);
  free(buf);
  char b[256];
  snprintf(b, sizeof(b),
           "RNPSDEC: in=%s out=%s size=%zu written=%zu ioctl rc=%d "
           "err=0x%08x errno=%d\n",
           in, out, total, written, irc, args.error, ierr);
  reply(fd, b);
}

/* diag host pick (call with g_hosts_mtx held): prefer a hooked host,
 * else any host with a mapped TrophyAccessor - lets /dmem and /cache
 * work even while the cache chain is still pending.  Hosts marked dead
 * (pid gone / vmspace released) are skipped - otherwise a crashed
 * ShellUI keeps winning the pick forever and every consumer bangs into
 * its released vmspace (2026-11-13: 10 JMPATCH failures/s for 388s). */
static struct mono_host *pick_host_for_diag(void) {
  for (size_t k = 0; k < g_nhosts; k++)
    if (g_hosts[k].hooked && !g_hosts[k].dead)
      return &g_hosts[k];
  for (size_t k = 0; k < g_nhosts; k++)
    if (g_hosts[k].map_ta && !g_hosts[k].dead)
      return &g_hosts[k];
  return NULL;
}

/* /dmem?addr=HEX&len=1..256 - honest host read via the dmap page walk.
 * (/mem uses the mdbg memop, which provably LIES for foreign pids:
 * round 15 caught it returning the payload's own buffer content.) */
static void cmd_dmem_http(int fd, const char *req) {
  const char *p = strstr(req, "addr=");
  if (!p) {
    reply(fd, "usage: /dmem?addr=HEXADDR&len=1..256\n");
    return;
  }
  unsigned long long addr = strtoull(p + 5, NULL, 16);
  long len = 64;
  if (parse_int_after(req, "len=", &len) != 0 || len < 1)
    len = 64;
  if (len > 256)
    len = 256;

  uint8_t buf[256];
  int rc = -1;
  pthread_mutex_lock(&g_hosts_mtx); /* kernel memops are not thread-safe */
  struct mono_host *h = pick_host_for_diag();
  if (h)
    rc = proc_read_dmap(h->pid, (uintptr_t)addr, buf, (size_t)len);
  pthread_mutex_unlock(&g_hosts_mtx);

  if (!h || rc != 0) {
    reply(fd, "DMEM read failed\n");
    return;
  }
  char out[1400];
  size_t o = 0;
  o += (size_t)snprintf(out + o, sizeof(out) - o, "DMEM 0x%012llx len=%ld\n",
                        addr, len);
  for (long off = 0; off < len; off += 16) {
    o += (size_t)snprintf(out + o, sizeof(out) - o, "  %04lx:",
                          (unsigned long)off);
    for (long b = 0; b < 16 && off + b < len; b++)
      o += (size_t)snprintf(out + o, sizeof(out) - o, " %02x", buf[off + b]);
    o += (size_t)snprintf(out + o, sizeof(out) - o, "\n");
  }
  reply(fd, out);
}

/* ------------------------------------------------------------------ */
/* /vmmap, /jmpatch - host vm_map walk (splay tree) + Hermes bytecode    */
/* patch.                                                                */
/*                                                                       */
/* KP-safety (session verdict 2026-11-10): kernel .text is XOM under the */
/* HV - ANY primitive touch panics, and the SDK copyout does not handle  */
/* faults.  Therefore: (a) every kernel pointer is validated with the    */
/* same heap heuristic the SDK uses before dereferencing (kernel .text   */
/* has hi16 == 0xffff and is rejected), (b) user pages are only touched  */
/* through the PTE-validated dmap walk (present bit checked before every */
/* read), (c) every physical read must land inside the kernel dmap window */
/* (DRAM itself sits far above 4GB on PS5), (d) no mdbg calls on          */
/* unvalidated ranges.  Userland pages of any protection (incl. r-x) are  */
/* proven dmap-safe (on console).                                         */
/*                                                                       */
/* vm_map entry layout (ps5-payload-sdk crt/kernel.c kernel_get_vmem_    */
/* entry; matches the 13.60 kernel decompile): +0x08 next, +0x10 left,   */
/* +0x18 right, +0x20 start, +0x28 end, +0x64 protection(u8).  The tree  */
/* root pointer lives at vmspace+0x1d0 on FW 11.20 (SDK case 0x11200000).*/
/*                                                                       */
/* /jmpatch scans readable regions for two unique Hermes-bytecode gates  */
/* and rewrites one byte in each so level/tier/progress render offline:  */
/*  - NPXS40025 (Trophies app, F#13512 header): JmpFalseLong(isOnline)   */
/*    Addr32 operand 173 -> 6 (0x95 + 6 = 0x9B = next instruction) turns */
/*    the conditional jump into a no-op.                                 */
/*  - NPXS40013 (player profile, F#20514 summary builder): the ternary   */
/*    level/tier/progress = (mode === 'offline') ? null : value compiles */
/*    to StrictEq('offline', r15=mode) + three JmpTrue(+6, r15) guards.  */
/*    Pointing the compare at r14 (numUnlockedTrophies, a number) makes  */
/*    it always false, so all three Movs run and the record values       */
/*    survive (counts were never gated - matches the live symptom).      */
/* Idempotent: the patch byte itself is wildcarded during the sig match; */
/* finding op_new there means this copy was patched before.              */

#define JW_OFF_VMSPACE_ROOT 0x1d0ull /* KERNEL_OFFSET_VMSPACE_P_ROOT (11.20) */

struct jw_pat {
  const char *name;
  const uint8_t *sig;
  uint16_t sig_len;
  uint16_t op_off;        /* patch byte offset inside sig (wildcarded) */
  uint8_t op_old, op_new; /* op_new doubles as the already-patched marker */
  uint64_t hbc_sig_off;   /* sig offset inside the HBC file */
  uint64_t filelen_min;   /* whole HBC must fit into the region */
};

/* NPXS40025: GetByIdShort 'View' + JmpFalseLong(173, r0) +
 * LoadFromEnvironment + GetByIdShort 'jsxs' ..., unique in the whole HBC
 * (local dump: exactly 1 hit at 0x26c07c) */
static const uint8_t jw_sig25[17] = {
    0x34, 0x01, 0x01, 0x0B, 0x39, 0x91, 0xAD, 0x00, 0x00, 0x00,
    0x00, 0x2E, 0x04, 0x06, 0x05, 0x34, 0x0A};

/* NPXS40013 F#20514 offline ternary: LoadConstString 'offline' +
 * StrictEq(dst r15, src1 r9='offline', src2 r15=mode) +
 * {LoadConstNull, JmpTrue +6 r15, Mov} x3 for level/tier/progress;
 * unique in the whole HBC (local dump: exactly 1 hit at 0x33b325 =
 * F#20514 @0x33b27c + 0xa9) */
static const uint8_t jw_sig13[32] = {
    0x71, 0x09, 0x6C, 0x40, 0x0F, 0x0F, 0x09, 0x0F, 0x75, 0x09,
    0x8E, 0x06, 0x0F, 0x08, 0x09, 0x08, 0x75, 0x08, 0x8E, 0x06,
    0x0F, 0x08, 0x08, 0x07, 0x75, 0x07, 0x8E, 0x06, 0x0F, 0x08,
    0x07, 0x02};

static const struct jw_pat jw_pats[] = {
    {"P40025", jw_sig25, sizeof(jw_sig25), 6, 0xAD, 0x06, 0x26C07Cull,
     0x40000ull},
    {"P40013", jw_sig13, sizeof(jw_sig13), 7, 0x0F, 0x0E, 0x33B325ull,
     0x40000ull},
};
#define JW_PAT_N ((int)(sizeof(jw_pats) / sizeof(jw_pats[0])))
#define JW_SIG_MAX 32 /* longest jw_pats[] sig: buffer + carry sizing */

struct jw_vme {
  uint64_t start;
  uint64_t end;
  uint8_t prot;
};

/* mirror of SDK kernel_is_heap_addr: rejects NULL/misaligned/non-kernel
 * and - critically - kernel .text/.rodata windows (hi16 0x0000/0xffff) */
static int jw_kptr_ok(uint64_t p) {
  unsigned int hi;
  if (!p || (p & 7))
    return 0;
  if ((p >> 48) != 0xffffull)
    return 0;
  hi = (unsigned int)((p >> 32) & 0xffffull);
  if (hi == 0 || hi == 0xffff)
    return 0;
  return 1;
}

/* collect the vm_map entries of pid (in-order tree walk).
 * *reason / *seen_out (optional) report how the walk ended:
 *   0 = clean list end, 1 = cap reached (seen > stored), 2 = bad entry
 *   (en<=st or start in kernel space), 3 = non-ascending start (cycle or
 *   corrupt chain - real vm_map lists are strictly ascending), 4 = copyout
 *   failed, 5 = dead link (failed the kernel-heap heuristic) */
static int jw_vmwalk(pid_t pid, struct jw_vme *out, int max, int *reason,
                     int *seen_out) {
  uint64_t proc, vmspace = 0, root = 0, e, next;
  int n = 0, i, seen = 0;
  uint64_t last = 0; /* start of the previous valid entry */

  if (reason)
    *reason = 0;
  if (seen_out)
    *seen_out = 0;
  if (!(proc = kernel_get_proc(pid)))
    return -1;
  if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE, &vmspace,
                     sizeof(vmspace)))
    return -1;
  if (!jw_kptr_ok(vmspace))
    return -2;
  if (kernel_copyout(vmspace + JW_OFF_VMSPACE_ROOT, &root, sizeof(root)))
    return -1;
  if (!jw_kptr_ok(root))
    return -3;

  /* leftmost entry = tree minimum */
  e = root;
  for (i = 0; i < 4096; i++) {
    if (!jw_kptr_ok(e))
      return -4;
    if (kernel_copyout(e + 0x10, &next, sizeof(next)))
      return -1;
    if (!next)
      break;
    e = next;
  }

  /* in-order successor chain (+0x08), same iteration the SDK uses */
  for (i = 0; i < 65536; i++) {
    uint64_t st = 0, en = 0;
    uint8_t pr = 0;
    if (!jw_kptr_ok(e)) {
      if (reason)
        *reason = 5;
      break;
    }
    if (kernel_copyout(e + 0x20, &st, sizeof(st)) ||
        kernel_copyout(e + 0x28, &en, sizeof(en)) ||
        kernel_copyout(e + 0x64, &pr, sizeof(pr))) {
      if (reason)
        *reason = 4;
      break;
    }
    if (en <= st || st >= 0x800000000000ull) {
      if (reason)
        *reason = 2; /* ran into kernel space / corrupt chain */
      break;
    }
    seen++;
    if (seen > 1 && st <= last) {
      if (reason)
        *reason = 3; /* cycle/garbage: abort, keep the sane prefix */
      break;
    }
    last = st;
    if (n < max) {
      out[n].start = st;
      out[n].end = en;
      out[n].prot = pr;
      n++;
    }
    if (kernel_copyout(e + 0x08, &e, sizeof(e))) {
      if (reason)
        *reason = 4;
      break;
    }
    if (!e)
      break; /* reason stays 0 = clean end of list */
  }
  if (reason && *reason == 0 && seen > n)
    *reason = 1; /* more entries than the buffer holds */
  if (seen_out)
    *seen_out = seen;
  return n;
}

/* cached page-table context: one copyout per table page instead of per
 * entry, so hole pages inside big reservations cost nothing */
struct jw_ctx {
  pid_t pid;
  uint64_t dmap;
  uint64_t pml4_phys;
  uint8_t have_pml4;
  uint64_t pml4[512];
  uint64_t pdpt_key, pdpt[512];
  uint64_t pd_key, pd[512];
  uint64_t pt_key, pt[512];
};
static struct jw_ctx g_jw;
/* JWFAST probe resume point: a tick whose budget ran out continues the
 * region walk here on the next tick (audit 2026-11-14) */
static uint64_t g_jw_cur_va;
static int g_jw_cur_i;

static int jw_ctx_init(pid_t pid) {
  uint64_t proc, vmspace = 0, pml4u = 0, cr3 = 0;

  memset(&g_jw, 0, sizeof(g_jw));
  g_jw.pid = pid;
  if (!(proc = kernel_get_proc(pid))) {
    plog("JMPATCH: ctx get_proc(%d) failed", pid);
    return -1;
  }
  if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE, &vmspace,
                     sizeof(vmspace))) {
    plog("JMPATCH: ctx vmspace copyout failed errno=%d", errno);
    return -1;
  }
  if (!jw_kptr_ok(vmspace)) {
    plog("JMPATCH: ctx vmspace=0x%012llx rejected by heap heuristic",
         (unsigned long long)vmspace);
    return -2;
  }
  /* pmap+0x20 holds the dmap alias of the user PML4, pmap+0x28 the raw
   * cr3 (procio.h proc_getpaddr uses the same slots).  PS5 physical DRAM
   * windows reach far above 4GB (live: ShellUI cr3=0x887965000), so the
   * sanity check is the derived dmap base, not a physical bound. */
  if (kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20, &pml4u,
                     sizeof(pml4u)) ||
      kernel_copyout(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28, &cr3,
                     sizeof(cr3))) {
    plog("JMPATCH: ctx pmap copyout failed errno=%d", errno);
    return -1;
  }
  /* the dmap window on PS5 is 0xFFFFF00... (NOT the 0xffff80 self-map
   * shape), so the only safe check is: pml4u looks like a kernel dmap
   * alias, cr3 is a sane phys addr below it, and the derived window
   * equals OUR OWN dmap base (proven working) - checked below as rc=-5 */
  if (!(pml4u & ~0xfffull) || (pml4u >> 48) != 0xffffull ||
      !(cr3 & ~0xfffull) || cr3 >= pml4u) {
    plog("JMPATCH: ctx pml4u=0x%016llx cr3=0x%016llx looks wrong",
         (unsigned long long)pml4u, (unsigned long long)cr3);
    return -3;
  }
  if (!(g_jw.dmap = proc_dmap_base())) {
    plog("JMPATCH: ctx dmap base unavailable");
    return -4;
  }
  if (g_jw.dmap != pml4u - cr3) {
    plog("JMPATCH: ctx dmap mismatch own=0x%016llx host=0x%016llx",
         (unsigned long long)g_jw.dmap,
         (unsigned long long)(pml4u - cr3));
    return -5;
  }
  g_jw.pml4_phys = cr3 & PROC_PG_FRAME;
  return 0;
}

/* PTE-validated physical reads only: a present user PTE maps RAM, so the
 * real guard is that dmap+paddr stays inside the kernel window (MMIO
 * apertures can hang the copyout).  DRAM itself lives well above 4GB. */
static int jw_readphys(uint64_t paddr, void *buf, size_t len) {
  if (!paddr || (paddr & 0xfffull) || paddr >= 0x8000000000ull)
    return -1;
  if (((g_jw.dmap + paddr) >> 48) != 0xffffull)
    return -1;
  return kernel_copyout((intptr_t)(g_jw.dmap + paddr), buf, len);
}

/* resolve va -> physical, 0 if not mapped (PTE-validated, KP-safe) */
static int jw_page_paddr(uint64_t va, uint64_t *out) {
  unsigned i4 = (unsigned)((va >> 39) & 511);
  unsigned i3 = (unsigned)((va >> 30) & 511);
  unsigned i2 = (unsigned)((va >> 21) & 511);
  unsigned i1 = (unsigned)((va >> 12) & 511);
  uint64_t pml4e, pdpte, pde, pte, tbl;

  if (!g_jw.have_pml4) {
    if (jw_readphys(g_jw.pml4_phys, g_jw.pml4, sizeof(g_jw.pml4)))
      return -1;
    g_jw.have_pml4 = 1;
  }
  pml4e = g_jw.pml4[i4];
  if (!(pml4e & PROC_PG_V))
    return -1;
  tbl = pml4e & PROC_PG_FRAME;
  if (g_jw.pdpt_key != tbl) {
    if (jw_readphys(tbl, g_jw.pdpt, sizeof(g_jw.pdpt)))
      return -1;
    g_jw.pdpt_key = tbl;
  }
  pdpte = g_jw.pdpt[i3];
  if (!(pdpte & PROC_PG_V))
    return -1;
  if (pdpte & PROC_PG_PS) { /* 1GB page (phys bits 30..51, PAT@12 excluded) */
    *out = (pdpte & ((1ull << 52) - (1ull << 30))) | (va & ((1ull << 30) - 1));
    return 0;
  }
  tbl = pdpte & PROC_PG_FRAME;
  if (g_jw.pd_key != tbl) {
    if (jw_readphys(tbl, g_jw.pd, sizeof(g_jw.pd)))
      return -1;
    g_jw.pd_key = tbl;
  }
  pde = g_jw.pd[i2];
  if (!(pde & PROC_PG_V))
    return -1;
  if (pde & PROC_PG_PS) { /* 2MB page (phys bits 21..51, PAT@12 excluded) */
    *out = (pde & ((1ull << 52) - (1ull << 21))) | (va & ((1ull << 21) - 1));
    return 0;
  }
  tbl = pde & PROC_PG_FRAME;
  if (g_jw.pt_key != tbl) {
    if (jw_readphys(tbl, g_jw.pt, sizeof(g_jw.pt)))
      return -1;
    g_jw.pt_key = tbl;
  }
  pte = g_jw.pt[i1];
  if (!(pte & PROC_PG_V))
    return -1;
  *out = (pte & PROC_PG_FRAME) | (va & 0xfffull);
  return 0;
}

/* shared region list for /vmmap and /jmpatch - all users hold
 * g_hosts_mtx, so one buffer serves everyone */
static struct jw_vme g_jw_ents[24576];

static void cmd_vmmap_http(int fd) {
  static struct jw_vme bigs[16]; /* ring: last big entries (tail view) */
  struct jw_vme *ents = g_jw_ents;
  int maxe = (int)(sizeof(g_jw_ents) / sizeof(g_jw_ents[0]));
  char out[8000];
  size_t o = 0;
  int n = -1, big = 0, nb = 0, reason = -1, walked = -1;
  uint64_t tot = 0;
  struct mono_host *h;

  pthread_mutex_lock(&g_hosts_mtx);
  h = pick_host_for_diag();
  if (h)
    n = jw_vmwalk(h->pid, ents, maxe, &reason, &walked);
  else
    n = -100; /* no host: keep distinct from walk-fail rc=-1 */
  pthread_mutex_unlock(&g_hosts_mtx);

  if (n < 0) {
    if (n == -100)
      snprintf(out, sizeof(out), "VMMAP: no host\n");
    else
      snprintf(out, sizeof(out), "VMMAP walk failed rc=%d\n", n);
    reply(fd, out);
    return;
  }
  for (int i = 0; i < n; i++) {
    uint64_t sz = ents[i].end - ents[i].start;
    tot += sz;
    if (sz < 0x100000ull)
      continue;
    big++;
    if (nb < (int)(sizeof(bigs) / sizeof(bigs[0])))
      bigs[nb++] = ents[i];
    else {
      memmove(bigs, bigs + 1, (nb - 1) * sizeof(bigs[0]));
      bigs[nb - 1] = ents[i];
    }
  }
  /* summary first: the detail list may truncate, the totals must not */
  o += (size_t)snprintf(out + o, sizeof(out) - o,
                        "VMMAP entries=%d walked=%d stop=%d\n", n, walked,
                        reason);
  o += (size_t)snprintf(out + o, sizeof(out) - o,
                        "big(>=1MB)=%d total=%lluMB\n", big,
                        (unsigned long long)(tot >> 20));
  if (big <= 26) {
    for (int i = 0; i < n; i++) {
      uint64_t sz = ents[i].end - ents[i].start;
      if (sz < 0x100000ull)
        continue;
      o += (size_t)snprintf(out + o, sizeof(out) - o,
                            "%012llx-%012llx %c%c%c %5llum\n",
                            (unsigned long long)ents[i].start,
                            (unsigned long long)ents[i].end,
                            (ents[i].prot & 1) ? 'r' : '-',
                            (ents[i].prot & 2) ? 'w' : '-',
                            (ents[i].prot & 4) ? 'x' : '-',
                            (unsigned long long)(sz >> 20));
    }
  } else {
    /* head 10 + tail ring: shows where the list degenerates */
    int shown = 0;
    for (int i = 0; i < n && shown < 10; i++) {
      uint64_t sz = ents[i].end - ents[i].start;
      if (sz < 0x100000ull)
        continue;
      o += (size_t)snprintf(out + o, sizeof(out) - o,
                            "%012llx-%012llx %c%c%c %5llum\n",
                            (unsigned long long)ents[i].start,
                            (unsigned long long)ents[i].end,
                            (ents[i].prot & 1) ? 'r' : '-',
                            (ents[i].prot & 2) ? 'w' : '-',
                            (ents[i].prot & 4) ? 'x' : '-',
                            (unsigned long long)(sz >> 20));
      shown++;
    }
    o += (size_t)snprintf(out + o, sizeof(out) - o, "...tail...\n");
    for (int i = 0; i < nb; i++) {
      uint64_t sz = bigs[i].end - bigs[i].start;
      o += (size_t)snprintf(out + o, sizeof(out) - o,
                            "%012llx-%012llx %c%c%c %5llum\n",
                            (unsigned long long)bigs[i].start,
                            (unsigned long long)bigs[i].end,
                            (bigs[i].prot & 1) ? 'r' : '-',
                            (bigs[i].prot & 2) ? 'w' : '-',
                            (bigs[i].prot & 4) ? 'x' : '-',
                            (unsigned long long)(sz >> 20));
    }
  }
  reply(fd, out);
}

/* ------------------------------------------------------------------ */
/* v0.7 /pdump: full process memory dump in the spirit of the kernel   */
/* .data dump (PS5-Sync-clock srtc_kdump_file -> kernel-11.20-data.bin).*/
/* A self-describing file: a header + a region table, then the raw     */
/* bytes of every readable vm_map region, streamed in 0x4000 chunks;   */
/* chunks that fail proc_read_dmap (unmapped/uncached pages - the PTE  */
/* walk validates present bits, per KP guards) are zero-filled so the  */
/* region offsets in the table stay authoritative.  The dump runs on   */
/* its own thread; GET /pdump?stat=1 reports progress as JSON.         */

#define PDUMP_MAGIC   0x504d4450ull   /* "PDMP" little-endian */
#define PDUMP_CHUNK   0x4000          /* kernel pipe buffer proven size */
#define PDUMP_MAXREG  8192

struct pdump_reg {
  uint64_t start;   /* vm_map entry start                */
  uint64_t end;     /* vm_map entry end                  */
  uint64_t off;     /* offset of this region in the file */
  uint64_t prot;    /* vm_map protection (rwx bits)      */
};

static struct pdump_state {
  pthread_mutex_t mtx;
  bool running;         /* a dump thread is active        */
  bool finished;        /* terminal state reached         */
  bool ok;              /* dump completed without errors  */
  pid_t pid;            /* dumped process                 */
  uint64_t total;       /* bytes to dump (readable sums)  */
  uint64_t done;        /* bytes processed so far         */
  uint64_t failed;      /* chunks zero-filled             */
  char path[96];
  char err[96];
} g_pdump = {.mtx = PTHREAD_MUTEX_INITIALIZER};

static void *pdump_thread(void *arg) {
  (void)arg;
  struct pdump_state *st = &g_pdump;
  pid_t pid = st->pid; /* set before the thread starts, read-only since */

  /* own walk buffer: only one dump runs at a time (guarded by
   * g_pdump.running), so a static array is safe */
  static struct jw_vme ents[PDUMP_MAXREG];
  int reason = -1, walked = -1;
  int n = jw_vmwalk(pid, ents, PDUMP_MAXREG, &reason, &walked);
  if (n <= 0) {
    pthread_mutex_lock(&st->mtx);
    snprintf(st->err, sizeof(st->err), "vmmap walk failed rc=%d", n);
    st->running = false;
    st->finished = true;
    st->ok = false;
    pthread_mutex_unlock(&st->mtx);
    plogf("pdump pid=%d: vmmap walk failed rc=%d", pid, n);
    notify("PDUMP FAILED: vmmap walk");
    return NULL;
  }

  /* region table: readable regions only, running file offset */
  static struct pdump_reg regs[PDUMP_MAXREG];
  int nr = 0;
  uint64_t total = 0;
  for (int i = 0; i < n && nr < PDUMP_MAXREG; i++) {
    if (!(ents[i].prot & 1))
      continue; /* not readable - absent from the table */
    uint64_t len = ents[i].end - ents[i].start;
    if (!len)
      continue;
    regs[nr].start = ents[i].start;
    regs[nr].end = ents[i].end;
    regs[nr].off = total;
    regs[nr].prot = ents[i].prot;
    nr++;
    total += len;
  }
  if (!nr || !total) {
    pthread_mutex_lock(&st->mtx);
    snprintf(st->err, sizeof(st->err), "no readable regions (%d entries)", n);
    st->running = false;
    st->finished = true;
    st->ok = false;
    pthread_mutex_unlock(&st->mtx);
    plogf("pdump pid=%d: no readable regions (%d entries)", pid, n);
    notify("PDUMP FAILED: no readable regions");
    return NULL;
  }

  pthread_mutex_lock(&st->mtx);
  st->total = total;
  st->done = 0;
  st->failed = 0;
  pthread_mutex_unlock(&st->mtx);

  mkdir(LOG_DIR "/dumps", 0777);
  char path[96];
  snprintf(path, sizeof(path), LOG_DIR "/dumps/pdump-%d-%ld.bin", pid,
           (long)time(NULL));
  FILE *out = fopen(path, "wb");
  if (!out) {
    pthread_mutex_lock(&st->mtx);
    snprintf(st->err, sizeof(st->err), "cannot open %s (errno=%d)", path,
             errno);
    st->running = false;
    st->finished = true;
    st->ok = false;
    pthread_mutex_unlock(&st->mtx);
    plogf("pdump pid=%d: open %s failed (errno=%d)", pid, path, errno);
    notify("PDUMP FAILED: open");
    return NULL;
  }
  pthread_mutex_lock(&st->mtx);
  snprintf(st->path, sizeof(st->path), "%s", path);
  pthread_mutex_unlock(&st->mtx);

  /* header: magic, version, pid, nregs, reserved; then the region table
   * (4 x u64 LE, no padding); data starts right after the table */
  bool ok = true;
  uint64_t hdr[5] = {PDUMP_MAGIC, 1, (uint64_t)pid, (uint64_t)nr, 0};
  if (fwrite(hdr, 8, 5, out) != 5 ||
      fwrite(regs, sizeof(struct pdump_reg), (size_t)nr, out) != (size_t)nr) {
    plogf("pdump pid=%d: header write failed (errno=%d)", pid, errno);
    ok = false;
  }

  /* small chunks only: the pipe-based copyout path has a limited
   * kernel pipe buffer (proven dumpers use 0x4000).  Failed chunks are
   * zero-filled so the region offsets in the table stay authoritative. */
  static uint8_t buf[PDUMP_CHUNK];
  uint64_t done = 0, failed = 0;
  for (int r = 0; ok && r < nr; r++) {
    uint64_t len = regs[r].end - regs[r].start;
    for (uint64_t o = 0; ok && o < len; o += PDUMP_CHUNK) {
      size_t chunk = (len - o) >= PDUMP_CHUNK ? PDUMP_CHUNK
                                              : (size_t)(len - o);
      if (proc_read_dmap(pid, (uintptr_t)(regs[r].start + o), buf, chunk) !=
          0) {
        memset(buf, 0, chunk);
        failed++;
      }
      if (fwrite(buf, 1, chunk, out) != chunk) {
        plogf("pdump pid=%d: write failed @%#llx (errno=%d)", pid,
              (unsigned long long)(regs[r].start + o), errno);
        ok = false;
        break;
      }
      done += chunk;
      /* publish progress every ~16 MB (the UI polls every 2 s) */
      if ((done & 0xFFFFFF) < PDUMP_CHUNK) {
        pthread_mutex_lock(&st->mtx);
        st->done = done;
        st->failed = failed;
        pthread_mutex_unlock(&st->mtx);
      }
    }
  }

  if (fclose(out) != 0) {
    plogf("pdump pid=%d: fclose failed (errno=%d)", pid, errno);
    ok = false;
  }
  pthread_mutex_lock(&st->mtx);
  st->done = done;
  st->failed = failed;
  st->running = false;
  st->finished = true;
  st->ok = ok;
  if (ok) {
    snprintf(st->err, sizeof(st->err), "dumped %llu/%llu MB (zero %llu)",
             (unsigned long long)(done >> 20),
             (unsigned long long)(total >> 20),
             (unsigned long long)(failed * PDUMP_CHUNK >> 20));
  }
  pthread_mutex_unlock(&st->mtx);
  if (ok) {
    plogf("pdump pid=%d: done, %llu bytes -> %s", pid,
          (unsigned long long)done, path);
    notify("PDUMP done");
  } else {
    plogf("pdump pid=%d: FAILED mid-way (see log)", pid);
    notify("PDUMP FAILED");
  }
  return NULL;
}

static void cmd_pdump_http(int fd, const char *req) {
  char out[320];
  if (strstr(req, "stat=1")) {
    pthread_mutex_lock(&g_pdump.mtx);
    snprintf(out, sizeof(out),
             "{\"running\":%s,\"done\":%s,\"ok\":%s,\"pid\":%d,"
             "\"total\":%llu,\"done\":%llu,\"failed\":%llu,"
             "\"path\":\"%s\",\"err\":\"%s\"}",
             g_pdump.running ? "true" : "false",
             g_pdump.finished ? "true" : "false",
             g_pdump.finished && g_pdump.ok ? "true" : "false",
             (int)g_pdump.pid, (unsigned long long)g_pdump.total,
             (unsigned long long)g_pdump.done,
             (unsigned long long)g_pdump.failed, g_pdump.path,
             g_pdump.err);
    pthread_mutex_unlock(&g_pdump.mtx);
    reply(fd, out);
    return;
  }
  long pid = -1;
  if (parse_int_after(req, "pid=", &pid) != 0 || pid <= 0) {
    /* no explicit pid: dump the diag host (the engine's own target) */
    pthread_mutex_lock(&g_hosts_mtx);
    struct mono_host *h = pick_host_for_diag();
    pid = h ? h->pid : -1;
    pthread_mutex_unlock(&g_hosts_mtx);
    if (pid <= 0) {
      reply(fd, "PDUMP: no host (use /pdump?pid=N)\n");
      return;
    }
  }
  pthread_mutex_lock(&g_pdump.mtx);
  if (g_pdump.running) {
    pthread_mutex_unlock(&g_pdump.mtx);
    reply(fd, "PDUMP: busy\n");
    return;
  }
  g_pdump.running = true;
  g_pdump.finished = false;
  g_pdump.ok = false;
  g_pdump.pid = (pid_t)pid;
  g_pdump.total = 0;
  g_pdump.done = 0;
  g_pdump.failed = 0;
  g_pdump.path[0] = 0;
  g_pdump.err[0] = 0;
  pthread_mutex_unlock(&g_pdump.mtx);
  pthread_t t;
  if (pthread_create(&t, NULL, pdump_thread, NULL) != 0) {
    pthread_mutex_lock(&g_pdump.mtx);
    g_pdump.running = false;
    pthread_mutex_unlock(&g_pdump.mtx);
    reply(fd, "PDUMP: pthread_create failed\n");
    return;
  }
  pthread_detach(t);
  snprintf(out, sizeof(out), "PDUMP: started pid=%ld\n", pid);
  reply(fd, out);
}

/* region scan shared by /jmpatch: patches the offline gates wherever the
 * sigs live.  g_hosts_mtx must be held and jw_ctx_init(pid) must have
 * succeeded.  budget_sec caps wall time.  skip/reg counters are optional
 * (NULL on fast paths). */
static void jw_scan_locked(pid_t pid, const struct jw_vme *ents, int n,
                           int budget_sec, const char *tag, int *skipro,
                           int *skipn, int *skiphi, int *regs, int *hits,
                           int *patched, int *alreadyp, uint64_t *hbc_base,
                           uint64_t *scanned) {
  static uint8_t buf[JW_SIG_MAX - 1 + 0x1000];
  uint64_t minfl = ~0ull;
  time_t t0 = time(NULL);
  int p;

  for (p = 0; p < JW_PAT_N; p++)
    if (jw_pats[p].filelen_min < minfl)
      minfl = jw_pats[p].filelen_min;

  for (int i = 0; i < n; i++) {
    uint64_t a, end = ents[i].end, rsz = end - ents[i].start;
    /* scan readable OR executable regions: the live Hermes bytecode is
     * mapped --x (prot=4, observed 0x3ed88000 12m), and the scan reads
     * through the PTE-validated physical path, which does not care about
     * the mapping's protections (KP guard lives in jw_readphys). */
    if (end <= ents[i].start || !(ents[i].prot & 0x05)) {
      if (skipro)
        (*skipro)++;
      continue;
    }
    if (rsz < minfl) {
      if (skipn)
        (*skipn)++;
      continue;
    }
    /* RN heap sits around 0x8_1c0000000 (~522GB, past sessions) - the
     * old 64GB cap skipped exactly the region we need */
    if (ents[i].start >= 0x10000000000ull) { /* 1TB */
      if (skiphi)
        (*skiphi)++;
      continue;
    }
    if (regs)
      (*regs)++;
    plog("%s: scan %012llx-%012llx prot=%u size=%llum", tag,
         (unsigned long long)ents[i].start, (unsigned long long)end,
         ents[i].prot, (unsigned long long)(rsz >> 20));
    memset(buf, 0, JW_SIG_MAX - 1); /* no sig carry across regions */
    for (a = ents[i].start & ~0xfffull;
         a + 0x1000 <= end && time(NULL) - t0 < budget_sec; a += 0x1000) {
      uint64_t pa;
      if (jw_page_paddr(a, &pa) != 0) {
        memset(buf, 0, JW_SIG_MAX - 1); /* hole: don't join sig across it */
        continue;
      }
      if (jw_readphys(pa, buf + JW_SIG_MAX - 1, 0x1000) != 0) {
        memset(buf, 0, JW_SIG_MAX - 1);
        continue;
      }
      *scanned += 0x1000;
      /* buf[i] maps to VA a - (JW_SIG_MAX - 1) + i (carry prefix) */
      for (size_t k = 0; k + JW_SIG_MAX <= sizeof(buf); k++) {
        for (p = 0; p < JW_PAT_N; p++) {
          const struct jw_pat *pt = &jw_pats[p];
          uint8_t cur, chk = 0;
          uint64_t hit;
          if (rsz < pt->filelen_min ||
              memcmp(buf + k, pt->sig, pt->op_off) != 0)
            continue;
          cur = buf[k + pt->op_off];
          if (cur != pt->op_old && cur != pt->op_new)
            continue;
          if (pt->op_off + 1 < pt->sig_len &&
              memcmp(buf + k + pt->op_off + 1, pt->sig + pt->op_off + 1,
                     pt->sig_len - pt->op_off - 1) != 0)
            continue;
          hit = a - (JW_SIG_MAX - 1) + k;
          hits[p]++;
          if (!hbc_base[p])
            hbc_base[p] = hit - pt->hbc_sig_off;
          if (cur == pt->op_new) {
            alreadyp[p]++; /* previous run patched this copy */
          } else if (proc_write_dmap(pid, hit + pt->op_off, &pt->op_new,
                                     1) == 0 &&
                     proc_read_dmap(pid, hit + pt->op_off, &chk, 1) == 0 &&
                     chk == pt->op_new) {
            patched[p]++;
            plog("%s: %s patched @0x%012llx (hbc_base=0x%012llx)", tag,
                 pt->name, (unsigned long long)(hit + pt->op_off),
                 (unsigned long long)hbc_base[p]);
          }
          k += pt->sig_len - 1;
          break;
        }
      }
      memcpy(buf, buf + 0x1000, JW_SIG_MAX - 1); /* tail for next page */
    }
    if (time(NULL) - t0 >= budget_sec)
      break;
  }
}

/* /jmpatch - find the loaded NPXS40025/40013 Hermes bytecode in the host
 * and patch the offline render gates (see jw_pats above).  All under
 * g_hosts_mtx (kernel memops). */
static void cmd_jmpatch_http(int fd) {
  char out[1600];
  size_t o = 0;
  struct mono_host *h;
  pid_t pid = 0;
  int n, rc, regs = 0, skipro = 0, skipn = 0, skiphi = 0, wstop = -1,
      wseen = -1;
  int hits[JW_PAT_N] = {0}, patched[JW_PAT_N] = {0},
      alreadyp[JW_PAT_N] = {0};
  uint64_t scanned = 0, hbc_base[JW_PAT_N] = {0};

  pthread_mutex_lock(&g_hosts_mtx);
  h = pick_host_for_diag();
  if (h)
    pid = h->pid;
  n = pid ? jw_vmwalk(pid, g_jw_ents,
                      (int)(sizeof(g_jw_ents) / sizeof(g_jw_ents[0])), &wstop,
                      &wseen)
          : -100;
  rc = (n > 0) ? jw_ctx_init(pid) : -200;
  if (rc == 0)
    jw_scan_locked(pid, g_jw_ents, n, 120, "JMPATCH", &skipro, &skipn,
                   &skiphi, &regs, hits, patched, alreadyp, hbc_base,
                   &scanned);
  pthread_mutex_unlock(&g_hosts_mtx);

  o += (size_t)snprintf(out + o, sizeof(out) - o,
                        "JMPATCH pid=%d entries=%d walked=%d stop=%d "
                        "ctxrc=%d regs=%d skip(ro/small/high)=%d/%d/%d "
                        "scanned=%llumb\n",
                        pid, n, wseen, wstop, rc, regs, skipro, skipn, skiphi,
                        (unsigned long long)(scanned >> 20));
  for (int p = 0; p < JW_PAT_N; p++) {
    o += (size_t)snprintf(out + o, sizeof(out) - o,
                          "%s hits=%d patched=%d alreadyp=%d", jw_pats[p].name,
                          hits[p], patched[p], alreadyp[p]);
    if (hbc_base[p])
      o += (size_t)snprintf(out + o, sizeof(out) - o, " hbc_base=0x%012llx",
                            (unsigned long long)hbc_base[p]);
    o += (size_t)snprintf(out + o, sizeof(out) - o, "\n");
  }
  if (n < 0)
    o += (size_t)snprintf(out + o, sizeof(out) - o,
                          "vmwalk failed rc=%d (see /vmmap)\n", n);
  else if (rc != 0)
    o += (size_t)snprintf(out + o, sizeof(out) - o,
                          "ctx init failed rc=%d (details in log)\n", rc);
  else {
    int any = 0;
    for (int p = 0; p < JW_PAT_N; p++)
      any |= hits[p] | patched[p] | alreadyp[p];
    if (!any)
      o += (size_t)snprintf(out + o, sizeof(out) - o,
                            "no sig: bundles not loaded or region too small "
                            "(open Trophies/Profile, see /vmmap)\n");
  }
  reply(fd, out);
}

/* ---- ISA parity: IsServerAvailable offline stub (kstuff coexistence) --- */
/* kstuff-ldr's shellui_patch stubs sceNpTrophy[2]SystemIsServerAvailable in
 * SceShellUI (mov byte [rdi],0; xor eax,eax; ret = "server not available")
 * so the trophy app takes its offline path on a LAN-only console - PSN is
 * never reachable here, and with the native stub answering "available" the
 * app goes down the network path and errors out.  kstuff's implementation
 * is one-shot and loses boot races three ways: its patcher thread exits
 * forever when SceShellUI does not exist yet at kstuff start; it blocks up
 * to 30s on libSceNpTrophy.sprx - returning early (before even trying
 * libSceNpTrophy2, the only one that matters) when that legacy lib is not
 * loaded; and it only ever patches the instance current at that moment.
 * The sprx libs load lazily (trophy UI / app open), so "kstuff at boot"
 * regularly lands outside every window -> trophies fail until a manual
 * open-first-then-kstuff ordering (2026-11-13 problem 1).  We therefore
 * re-apply the same 6-byte stub ourselves, idempotently, every JWFAST tick
 * while a host lives: check-before-write (skip when already stubbed - by
 * us or by kstuff), readback verify, and re-arm whenever the lib unloads
 * and loads again.  This also covers a kstuff.elf that died before its
 * patcher thread started (its patch_app_db hits ud2 on a busy app.db).
 * Runs under g_hosts_mtx like every kernel-memop user; the resolved VA is
 * host .text, every access goes through the PTE-validated dmap path. */
#define ISA_TARGET_N 2
static const struct {
  const char *lib;
  const char *nid;
} kIsaTargets[ISA_TARGET_N] = {
    {"libSceNpTrophy2.sprx", "7xSkVM0yhV0"}, /* the one that matters */
    {"libSceNpTrophy.sprx", "-qjm2fFE64M"},  /* legacy, non-blocking */
};
static const uint8_t kIsaStub[6] = {0xC6, 0x07, 0x00, 0x31, 0xC0, 0xC3};

static void isa_patch_host_locked(struct mono_host *h) {
  for (int t = 0; t < ISA_TARGET_N; t++) {
    uint32_t handle = 0;
    if (kernel_dynlib_handle(h->pid, kIsaTargets[t].lib, &handle) != 0 ||
        handle == 0) {
      if (h->isa_state[t] != 0) {
        h->isa_state[t] = 0; /* unloaded (UI closed) - re-arm for the reload */
        plogf("ISA pid=%d: %s handle gone, re-arming", h->pid,
              kIsaTargets[t].lib);
      }
      continue;
    }
    intptr_t fn = kernel_dynlib_resolve(h->pid, handle, kIsaTargets[t].nid);
    uint8_t cur[6];
    if (fn <= 0)
      continue;
    /* 2026-11-15: the common case (page already faulted in) no longer
     * issues any mdbg memop at all.  A foreign mdbg read is proxied by
     * the kernel into a thread of the target process; a stale fn (the
     * module unloaded/moved between resolve and memop) faults there and
     * kills an innocent host thread (ShellUI "proxied exception" crash
     * verdict).  The explicit fault-in stays only for a not-present
     * page and only for a fn that still looks like a user .text VA. */
    if (proc_read_dmap(h->pid, (uintptr_t)fn, cur, sizeof(cur)) != 0) {
      if (!(fn > 0x1000 && fn < 0x0000800000000000ULL && !(fn & 0xf)))
        continue;
      uint8_t fin[6];
      (void)mdbg_copyout(h->pid, (intptr_t)fn, fin, sizeof(fin));
      if (proc_read_dmap(h->pid, (uintptr_t)fn, cur, sizeof(cur)) != 0)
        continue; /* still not faulted in - the next tick catches it */
    }
    if (memcmp(cur, kIsaStub, sizeof(cur)) == 0) {
      if (h->isa_state[t] != 1) {
        h->isa_state[t] = 1;
        plogf("ISA pid=%d: %s stub already present @0x%012llx", h->pid,
              kIsaTargets[t].lib, (unsigned long long)fn);
      }
      continue;
    }
    /* sanity gate: only overwrite a plausible native prologue.  Zeroed
     * memory, an immediate ret or an existing detour (E9/EB/FF 25) means
     * the resolve went wrong or another patcher got here first - blind
     * writing 6 bytes over an unknown target is how hosts die
     * (audit 2026-11-14).  A refused entry is retried: the page may
     * simply not have been fully faulted in yet. */
    static const uint8_t isa_zero6[6] = {0};
    if (memcmp(cur, isa_zero6, sizeof(cur)) == 0 || cur[0] == 0xC3 ||
        cur[0] == 0xE9 || cur[0] == 0xEB ||
        (cur[0] == 0xFF && cur[1] == 0x25)) {
      if (h->isa_state[t] != 3) {
        h->isa_state[t] = 3;
        plogf("ISA pid=%d: %s @0x%012llx unexpected prologue "
              "%02x %02x %02x %02x %02x %02x - not patching",
              h->pid, kIsaTargets[t].lib, (unsigned long long)fn, cur[0],
              cur[1], cur[2], cur[3], cur[4], cur[5]);
      }
      continue;
    }
    /* native prologue: apply the offline stub and verify the readback */
    uint8_t rb[6];
    if (proc_write_dmap(h->pid, (uintptr_t)fn, kIsaStub,
                        sizeof(kIsaStub)) == 0 &&
        proc_read_dmap(h->pid, (uintptr_t)fn, rb, sizeof(rb)) == 0 &&
        memcmp(rb, kIsaStub, sizeof(rb)) == 0) {
      h->isa_state[t] = 1;
      plogf("ISA pid=%d: %s!%s @0x%012llx -> offline stub applied "
            "(was %02x %02x %02x %02x %02x %02x)",
            h->pid, kIsaTargets[t].lib, kIsaTargets[t].nid,
            (unsigned long long)fn, cur[0], cur[1], cur[2], cur[3], cur[4],
            cur[5]);
    } else if (h->isa_state[t] != 2) {
      h->isa_state[t] = 2; /* retry on the next tick, log only once */
      plogf("ISA pid=%d: %s native @0x%012llx, stub write failed - retrying",
            h->pid, kIsaTargets[t].lib, (unsigned long long)fn);
    }
  }
}

/* ---- JWFAST: patch-on-decrypt prober (background thread) --------------- */
/* The manual /jmpatch is too slow to beat the first render: a fresh app
 * open decrypts the bundle into a NEW heap container and the RN app
 * renders its (offline-gated) header within ~1-2s, while the full scan
 * takes minutes.  Every observed container copy lands at the same slab
 * offsets - hbc_base = 0x4b20 (mod 1MB), 4/4 - so the poller probes one
 * 4-byte window per 1MB of each mapped region for the Hermes magic
 * (c6 1f bc 03) and patches the gates immediately on a fresh copy,
 * before Hermes ever runs the gate functions.  Same PTE-validated phys
 * readers as jw_scan (KP guards live in jw_readphys); g_hosts_mtx held
 * per tick (kernel memops are not thread-safe).  A second probe family
 * at ...b20 (mod 1MB) covers a different slab layout, should the heap
 * arena geometry ever change. */

#define JWFAST_TICK_US (100 * 1000)
#define JWFAST_MAGIC   0x03bc1fc6ull /* "c6 1f bc 03" little-endian */
/* after this many consecutive jw_ctx_init failures (~3s at the 100ms
 * tick) the picked host is marked dead and a host rescan is forced -
 * self-recovery after a ShellUI crash (2026-11-13: the engine stayed
 * blind from host death to its own death, spamming JMPATCH ctx
 * failures 10x/s and never noticing the respawned ShellUI) */
#define JW_CTX_FAIL_RESYNC 30
#define JWFAST_RESCAN_SEC  120 /* same window as GET /rescan */

#ifndef SYS_clock_gettime
#define SYS_clock_gettime 232 /* Prospero numbering (sync-clock proven) */
#endif
#ifndef CLOCK_ID_MONOTONIC
#define CLOCK_ID_MONOTONIC 4
#endif
/* probe budget per tick: the full region walk under g_hosts_mtx would
 * hold the lock for hundreds of ms on a big address space and starve
 * the cachefake ticker + every HTTP command (audit 2026-11-14) */
#define JWFAST_BUDGET_MS 50

/* monotonic milliseconds - time() has 1s granularity, useless for a
 * per-tick probe budget */
static uint64_t jw_mono_ms(void) {
  struct timespec ts;
  if (syscall(SYS_clock_gettime, CLOCK_ID_MONOTONIC, &ts) != 0)
    return 0;
  return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* same guards as jw_readphys, but with an intra-page offset (the probe
 * windows are not page-aligned); jw_readphys itself stays strict */
static int jw_readphys_off(uint64_t paddr, size_t off, void *buf,
                           size_t len) {
  if (!paddr || (paddr & 0xfffull) || paddr >= 0x8000000000ull)
    return -1;
  if (off + len > 0x1000)
    return -1;
  if (((g_jw.dmap + paddr + off) >> 48) != 0xffffull)
    return -1;
  return kernel_copyout((intptr_t)(g_jw.dmap + paddr + off), buf, len);
}

/* va -> buf through the jw PTE walk, page-crossing safe.  Caller holds
 * g_hosts_mtx and a successful jw_ctx_init(pid). */
static int jw_read_va(uint64_t va, void *buf, size_t len) {
  uint8_t *dst = buf;
  while (len) {
    uint64_t pa, page = va & ~0xfffull;
    size_t off = va & 0xfff, n = 0x1000 - off;
    if (n > len)
      n = len;
    if (jw_page_paddr(page, &pa) != 0)
      return -1;
    if (jw_readphys_off(pa, off, dst, n) != 0)
      return -1;
    va += n;
    dst += n;
    len -= n;
  }
  return 0;
}

static void *jw_fast_thread(void *arg) {
  (void)arg;
  uint64_t ticks = 0, probes = 0, magic = 0;
  int patched[JW_PAT_N] = {0};
  int ctx_fail = 0; /* consecutive jw_ctx_init failures */
  plog("JWFAST: patch-on-decrypt prober started (100ms)");
  while (g_http_run) {
    usleep(JWFAST_TICK_US);
    if (g_fwd_mode)
      continue; /* coexistence: the auto engine owns the bundle patches */
    struct mono_host *h;
    pthread_mutex_lock(&g_hosts_mtx);
    h = pick_host_for_diag();
    if (h && !patches_allowed()) {
      /* 0.5.2 primary-init hold: the JWFAST tick does NOTHING while held.
       * kstuff's stub is NOT touched - kstuff alone on boot works, and
       * stripping its premature stub back to native sent both trophy
       * opens to TitleOnlineScreen (0.5.1 run A), which is why the strip
       * path was removed.  ctx_fail is not counted here on purpose: we
       * are not even trying to init the context yet.  The bundle patch
       * walk stays held until the init marker (ObjectCache populated -
       * probed by the cf ticker) or a manual GET /rescan. */
    } else if (h && jw_ctx_init(h->pid) == 0) {
      ctx_fail = 0;
      /* 0.5.1: the ISA apply is retired behind config "isa" (default
       * off) - a stub that lands before the stack's first initialization
       * breaks trophy opens for the whole ShellUI session, and after a
       * clean initialization the stub is simply not needed here. */
      if (g_isa_want)
        isa_patch_host_locked(h);
      struct jw_vme *ents = g_jw_ents;
      int n = jw_vmwalk(h->pid, ents,
                        (int)(sizeof(g_jw_ents) / sizeof(g_jw_ents[0])), NULL,
                        NULL);
      /* per-tick probe budget with a resume cursor: when the budget runs
       * out mid-walk, the next tick continues from where this one stopped
       * instead of restarting from the first region (audit 2026-11-14) */
      uint64_t t0 = jw_mono_ms();
      bool budget_out = false;
      int start_i = g_jw_cur_i;
      uint64_t start_va = g_jw_cur_va;
      for (int i = start_i; n > 0 && i < n && !budget_out; i++) {
        uint64_t end = ents[i].end, rsz = end - ents[i].start;
        if (end <= ents[i].start || !(ents[i].prot & 0x05) ||
            rsz < 0x100000ull || ents[i].start >= 0x10000000000ull)
          continue;
        uint64_t a = (ents[i].start + 0xfffff) & ~0xfffffull;
        if (i == start_i && start_va > a)
          a = start_va;
        for (; a + 0x5000 <= end; a += 0x100000) {
          if (jw_mono_ms() - t0 > JWFAST_BUDGET_MS) {
            budget_out = true;
            g_jw_cur_i = i;
            g_jw_cur_va = a;
            break;
          }
          for (int fam = 0; fam < 2; fam++) {
            uint64_t va = a + (fam ? 0xb20ull : 0x4b20ull);
            uint32_t m;
            if (va + 4 > end)
              continue;
            probes++;
            if (jw_read_va(va, &m, 4) != 0 || m != JWFAST_MAGIC)
              continue;
            magic++;
            /* an HBC lives here: check both gate signatures */
            for (int p = 0; p < JW_PAT_N; p++) {
              const struct jw_pat *pt = &jw_pats[p];
              uint8_t win[JW_SIG_MAX], chk = 0;
              uint64_t sig_va = va + pt->hbc_sig_off;
              if (sig_va + pt->sig_len > end)
                continue;
              if (jw_read_va(sig_va, win, pt->sig_len) != 0)
                continue;
              if (memcmp(win, pt->sig, pt->op_off) != 0)
                continue;
              if (win[pt->op_off] != pt->op_old &&
                  win[pt->op_off] != pt->op_new)
                continue;
              if (pt->op_off + 1 < pt->sig_len &&
                  memcmp(win + pt->op_off + 1, pt->sig + pt->op_off + 1,
                         pt->sig_len - pt->op_off - 1) != 0)
                continue;
              if (win[pt->op_off] == pt->op_new)
                continue; /* already patched copy */
              if (proc_write_dmap(h->pid, sig_va + pt->op_off, &pt->op_new,
                                  1) == 0 &&
                  proc_read_dmap(h->pid, sig_va + pt->op_off, &chk, 1) == 0 &&
                  chk == pt->op_new) {
                patched[p]++;
                plog("JWFAST: %s patched @0x%012llx (hbc_base=0x%012llx)",
                     pt->name, (unsigned long long)(sig_va + pt->op_off),
                     (unsigned long long)va);
              }
            }
          }
        }
      }
      if (!budget_out) {
        g_jw_cur_i = 0; /* full pass complete - restart from the top */
        g_jw_cur_va = 0;
      }
    } else {
      /* dead/stale host context: count failures and self-recover */
      if (++ctx_fail >= JW_CTX_FAIL_RESYNC) {
        ctx_fail = 0;
        if (h && !h->dead) {
          h->dead = true;
          plog("JWFAST: host pid=%d dead after %d ctx failures - "
               "forcing rescan",
               h->pid, JW_CTX_FAIL_RESYNC);
          /* 0.5.2: the respawned ShellUI must run its own first clean
           * initialization too - re-engage the hold until its own init
           * marker (populated ObjectCache, armed on the first populated
           * probe since 0.7), otherwise the writers would race the new
           * session's init exactly like on boot.  The new host starts
           * with a fresh cf_init_latched, so only its own init counts. */
          if (g_init_seen) {
            g_init_seen = false;
            plog("hold: re-engaged - waiting for the next primary-init "
                 "marker (new ShellUI session)");
          }
        }
        g_scan_end = time(NULL) + JWFAST_RESCAN_SEC;
      }
    }
    pthread_mutex_unlock(&g_hosts_mtx);
    if ((++ticks % 100) == 0) /* ~10s at the 100ms tick */
      plog("JWFAST: ticks=%llu probes=%llu magic=%llu p25=%d p13=%d",
           (unsigned long long)ticks, (unsigned long long)probes,
           (unsigned long long)magic, patched[0], patched[1]);
  }
  plog("JWFAST: stopped");
  return NULL;
}

/* ---- crash-catcher: armed-host death watch + evidence capture -------
 * Diagnostic build 0.4.5: when an armed host (a process with the
 * installed mono hooks / cachefake) dies, every consumer-relevant datum
 * is captured BEFORE the console reboots:
 *   (1) a log stamp with T+ from the last control command and the last
 *       successful guarded write (the over-Apply correlation datum),
 *   (2) fresh coredumps from /devlog/system/sce_coredumps.0 (mtime <
 *       10 min, per-file cap - the NT_PRSTATUS note with RIP lives at
 *       the start of the core file) copied to LOG_DIR/crash,
 *   (3) the kernel log ring via the local :10101 POST service when it
 *       is up - the only way the trap RIP survives an auto-reboot.
 * Detection = kill(pid,0) on the armed pid set every 500 ms; a respawn
 * is just a pid that stops answering.  The table's own dead flag is
 * deliberately NOT consulted (JWFAST flags dead on ctx failures while
 * the proc can still be alive). */
#define CC_DIR          LOG_DIR "/crash"
#define CC_CORE_DIR     "/devlog/system/sce_coredumps.0"
#define CC_CORE_AGE     600          /* seconds: only fresh dumps       */
#define CC_CORE_CAP     (32u << 20)  /* per-file copy cap                */
#define CC_COOLDOWN_SEC 30
#define CC_KLOG_PORT    10101

static void cc_copy_core(const char *name, long sz) {
  char src[160], dst[192];
  snprintf(src, sizeof(src), CC_CORE_DIR "/%s", name);
  snprintf(dst, sizeof(dst), CC_DIR "/%s", name);
  FILE *in = fopen(src, "rb");
  if (!in) {
    plog("CC: open %s failed errno=%d", src, errno);
    return;
  }
  FILE *out = fopen(dst, "wb");
  if (!out) {
    plog("CC: create %s failed errno=%d", dst, errno);
    fclose(in);
    return;
  }
  uint8_t buf[32768];
  long left = sz > 0 && sz < (long)CC_CORE_CAP ? sz : (long)CC_CORE_CAP;
  long got = 0;
  while (left > 0) {
    size_t want = left > (long)sizeof(buf) ? sizeof(buf) : (size_t)left;
    size_t r = fread(buf, 1, want, in);
    if (r == 0)
      break;
    if (fwrite(buf, 1, r, out) != r)
      break;
    got += (long)r;
    left -= (long)r;
  }
  fclose(in);
  fclose(out);
  plog("CC: coredump %s -> %s (%ld bytes)", name, dst, got);
}

/* POST {"max_bytes":262144} to the on-console kernel-log service and
 * store the response body; best effort - the service may not be up */
static void cc_fetch_kernel_log(void) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0)
    return;
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(CC_KLOG_PORT);
  a.sin_addr.s_addr = htonl(0x7f000001u); /* 127.0.0.1 */
  if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
    plog("CC: kernel-log :%d connect failed errno=%d (skipped)",
         CC_KLOG_PORT, errno);
    close(s);
    return;
  }
  static const char req[] = "POST /api/v1/kernel-log HTTP/1.1\r\n"
                            "Host: 127.0.0.1\r\n"
                            "Content-Type: application/json\r\n"
                            "Content-Length: 20\r\n"
                            "Connection: close\r\n"
                            "\r\n"
                            "{\"max_bytes\":262144}";
  size_t sent = 0;
  while (sent < sizeof(req) - 1) {
    ssize_t w = send(s, req + sent, sizeof(req) - 1 - sent, 0);
    if (w <= 0)
      break;
    sent += (size_t)w;
  }
  static char resp[300 << 10]; /* kernel-log body cap 262144 + headers  */
  size_t got = 0;
  for (;;) {
    if (got >= sizeof(resp) - 1)
      break;
    ssize_t r = recv(s, resp + got, sizeof(resp) - 1 - got, 0);
    if (r <= 0)
      break;
    got += (size_t)r;
  }
  close(s);
  resp[got] = 0;
  char *body = strstr(resp, "\r\n\r\n");
  size_t blen = body ? (size_t)(got - (size_t)(body - resp) - 4) : got;
  if (body)
    body += 4;
  char path[192];
  snprintf(path, sizeof(path), CC_DIR "/kernel-log-%ld.txt", (long)time(NULL));
  FILE *f = fopen(path, "wb");
  if (!f) {
    plog("CC: create %s failed errno=%d", path, errno);
    return;
  }
  size_t w = fwrite(body ? body : resp, 1, blen, f);
  fclose(f);
  plog("CC: kernel-log -> %s (%zu bytes, http_status=%.12s)", path, w,
       resp);
}

static void cc_capture(pid_t pid) {
  time_t now = time(NULL);
  plog("CC: armed host pid=%d DIED (cmd_age=%lds write_age=%lds) - "
       "capturing evidence",
       pid, g_cc_last_cmd ? (long)(now - g_cc_last_cmd) : -1L,
       g_cc_last_write ? (long)(now - g_cc_last_write) : -1L);
  mkdir(CC_DIR, 0777);
  cc_fetch_kernel_log();
  DIR *d = opendir(CC_CORE_DIR);
  if (!d) {
    plog("CC: opendir %s failed errno=%d", CC_CORE_DIR, errno);
    return;
  }
  int copied = 0;
  struct dirent *de;
  while ((de = readdir(d)) != NULL && copied < 6) {
    if (de->d_name[0] == '.')
      continue;
    struct stat cst;
    char src[160];
    snprintf(src, sizeof(src), CC_CORE_DIR "/%s", de->d_name);
    if (stat(src, &cst) != 0 || !S_ISREG(cst.st_mode))
      continue;
    if (now - cst.st_mtime > CC_CORE_AGE)
      continue;
    cc_copy_core(de->d_name, (long)cst.st_size);
    copied++;
  }
  closedir(d);
  plog("CC: capture done (%d coredump(s))", copied);
}

static void *cc_watch_thread(void *arg) {
  (void)arg;
  static pid_t prev[MAX_PROBE_HOSTS];
  size_t nprev = 0;
  /* dead pids already captured: the host table keeps a crashed ShellUI
   * registered (hooked stays set), so without this the catcher would
   * re-capture the same death every CC_COOLDOWN_SEC forever. */
  static pid_t captured[MAX_PROBE_HOSTS];
  size_t ncaptured = 0;
  time_t cool_until = 0;
  plog("CC: crash-catcher started (500ms poll)");
  while (g_http_run) {
    usleep(500000);
    time_t now = time(NULL);
    pid_t cur[MAX_PROBE_HOSTS];
    size_t ncur = 0;
    pthread_mutex_lock(&g_hosts_mtx);
    for (size_t k = 0; k < g_nhosts && ncur < MAX_PROBE_HOSTS; k++)
      if (g_hosts[k].hooked || g_hosts[k].cf_init_latched)
        cur[ncur++] = g_hosts[k].pid;
    pthread_mutex_unlock(&g_hosts_mtx);
    /* a pid that is alive again kernel-wise is eligible for capture once
     * more.  NOTE (2026-11-19): this MUST be a kill() liveness probe -
     * the host table keeps crashed ShellUI pids registered (hooked stays
     * set), so membership in cur[] purged dead pids from `captured` every
     * poll and the catcher re-captured the same death every cooldown. */
    for (size_t j = 0; j < ncaptured;) {
      if (kill(captured[j], 0) == 0)
        captured[j] = captured[--ncaptured];
      else
        j++;
    }
    if (nprev) {
      for (size_t i = 0; i < nprev; i++) {
        if (kill(prev[i], 0) != 0) {
          bool seen = false;
          for (size_t j = 0; j < ncaptured; j++)
            if (captured[j] == prev[i]) {
              seen = true;
              break;
            }
          if (seen)
            continue;
          if (now >= cool_until && ncaptured < MAX_PROBE_HOSTS) {
            captured[ncaptured++] = prev[i];
            cc_capture(prev[i]);
            cool_until = time(NULL) + CC_COOLDOWN_SEC;
          }
          break; /* one capture per event burst */
        }
      }
    }
    memcpy(prev, cur, sizeof(pid_t) * ncur);
    nprev = ncur;
  }
  plog("CC: crash-catcher stopped");
  return NULL;
}

/* ---- NE decrypt seam: cave in libNativeExtensions.sprx ---------------- */
/* libNativeExtensions.sprx decrypts every RNPS bundle IN-PLACE through the
 * kernel driver: decrypt_inplace @0x5e1e0 = open("/dev/rnps") ->
 * ioctl(0xC0105203, {buf,size}) -> close (the same path our /rnpsdec
 * command uses).  The only call site is 0x56963; the caller resumes at
 * 0x56968 and reads eax (args.error).  A 5-byte E9 at the seam (it eats
 * "push rbp; mov rbp,rsp; push r15") redirects into a cave in the RX
 * tail of this module's own .text mapping (2026-11-22 rebuild-proof X
 * migration: executable bytes live in already-executable mappings, the
 * entry prot R|X survives mapping rebuilds - the old RW-padding page
 * 0x94000 lost its kernel_mprotect X on every rebuild and the first
 * fetch faulted at cave+0).  The trampoline re-executes the eaten
 * prologue, records rdi/rsi (buffer/size) into the slot block and swaps
 * the ret address to cave2.  Cave2 first probes the container header in
 * front of the buffer (RNPSHEDR magic + f1c/f24 consistency; result
 * lands in the slot block, scan is skipped entirely when the magic is
 * absent), then scans the DECRYPTED buffer for the two Hermes
 * offline-gate signatures and reports hit VAs through the slots.
 * The slot block (DATA) stays in the RW padding: PT_LOAD va 0x90000
 * filesz 0x46a8 memsz 0x8000, so 0x946a8..0x98000 is RW linker slack
 * whose entry prot R|W survives rebuilds by itself.
 * The payload poller picks the slots up and applies the byte patches via
 * the dmap write path (HBC pages are RX inside the host, and in-process
 * writes would fault - kernel copyout/copyin does not care). */

#define NE_SEAM       0x5e1e0
#define NE_SEAM_CONT  0x5e1e6 /* unused: cont re-executed inside trampoline */
#define NE_CALLSITE   0x56963
#define NE_RETC       0x56968
/* Cave CODE moved into the RX tail of the .text mapping (2026-11-22
 * rebuild-proof X migration - see the merge-cave note in fake_offsets.h):
 * .text va 0..0x5FB2E, tail padding 0x5FB2E..0x60000 on page 0x5F000.
 * The slot block stays in the RW padding (entry prot R|W survives
 * rebuilds by itself).  The RX tail is 1234 bytes: tramp 36 @0x5FB40 +
 * body 485 @0x5FB80 fit with over 700 bytes spare. */
#define NE_CODE_PAGE  0x5F000
#define NE_CAVE_T     0x5FB40
#define NE_CAVE_2     0x5FB80
/* slot block (DATA, RW linker slack - unchanged by the RX migration) */
#define NE_SLOTS      0x94980
/* RETIRED RW-page addresses (pre-2026-11-22 payloads): kept ONLY so
 * ne_install can adopt a seam left by an older engine run on a live
 * host (legacy tramp 0x94700, body 0x94780). */
#define NE_CAVE_PAGE  0x94000
#define NE_CAVE_T_LEGACY 0x94700
/* slot block layout (offsets into NE_SLOTS) */
#define NE_SL_EAX     0x00 /* u32 saved retval */
#define NE_SL_BUF     0x08 /* u64 decrypt buffer */
#define NE_SL_SIZE    0x10 /* u64 decrypt size */
#define NE_SL_HIT25   0x18 /* u64 VA of the P40025 sig (0 = none yet) */
#define NE_SL_RUN25   0x20 /* u32 find counter (P40025) */
#define NE_SL_HIT13   0x28 /* u64 VA of the P40013 sig */
#define NE_SL_RUN13   0x30 /* u32 find counter (P40013) */
#define NE_SL_HDROK   0x38 /* u32 header probe: 0=none 1=verified 2=magic only */
#define NE_SL_HBCLEN  0x3c /* u32 HBC length from the container header (f24) */
#define NE_SLOTS_LEN  0x40

/* Tramp/body are anchored to the RX-tail bases (0x5FB40/0x5FB80): every
 * disp32 below was recomputed for them (buf/size/HDROK/HBCLEN, the
 * HIT/RUN counters -> NE_SLOTS at 0x94980, lea -> cave2, final jmps ->
 * 0x5e1e6 / 0x56968; verified offline against the retired-array targets
 * before the move). */
static const uint8_t ne_tramp[36] = {
  0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x48, 0x89, 0x3d, 0x3b, 0x4e, 0x03, 0x00, 0x48, 0x89, 0x35,
  0x3c, 0x4e, 0x03, 0x00, 0x48, 0x8d, 0x05, 0x25, 0x00, 0x00, 0x00, 0x48, 0x89, 0x45, 0x08, 0xe9,
  0x82, 0xe6, 0xff, 0xff,
};

static const uint8_t ne_body[485] = {
  0x89, 0x05, 0xfa, 0x4d, 0x03, 0x00, 0x48, 0x8b, 0x05, 0xfb, 0x4d, 0x03, 0x00, 0x48, 0x8b, 0x15,
  0xfc, 0x4d, 0x03, 0x00, 0xc7, 0x05, 0x1a, 0x4e, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb9, 0x20,
  0x0b, 0x00, 0x00, 0x48, 0x29, 0xc8, 0x81, 0x38, 0x52, 0x4e, 0x50, 0x53, 0x75, 0x50, 0x90, 0x90,
  0x90, 0x90, 0x81, 0x78, 0x04, 0x48, 0x45, 0x44, 0x52, 0x75, 0x43, 0x90, 0x90, 0x90, 0x90, 0x39,
  0x48, 0x1c, 0x75, 0x1c, 0x90, 0x90, 0x90, 0x90, 0x39, 0x50, 0x24, 0x75, 0x13, 0x90, 0x90, 0x90,
  0x90, 0xc7, 0x05, 0xdd, 0x4d, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x0d, 0x90, 0x90, 0x90,
  0xc7, 0x05, 0xce, 0x4d, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00, 0x48, 0x01, 0xc8, 0x8b, 0x88, 0x24,
  0x00, 0x00, 0x00, 0x89, 0x0d, 0xc3, 0x4d, 0x03, 0x00, 0xeb, 0x1d, 0x90, 0x90, 0x90, 0x48, 0x01,
  0xc8, 0x81, 0xc1, 0x10, 0x00, 0x00, 0x00, 0x81, 0xf9, 0x60, 0x0b, 0x00, 0x00, 0x72, 0x94, 0x90,
  0x90, 0x90, 0x90, 0xe9, 0x42, 0x01, 0x00, 0x00, 0x48, 0x8d, 0x4c, 0x10, 0xe0, 0x48, 0x39, 0xc8,
  0x0f, 0x87, 0x34, 0x01, 0x00, 0x00, 0x0f, 0xb6, 0x10, 0x80, 0xfa, 0x34, 0x74, 0x15, 0x90, 0x90,
  0x90, 0x90, 0x80, 0xfa, 0x71, 0x74, 0x7f, 0x90, 0x90, 0x90, 0x90, 0x48, 0xff, 0xc0, 0xeb, 0xdd,
  0x90, 0x90, 0x90, 0x81, 0x38, 0x34, 0x01, 0x01, 0x0b, 0x75, 0xf0, 0x90, 0x90, 0x90, 0x90, 0x0f,
  0xb7, 0x50, 0x04, 0x81, 0xfa, 0x39, 0x91, 0x00, 0x00, 0x75, 0xe0, 0x90, 0x90, 0x90, 0x90, 0x0f,
  0xb6, 0x50, 0x06, 0x80, 0xfa, 0xad, 0x74, 0x12, 0x90, 0x90, 0x90, 0x90, 0x80, 0xfa, 0x06, 0x75,
  0xca, 0x90, 0x90, 0x90, 0x90, 0xeb, 0xc4, 0x90, 0x90, 0x90, 0x81, 0x78, 0x07, 0x00, 0x00, 0x00,
  0x00, 0x75, 0xb8, 0x90, 0x90, 0x90, 0x90, 0x81, 0x78, 0x0b, 0x2e, 0x04, 0x06, 0x05, 0x75, 0xab,
  0x90, 0x90, 0x90, 0x90, 0x0f, 0xb7, 0x50, 0x0f, 0x81, 0xfa, 0x34, 0x0a, 0x00, 0x00, 0x75, 0x9b,
  0x90, 0x90, 0x90, 0x90, 0x48, 0x89, 0x05, 0xed, 0x4c, 0x03, 0x00, 0xff, 0x05, 0xef, 0x4c, 0x03,
  0x00, 0xeb, 0x88, 0x90, 0x90, 0x90, 0x81, 0x38, 0x71, 0x09, 0x6c, 0x40, 0x0f, 0x85, 0x79, 0xff,
  0xff, 0xff, 0x0f, 0xb7, 0x50, 0x04, 0x81, 0xfa, 0x0f, 0x0f, 0x00, 0x00, 0x0f, 0x85, 0x69, 0xff,
  0xff, 0xff, 0x0f, 0xb6, 0x50, 0x06, 0x80, 0xfa, 0x09, 0x0f, 0x85, 0x5c, 0xff, 0xff, 0xff, 0x0f,
  0xb6, 0x50, 0x07, 0x80, 0xfa, 0x0f, 0x74, 0x12, 0x90, 0x90, 0x90, 0x90, 0x80, 0xfa, 0x0e, 0x0f,
  0x85, 0x46, 0xff, 0xff, 0xff, 0xe9, 0x41, 0xff, 0xff, 0xff, 0x81, 0x78, 0x08, 0x75, 0x09, 0x8e,
  0x06, 0x0f, 0x85, 0x34, 0xff, 0xff, 0xff, 0x81, 0x78, 0x0c, 0x0f, 0x08, 0x09, 0x08, 0x0f, 0x85,
  0x27, 0xff, 0xff, 0xff, 0x81, 0x78, 0x10, 0x75, 0x08, 0x8e, 0x06, 0x0f, 0x85, 0x1a, 0xff, 0xff,
  0xff, 0x81, 0x78, 0x14, 0x0f, 0x08, 0x08, 0x07, 0x0f, 0x85, 0x0d, 0xff, 0xff, 0xff, 0x81, 0x78,
  0x18, 0x75, 0x07, 0x8e, 0x06, 0x0f, 0x85, 0x00, 0xff, 0xff, 0xff, 0x81, 0x78, 0x1c, 0x0f, 0x08,
  0x07, 0x02, 0x0f, 0x85, 0xf3, 0xfe, 0xff, 0xff, 0x48, 0x89, 0x05, 0x59, 0x4c, 0x03, 0x00, 0xff,
  0x05, 0x5b, 0x4c, 0x03, 0x00, 0xe9, 0xe1, 0xfe, 0xff, 0xff, 0x8b, 0x05, 0x20, 0x4c, 0x03, 0x00,
  0xe9, 0x03, 0x6c, 0xff, 0xff,
};

static bool g_ne_installed;
static pid_t g_ne_pid;
static uint64_t g_ne_map;
static uint32_t g_ne_run25, g_ne_run13;
static bool g_ne_probe_logged;

/* ------------------------------------------------------------------ */
/* Cave watchdog (2026-11-19, retargeted 2026-11-22): per-tick self-heal
 * for the lost-X page rebuild.  VERDICT: the arm-time kernel_mprotect
 * (RWX) writes the X bit ONLY into the leaf PTE; when the kernel
 * rebuilds the mapping under memory pressure (page-out/page-in,
 * superpage demote) the page returns with the vm_map_entry prot (R|W
 * for the TA/NE RW padding) and the first fetch of a cave faults
 * exactly at its E9 target - both SceShellUI SIGSEGVs hit IP = cave+0
 * while the SH stub on the SAME page had been executed minutes earlier
 * (bytes fine, X gone).  FIX (2026-11-22): all exec code moved into RX
 * .text tails (entry prot R|X survives rebuilds by itself), so the
 * watchdog is now TELEMETRY for the RX pages (idx 0/1) plus a real
 * re-assert guard for the one exec-patched page that must stay RW:
 * the legacy /rnarm RN caves on the retired TA RW page (idx 2). */

#define WD_BYTES_MAX 512
_Static_assert(sizeof(ne_body) <= WD_BYTES_MAX, "wd buffer too small");

/* PTE probe + RWX re-assert for one exec-patched page.  idx: 0 = TA RX
 * code page 0x75000, 1 = NE RX code page 0x5F000, 2 = legacy TA RW page
 * 0xFF000 (only watched while the /rnarm RN caves are armed there;
 * log rate-limit slot).  A failed probe = page not resident right now:
 * it pages back in with the entry prot (no X), so it is treated exactly
 * like a lost-X leaf. */
static void wd_page_locked(struct mono_host *h, unsigned idx,
                           const char *tag, uint64_t page) {
  uint64_t pa, plen, pte = 0;
  int pr = proc_getpte(h->pid, (uintptr_t)page, &pa, &plen, &pte);
  if (pr == 0 && !(pte & PROC_PG_NX)) {
    h->wd_x_run[idx] = 0; /* healthy again */
    return;
  }
  bool ok = kernel_mprotect(h->pid, (intptr_t)page, 0x1000, 7) == 0;
  h->wd_x_run[idx]++;
  if (h->wd_x_run[idx] == 1 || (h->wd_x_run[idx] % 100) == 0) {
    if (!ok)
      plogf("wd pid=%d: %s page RWX re-assert FAILED errno=%d (run %u)",
            h->pid, tag, errno, h->wd_x_run[idx]);
    else if (pr == 0)
      plogf("wd pid=%d: %s page PTE lost X (pte=%016" PRIx64
            ") - RWX re-asserted",
            h->pid, tag, pte);
    else
      plogf("wd pid=%d: %s page not resident - RWX re-asserted", h->pid, tag);
  }
}

/* byte-compare one static region against its reference copy and restore
 * verbatim on drift (belt-and-braces: the PTE verdict says the bytes
 * survive the rebuild, any OTHER corruptor gets caught here) */
static void wd_bytes_locked(struct mono_host *h, const char *tag, uint64_t va,
                            const uint8_t *ref, size_t n) {
  uint8_t rb[WD_BYTES_MAX];
  if (n == 0 || n > sizeof(rb))
    return;
  if (proc_read_dmap(h->pid, (uintptr_t)va, rb, n) != 0)
    return; /* unreadable (paged out / dying host): the page watchdog
             * owns the X question, there is nothing to compare */
  if (memcmp(rb, ref, n) == 0)
    return;
  size_t off = 0;
  while (off < n && rb[off] == ref[off])
    off++;
  bool ok = proc_write_dmap(h->pid, (uintptr_t)va, ref, n) == 0 &&
            proc_read_dmap(h->pid, (uintptr_t)va, rb, n) == 0 &&
            memcmp(rb, ref, n) == 0;
  h->wd_b_run++;
  if (h->wd_b_run == 1)
    plogf("wd pid=%d: %s bytes drifted @+0x%zx/%zu (want %02x got %02x) - %s",
          h->pid, tag, off, n, ref[off], rb[off],
          ok ? "restored" : "restore FAILED");
  else if ((h->wd_b_run % 100) == 0)
    plogf("wd pid=%d: %s bytes keep drifting (run %u, %s)", h->pid, tag,
          h->wd_b_run, ok ? "restored" : "restore FAILED");
}

/* every exec-patched region of one host, both protections, one call.
 * Caller holds g_hosts_mtx and has filtered dead/unsane hosts. */
static void wd_caves_locked(struct mono_host *h) {
  /* idx 0: the TA .text RX tail (page 0x75000) hosts ALL TA exec code
   * now - mf cave (0x75E00), mf2 cave (0x75EB0), both SH stubs
   * (0x75D00/0x75D80) - one leaf PTE covers them all.  Telemetry: the
   * entry prot R|X should keep it executable through rebuilds. */
  if (h->mf_ok || h->mf2_ok || h->sh_ok)
    wd_page_locked(h, 0, "ta-rx", h->map_ta + TA_RX_CODE_PAGE);
  if (h->mf_ok && g_mf_cave_ref_ok)
    wd_bytes_locked(h, "mf cave", h->map_ta + MF_CAVE_CODE_OFF,
                    g_mf_cave_ref, MF_CAVE_LEN);
  if (h->mf2_ok && g_mf2_cave_ref_ok)
    wd_bytes_locked(h, "mf2 cave", h->map_ta + UR1_CAVE_CODE_OFF,
                    g_mf2_cave_ref, UR1_CAVE_LEN);
  /* SH stubs: static emitted bytes; clamp to the region each stub owns -
   * never compare past SH_TR_CODE_OFF (UR) / SH_TR_CODE_OFF+0x80 (TR),
   * where the next stub's slot begins in the RX tail */
  if (h->sh_ok && sh_built) {
    size_t n = sh_ur_len < (SH_TR_CODE_OFF - SH_UR_CODE_OFF)
                   ? sh_ur_len
                   : (SH_TR_CODE_OFF - SH_UR_CODE_OFF);
    wd_bytes_locked(h, "sh ur stub", h->map_ta + SH_UR_CODE_OFF, sh_ur_stub, n);
    n = sh_tr_len < (MF_CAVE_CODE_OFF - SH_TR_CODE_OFF)
            ? sh_tr_len
            : (MF_CAVE_CODE_OFF - SH_TR_CODE_OFF);
    wd_bytes_locked(h, "sh tr stub", h->map_ta + SH_TR_CODE_OFF, sh_tr_stub, n);
  }
  /* idx 1: the NE .text RX tail (page 0x5F000) - tramp + body caves;
   * the slot block is RW runtime data - deliberately not watched */
  if (g_ne_installed && g_ne_pid == h->pid && g_ne_map) {
    wd_page_locked(h, 1, "ne-rx", g_ne_map + NE_CODE_PAGE);
    wd_bytes_locked(h, "ne tramp", g_ne_map + NE_CAVE_T, ne_tramp,
                    sizeof(ne_tramp));
    wd_bytes_locked(h, "ne body", g_ne_map + NE_CAVE_2, ne_body,
                    sizeof(ne_body));
  }
  /* idx 2: the legacy RN caves (/rnarm, 245B) did NOT fit in the RX
   * tail after the SH/mf/mf2 code - they stay on the retired RW page,
   * whose kernel_mprotect X lives only in the leaf PTE: this one is a
   * REAL re-assert guard, not just telemetry */
  if ((h->rn_ok || h->rn2_ok || h->rn5_ok) && h->map_ta)
    wd_page_locked(h, 2, "rn-rw", h->map_ta + (MERGE_CAVE_OFF & ~0xFFFUL));
}

/* arm the decrypt seam in the host's libNativeExtensions (once per host) */
static bool ne_install(struct mono_host *h) {
  if (g_ne_installed && g_ne_pid == h->pid)
    return true;
  uint32_t hk = 0;
  if (module_handle(h->pid, "libNativeExtensions.sprx",
                    "libNativeExtensions.prx", &hk) != 0) {
    plog("NE pid=%d: module not found (try /mods)", h->pid);
    return false;
  }
  intptr_t mb = kernel_dynlib_mapbase_addr(h->pid, hk);
  if (mb <= 0) {
    plog("NE pid=%d: mapbase lookup failed errno=%d", h->pid, errno);
    return false;
  }
  uint64_t base = (uint64_t)mb;
  static const uint8_t seam_orig[6] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57};
  static const uint8_t call_orig[5] = {0xE8, 0x78, 0x78, 0x00, 0x00};
  /* the E9 is computed at runtime: both ends are module-relative, so the
   * displacement is the same on every host (0x5FB40 - (0x5e1e0 + 5) =
   * 0x195b) - a static array would go stale if the cave ever moved */
  uint8_t seam_jmp[5];
  {
    int32_t sj = (int32_t)(NE_CAVE_T - (NE_SEAM + 5));
    seam_jmp[0] = 0xE9;
    memcpy(seam_jmp + 1, &sj, 4);
  }
  uint8_t seam[6], callb[5];
  if (proc_read_dmap(h->pid, base + NE_SEAM, seam, sizeof(seam)) != 0 ||
      proc_read_dmap(h->pid, base + NE_CALLSITE, callb, sizeof(callb)) != 0) {
    plog("NE pid=%d: seam @0x%012llx unreadable", h->pid,
         (unsigned long long)(base + NE_SEAM));
    return false;
  }
  bool adopted = false;
  if (memcmp(seam, seam_orig, sizeof(seam)) != 0) {
    /* not the stock prologue: is it OUR OWN previous E9 (payload was
     * redeployed without a ShellUI restart)?  Accept both the fresh
     * RX-tail target and the retired RW-page target (0x94700) a legacy
     * pre-RX-tail run left behind.  Either way: restore the stock
     * prologue first (no new cave entries while the caves are written;
     * in-flight threads inside the retired RW cave read the slot block
     * - zeroed below - and return through 0x5e1e6 harmlessly), then
     * re-arm at the RX tail. */
    if (seam[0] == 0xE9) {
      int32_t rel;
      memcpy(&rel, seam + 1, 4);
      uint64_t tgt = (uint64_t)((int64_t)(base + NE_SEAM + 5) + rel);
      if (tgt == base + NE_CAVE_T || tgt == base + NE_CAVE_T_LEGACY)
        adopted = true;
    }
    if (!adopted) {
      plog("NE pid=%d: seam @0x%012llx unexpected bytes "
           "%02x %02x %02x %02x %02x %02x",
           h->pid, (unsigned long long)(base + NE_SEAM), seam[0], seam[1],
           seam[2], seam[3], seam[4], seam[5]);
      return false;
    }
    if (memcmp(seam_jmp, seam, sizeof(seam_jmp)) != 0) {
      /* a legacy RW-page seam (or a stale one): stop new entries while
       * the caves are moved; if the seam already points at the RX tail
       * this rewrite is a no-op byte-wise */
      memcpy(seam, seam_orig, sizeof(seam_orig));
      if (proc_write_dmap(h->pid, base + NE_SEAM, seam, sizeof(seam)) != 0) {
        plog("NE pid=%d: adopt seam restore failed", h->pid);
        return false;
      }
    }
    plog("NE pid=%d: adopting seam left by a previous payload run", h->pid);
  }
  /* the call site is module code we never patch - verify it on EVERY
   * install (fresh or adopt): a different NE build must never get a
   * trampoline anchored to 11.20 displacements */
  if (memcmp(callb, call_orig, sizeof(callb)) != 0) {
    plog("NE pid=%d: call site @0x%012llx mismatch: %02x %02x %02x %02x %02x",
         h->pid, (unsigned long long)(base + NE_CALLSITE), callb[0], callb[1],
         callb[2], callb[3], callb[4]);
    return false;
  }
  /* RX-tail layout guard: the cave areas must read all-zero (fresh
   * module - the .text tail is linker padding) or already match our own
   * bytes (re-arm on a live host) */
  if (!rx_area_ok(h, base + NE_CAVE_T, ne_tramp, sizeof(ne_tramp), "NE") ||
      !rx_area_ok(h, base + NE_CAVE_2, ne_body, sizeof(ne_body), "NE"))
    return false;
  /* 2026-11-22: no kernel_mprotect anymore - the cave CODE lives in the
   * .text RX tail (already executable; entry prot R|X survives mapping
   * rebuilds, the old RW-page X lived only in the leaf PTE and was lost
   * on every rebuild).  The slot block stays in the RW padding where
   * dmap writes do not care about protections.  Arm-time baseline so
   * any future lost-X on the RX page is provable. */
  {
    uint64_t pa, plen, pte;
    if (proc_getpte(h->pid, (uintptr_t)(base + NE_CODE_PAGE), &pa, &plen,
                    &pte) == 0)
      plogf("NE pid=%d: RX leaf pte=%016" PRIx64 " NX=%d RW=%d PS=%d", h->pid,
            pte, (int)((pte & PROC_PG_NX) != 0),
            (int)((pte & PROC_PG_RW) != 0), (int)((pte & PROC_PG_PS) != 0));
    else
      plogf("NE pid=%d: RX leaf pte probe failed (page not resident)",
            h->pid);
  }
  if (proc_write_dmap(h->pid, base + NE_CAVE_T, ne_tramp, sizeof(ne_tramp)) !=
          0 ||
      proc_write_dmap(h->pid, base + NE_CAVE_2, ne_body, sizeof(ne_body)) !=
          0) {
    plog("NE pid=%d: cave write failed", h->pid);
    return false;
  }
  if (!adopted) {
    /* fresh install only: the cave cannot be executing (the seam is not
     * armed yet), so zeroing the slot block is race-free.  On adopt the
     * prologue was restored above (no NEW entries) but an in-flight body
     * may still be reading the slots - zeroing under it would feed it
     * buf=0 and the header probe (cmp [buf-0xb20]) would fault in the
     * host.  Stale counters are harmless instead: g_ne_run25/13 were
     * just reset, and the idempotent re-patch checks the target byte
     * before writing. */
    static const uint8_t zeros[NE_SLOTS_LEN] = {0};
    proc_write_dmap(h->pid, base + NE_SLOTS, zeros, sizeof(zeros));
  }
  /* ALWAYS write + verify the seam E9 (on adopt the prologue was just
   * restored above; the displacement is runtime-computed, so a fresh
   * install and a legacy re-arm take the same path) */
  if (proc_write_dmap(h->pid, base + NE_SEAM, seam_jmp, sizeof(seam_jmp)) !=
      0) {
    plog("NE pid=%d: seam E9 write failed", h->pid);
    return false;
  }
  {
    uint8_t chk[5];
    if (proc_read_dmap(h->pid, base + NE_SEAM, chk, sizeof(chk)) != 0 ||
        memcmp(chk, seam_jmp, sizeof(chk)) != 0) {
      plog("NE pid=%d: seam E9 verify failed", h->pid);
      return false;
    }
  }
  g_ne_installed = true;
  g_ne_pid = h->pid;
  g_ne_map = base;
  g_ne_run25 = g_ne_run13 = 0;
  g_ne_probe_logged = false;
  plog("NE pid=%d: seam armed base=0x%012llx RX cave 0x%012llx (%s)", h->pid,
       (unsigned long long)base, (unsigned long long)(base + NE_CAVE_T),
       adopted ? "adopted" : "fresh");
  return true;
}

/* payload-side consumer of the cave slots: patch the Hermes gates through
 * the dmap write path as soon as cave2 reports a hit */
static void ne_poll_tick(void) {
  if (!g_ne_installed || !patches_allowed())
    return; /* 0.5.2: writes held until the primary-init marker; the run
             * counters stay behind, so a hit reported while held is
             * patched on the first tick after arming */
  uint8_t s[NE_SLOTS_LEN];
  pthread_mutex_lock(&g_hosts_mtx);
  if (proc_read_dmap(g_ne_pid, g_ne_map + NE_SLOTS, s, sizeof(s)) != 0) {
    pthread_mutex_unlock(&g_hosts_mtx);
    return;
  }
  uint32_t r25, r13, hdr_ok, hbc_len;
  uint64_t h25, h13;
  memcpy(&r25, s + NE_SL_RUN25, sizeof(r25));
  memcpy(&h25, s + NE_SL_HIT25, sizeof(h25));
  memcpy(&r13, s + NE_SL_RUN13, sizeof(r13));
  memcpy(&h13, s + NE_SL_HIT13, sizeof(h13));
  memcpy(&hdr_ok, s + NE_SL_HDROK, sizeof(hdr_ok));
  memcpy(&hbc_len, s + NE_SL_HBCLEN, sizeof(hbc_len));
  if (!g_ne_probe_logged && hdr_ok != 0) {
    g_ne_probe_logged = true;
    plog("NE: RNPS header probe hdr_ok=%u hbc_len=0x%x (%s)", hdr_ok, hbc_len,
         hdr_ok == 1 ? "verified" : "magic only");
  }
  if (r25 != g_ne_run25 && h25 != 0) {
    g_ne_run25 = r25;
    uint8_t b = 0;
    /* the slots live in host memory that outlives the cave's own sanity:
     * after a host death the page may hold garbage - gate the patch on a
     * plausible user VA before touching anything (audit 2026-11-14) */
    if (h25 > 0x1000 && h25 < 0x0000800000000000ULL &&
        proc_read_dmap(g_ne_pid, h25 + 6, &b, 1) == 0 && b == 0xAD) {
      const uint8_t nb = 0x06;
      if (proc_write_dmap(g_ne_pid, h25 + 6, &nb, 1) == 0)
        plog("NE: P40025 isOnline gate patched @0x%012llx (run=%u hdr=%u "
             "hbc=0x%x)",
             (unsigned long long)(h25 + 6), r25, hdr_ok, hbc_len);
    }
  }
  if (r13 != g_ne_run13 && h13 != 0) {
    g_ne_run13 = r13;
    uint8_t b = 0;
    if (h13 > 0x1000 && h13 < 0x0000800000000000ULL &&
        proc_read_dmap(g_ne_pid, h13 + 7, &b, 1) == 0 && b == 0x0F) {
      const uint8_t nb = 0x0E;
      if (proc_write_dmap(g_ne_pid, h13 + 7, &nb, 1) == 0)
        plog("NE: P40013 mode gate patched @0x%012llx (run=%u hdr=%u hbc=0x%x)",
             (unsigned long long)(h13 + 7), r13, hdr_ok, hbc_len);
    }
  }
  pthread_mutex_unlock(&g_hosts_mtx);
}

static void *jw_poll_thread(void *arg) {
  (void)arg;
  plog("NEPOLL: slot reader started (100ms)");
  while (g_http_run) {
    usleep(100 * 1000);
    if (!g_fwd_mode) /* coexistence: the auto engine polls its own slots */
      ne_poll_tick();
  }
  plog("NEPOLL: slot reader stopped");
  return NULL;
}

/* /mods - enumerate interesting host modules BY NAME (kernel_dynlib_handle
 * + kernel_dynlib_mapbase_addr; the NineS dl_get_list syscall gives 0 on
 * this FW).  Section dump via SYS_dl_get_info_2 best-effort. */
static void cmd_mods_http(int fd) {
  static const char *const names[] = {
      "libmonosgen-2.0.sprx",
      "Sce.Vsh.Np.TrophyAccessor.dll.sprx",
      "ReactNative.Modules.Vsh.Trophy.dll.sprx",
      "ReactNative.PUI.dll.sprx",
      "Sce.Vsh.ShellUI.ReactNativeShellApp.dll.sprx",
      "Sce.Vsh.ShellUI.ReactNativeApps.dll.sprx",
      "Sce.PlayStation.PUI.dll.sprx",
      "Sce.Vsh.Accessor.dll.sprx",
      "libNativeExtensions.sprx",
      "libNativeExtensions.prx",
  };
  static char out[8000];
  size_t o = 0;
  o += (size_t)snprintf(out + o, sizeof(out) - o, "MODS\n");
  pthread_mutex_lock(&g_hosts_mtx); /* kernel memops are not thread-safe */
  struct mono_host *h = pick_host_for_diag();
  pid_t pid = h ? h->pid : 0;
  pthread_mutex_unlock(&g_hosts_mtx);
  if (!pid) {
    reply(fd, "MODS: no host\n");
    return;
  }
  o += (size_t)snprintf(out + o, sizeof(out) - o, "pid=%d\n", pid);
  for (size_t i = 0;
       i < sizeof(names) / sizeof(names[0]) && o < sizeof(out) - 300; i++) {
    uint32_t hk = 0;
    if (kernel_dynlib_handle(pid, names[i], &hk) != 0 || hk == 0) {
      o += (size_t)snprintf(out + o, sizeof(out) - o, "  miss %s\n", names[i]);
      continue;
    }
    intptr_t mb = kernel_dynlib_mapbase_addr(pid, hk);
    o += (size_t)snprintf(out + o, sizeof(out) - o,
                          "  hk=0x%04x mapbase=0x%012llx %s\n", hk,
                          (unsigned long long)(mb > 0 ? (uint64_t)mb : 0),
                          names[i]);
    lk_module_info_t mi;
    memset(&mi, 0, sizeof(mi));
    if (mb > 0 &&
        syscall(SYS_dl_get_info_2, pid, 1, hk, &mi) == 0) {
      for (int s = 0; s < LK_MI_MAX_SECTIONS; s++) {
        if (mi.sections[s].size == 0)
          continue;
        o += (size_t)snprintf(out + o, sizeof(out) - o,
                              "    sec%d 0x%012llx len=0x%llx prot=%u\n", s,
                              (unsigned long long)mi.sections[s].vaddr,
                              (unsigned long long)mi.sections[s].size,
                              mi.sections[s].prot);
      }
    }
  }
  reply(fd, out);
}

/* /rnarm - cave #3: hijack the RN GetUserRecord catch handler so the
 * fake UserRecord reaches the Trophies app JS.  Needs the UserRecord
 * klass learned by the ticker (open the trophy UI once first).
 * /rnunarm restores the original catch bytes and drops the slot. */
static void cmd_rnarm_http(int fd) {
  pthread_mutex_lock(&g_cf_mtx);
  uint64_t klass = g_cf.klass_ur;
  pthread_mutex_unlock(&g_cf_mtx);
  if (!klass) {
    reply(fd, "RNARM: UserRecord klass not learned yet - open the trophy "
              "UI once with the payload running, then retry\n");
    return;
  }
  pthread_mutex_lock(&g_hosts_mtx); /* kernel memops are not thread-safe */
  struct mono_host *h = pick_host_for_diag();
  bool ok = h ? rn_install(h, klass) : false;
  if (ok)
    g_rn_want = true;
  pthread_mutex_unlock(&g_hosts_mtx);
  reply(fd, ok ? "OK rn armed\n" : "RNARM failed (see report)\n");
}

static void cmd_rnunarm_http(int fd) {
  g_rn_want = false;
  bool ok = true;
  pthread_mutex_lock(&g_hosts_mtx);
  for (size_t k = 0; k < g_nhosts; k++)
    if (g_hosts[k].rn_ok)
      ok = rn_unarm(&g_hosts[k]) && ok;
  pthread_mutex_unlock(&g_hosts_mtx);
  reply(fd, ok ? "OK rn disarmed\n"
               : "RNUNARM: restore failed (see report)\n");
}

/* /ur - live cache dump for the browser (v5-b2).  Text page, one line per
 * item; classification comes from key segment #1 (T2/UR/..., T1/SC/...):
 *   UR  UserRecord        all 8 fields, per-record T1/T2 tag
 *   SR  TitleRecord       per-title counters + running sum == REAL globals
 *   SC  1000-byte objects decoded as UTF-16 MonoString when possible
 *       (cached /trophySummary JSON - trophyLevel may live HERE)
 *   other klass          0x30-byte hexdump of up to 2 instances
 * Static buffer: only the HTTP thread writes here. */
static void cmd_ur_http(int fd) {
  static char buf[16384];
  size_t n = 0;
#define APP(...)                                                          \
  do {                                                                    \
    if (n < sizeof(buf) - 512) {                                          \
      int k_ = snprintf(buf + n, sizeof(buf) - n, __VA_ARGS__);           \
      if (k_ > 0)                                                         \
        n += (size_t)k_;                                                  \
    }                                                                     \
  } while (0)

  pthread_mutex_lock(&g_hosts_mtx);
  struct mono_host *h = pick_host_for_diag();
  if (!h) {
    pthread_mutex_unlock(&g_hosts_mtx);
    reply(fd, "no host with TrophyAccessor\n");
    return;
  }
  if (cf_chain_resolve(h, true) != 0) {
    pthread_mutex_unlock(&g_hosts_mtx);
    reply(fd, "chain not ready (see the report for the step values)\n");
    return;
  }

  struct cf_state st;
  pthread_mutex_lock(&g_cf_mtx);
  st = g_cf;
  pthread_mutex_unlock(&g_cf_mtx);

  APP("pid=%d mgr=%012llx cache=%012llx sent=%012llx\n", h->pid,
      (unsigned long long)h->cf_mgr, (unsigned long long)h->cf_cache,
      (unsigned long long)h->cf_sent);
  APP("fake: pt=%d%s gd=%d%s sv=%d%s br=%d%s lvl=%d%s prog=%d%s tier=%d%s"
      " auto=%d last lvl=%d prog=%d tier=%d err='%s'\n",
      st.val[CF_SLOT_PT], st.on[CF_SLOT_PT] ? "(on)" : "(off)",
      st.val[CF_SLOT_GD], st.on[CF_SLOT_GD] ? "(on)" : "(off)",
      st.val[CF_SLOT_SV], st.on[CF_SLOT_SV] ? "(on)" : "(off)",
      st.val[CF_SLOT_BR], st.on[CF_SLOT_BR] ? "(on)" : "(off)",
      st.val[CF_SLOT_LEVEL], st.on[CF_SLOT_LEVEL] ? "(on)" : "(off)",
      st.val[CF_SLOT_PROG], st.on[CF_SLOT_PROG] ? "(on)" : "(off)",
      st.val[CF_SLOT_TIER], st.on[CF_SLOT_TIER] ? "(on)" : "(off)",
      (int)st.auto_calc, st.last_lvl, st.last_prog, st.last_tier, st.err);

  /* ---- pass 1: klass histogram ------------------------------------- */
  struct {
    uint64_t klass;
    char key0[48];
    int32_t size;
    int count;
  } hist[CF_HIST_MAX];
  memset(hist, 0, sizeof(hist));
  int nhist = 0;

  uint64_t e;
  if (proc_read_dmap(h->pid, (uintptr_t)(h->cf_sent + EN_OFF_NEXT), &e, 8) !=
      0) {
    pthread_mutex_unlock(&g_hosts_mtx);
    reply(fd, "sentinel.Next read failed\n");
    return;
  }
  int walked = 0;
  while (e != h->cf_sent && walked < CF_RING_MAX) {
    if (e < 0x1000 || e > 0x0000800000000000ULL || (e & 7))
      break;
    uint8_t ed[0x38];
    if (proc_read_dmap(h->pid, (uintptr_t)(e + EN_OFF_KEY), ed, sizeof(ed)) !=
        0)
      break;
    uint64_t obj, next;
    int32_t size;
    memcpy(&obj, ed + 8, 8);
    memcpy(&next, ed + 16, 8);
    memcpy(&size, ed + 0x20, 4);
    e = next;
    walked++;
    if (!(obj > 0x1000 && obj < 0x0000800000000000ULL && !(obj & 7)))
      continue;
    uint64_t k = 0;
    proc_read_dmap(h->pid, (uintptr_t)obj, &k, 8);
    int hit = -1;
    for (int i = 0; i < nhist; i++)
      if (hist[i].klass == k) {
        hit = i;
        break;
      }
    if (hit < 0) {
      if (nhist >= CF_HIST_MAX)
        continue;
      hit = nhist++;
      hist[hit].klass = k;
      hist[hit].size = size;
      uint64_t k0;
      memcpy(&k0, ed, 8);
      mono_read_str(h->pid, k0, hist[hit].key0, sizeof(hist[hit].key0));
    }
    hist[hit].count++;
  }

  /* ---- pass 2: per-klass detail ------------------------------------ */
  for (int ci = 0; ci < nhist; ci++) {
    char seg[8];
    ur_key_seg(hist[ci].key0, 1, seg, sizeof(seg));
    APP("\n== klass %012llx size=%d n=%d key0='%s'\n",
        (unsigned long long)hist[ci].klass, hist[ci].size, hist[ci].count,
        hist[ci].key0);

    /* SR sum lives across the whole walk: accumulate here */
    long long sr_pt = 0, sr_gd = 0, sr_sv = 0, sr_br = 0;
    int sr_n = 0;

    e = h->cf_sent;
    proc_read_dmap(h->pid, (uintptr_t)(h->cf_sent + EN_OFF_NEXT), &e, 8);
    int seen = 0, walked2 = 0;
    while (e != h->cf_sent && walked2 < CF_RING_MAX) {
      if (e < 0x1000 || e > 0x0000800000000000ULL || (e & 7))
        break;
      uint8_t ed[0x38];
      if (proc_read_dmap(h->pid, (uintptr_t)(e + EN_OFF_KEY), ed,
                         sizeof(ed)) != 0)
        break;
      uint64_t keyp, obj, next;
      int32_t size;
      memcpy(&keyp, ed, 8);
      memcpy(&obj, ed + 8, 8);
      memcpy(&next, ed + 16, 8);
      memcpy(&size, ed + 0x20, 4);
      e = next;
      walked2++;
      if (!(obj > 0x1000 && obj < 0x0000800000000000ULL && !(obj & 7)))
        continue;
      uint64_t k = 0;
      proc_read_dmap(h->pid, (uintptr_t)obj, &k, 8);
      if (k != hist[ci].klass)
        continue;

      char key[48];
      mono_read_str(h->pid, keyp, key, sizeof(key));
      seen++;

      if (strcmp(seg, "UR") == 0) {
        uint8_t o[0x38];
        if (proc_read_dmap(h->pid, (uintptr_t)obj, o, sizeof(o)) != 0)
          continue;
        char acct[64];
        uint64_t acctp;
        memcpy(&acctp, o + 0x10, 8);
        if (!mono_read_str(h->pid, acctp, acct, sizeof(acct)))
          snprintf(acct, sizeof(acct), "NULL");
        int32_t pt, gd, sv, br, lvl, prog, tier;
        memcpy(&pt, o + UR_NUMUNLOCKED_PT, 4);
        memcpy(&gd, o + UR_NUMUNLOCKED_GD, 4);
        memcpy(&sv, o + UR_NUMUNLOCKED_SV, 4);
        memcpy(&br, o + UR_NUMUNLOCKED_BR, 4);
        memcpy(&lvl, o + UR_LEVEL, 4);
        memcpy(&prog, o + UR_PROGRESS, 4);
        memcpy(&tier, o + UR_TIER, 4);
        APP(" UR obj=%012llx key='%s' acct='%s' pt=%d gd=%d sv=%d br=%d"
            " lvl=%d prog=%d tier=%d\n",
            (unsigned long long)obj, key, acct, pt, gd, sv, br, lvl, prog,
            tier);
      } else if (strcmp(seg, "SR") == 0 && seen <= 24) {
        uint8_t o[0x38];
        if (proc_read_dmap(h->pid, (uintptr_t)obj, o, sizeof(o)) != 0)
          continue;
        char tid[48], tstr[48];
        uint64_t p1, p2;
        memcpy(&p1, o + 0x10, 8);
        memcpy(&p2, o + 0x18, 8);
        if (!mono_read_str(h->pid, p1, tid, sizeof(tid)))
          snprintf(tid, sizeof(tid), "NULL");
        if (!mono_read_str(h->pid, p2, tstr, sizeof(tstr)))
          snprintf(tstr, sizeof(tstr), "NULL");
        int32_t pt, gd, sv, br, prog, hid;
        memcpy(&pt, o + 0x20, 4);
        memcpy(&gd, o + 0x24, 4);
        memcpy(&sv, o + 0x28, 4);
        memcpy(&br, o + 0x2c, 4);
        memcpy(&prog, o + 0x30, 4);
        memcpy(&hid, o + 0x34, 4);
        /* only T2 records carry real data; T1 stubs stay out of the sum */
        bool t2 = strncmp(key, "T2/", 3) == 0;
        if (t2) {
          sr_pt += pt;
          sr_gd += gd;
          sr_sv += sv;
          sr_br += br;
          sr_n++;
        }
        APP(" SR%s obj=%012llx tid='%s' pt=%d gd=%d sv=%d br=%d prog=%d"
            " hidden=%d t='%s'\n",
            t2 ? "" : "-STUB", (unsigned long long)obj, tid, pt, gd, sv, br,
            prog, hid, tstr);
      } else if (hist[ci].size == 1000 && seen <= 2) {
        /* SC candidate: cached trophySummary JSON as a MonoString */
        uint8_t o[0x18];
        memset(o, 0, sizeof(o));
        proc_read_dmap(h->pid, (uintptr_t)obj, o, sizeof(o));
        int32_t slen;
        memcpy(&slen, o + 0x10, 4);
        char big[384];
        bool isstr = slen >= 0 && slen < 4096 &&
                     mono_read_str(h->pid, obj, big, sizeof(big));
        APP(" obj=%012llx key='%s' len@10=%d%s\n",
            (unsigned long long)obj, key, slen,
            isstr ? "" : " (not a string)");
        if (isstr)
          APP("   text: %s\n", big);
        uint8_t hx[0x30];
        proc_read_dmap(h->pid, (uintptr_t)obj, hx, sizeof(hx));
        APP("   hex: ");
        for (int i = 0; i < (int)sizeof(hx); i++)
          APP("%02x", hx[i]);
        APP("\n");
      } else if (seen <= 2) {
        uint8_t hx[0x30];
        if (proc_read_dmap(h->pid, (uintptr_t)obj, hx, sizeof(hx)) != 0)
          continue;
        APP(" obj=%012llx key='%s' hex: ", (unsigned long long)obj, key);
        for (int i = 0; i < (int)sizeof(hx); i++)
          APP("%02x", hx[i]);
        APP("\n");
      }
    }
    APP(" (seen %d of %d)\n", seen, hist[ci].count);
    if (sr_n > 0)
      APP(" SR-SUM over %d records: pt=%lld gd=%lld sv=%lld br=%lld  <-"
          " REAL global counters\n",
          sr_n, sr_pt, sr_gd, sr_sv, sr_br);
  }
#undef APP

  pthread_mutex_unlock(&g_hosts_mtx);
  if (n >= sizeof(buf) - 512) {
    const char *t = "\n[truncated]\n";
    size_t tl = strlen(t);
    if (n + tl < sizeof(buf)) {
      memcpy(buf + n, t, tl + 1);
      n += tl;
    }
  }
  reply(fd, buf);
}

/* /cache - dump the live ObjectCache ring into the report: entry/key/
 * obj/klass/size/expire/nolife + decoded UserRecord fields, hex for
 * everything else (klass learning / Tier encoding verification) */
static void cmd_cache_http(int fd) {
  struct mono_host *h = NULL;
  pthread_mutex_lock(&g_hosts_mtx);
  h = pick_host_for_diag();
  if (!h) {
    pthread_mutex_unlock(&g_hosts_mtx);
    reply(fd, "no host with TrophyAccessor\n");
    return;
  }
  if (cf_chain_resolve(h, true) != 0) {
    pthread_mutex_unlock(&g_hosts_mtx);
    reply(fd, "chain not ready (see the report for the step values)\n");
    return;
  }
  plogf("== cache pid=%d ==", h->pid);
  plogf("  mgr=0x%012" PRIx64 " cache=0x%012" PRIx64 " sentinel=0x%012" PRIx64,
        h->cf_mgr, h->cf_cache, h->cf_sent);
  uint64_t kur;
  pthread_mutex_lock(&g_cf_mtx);
  kur = g_cf.klass_ur;
  pthread_mutex_unlock(&g_cf_mtx);

  uint64_t e;
  if (proc_read_dmap(h->pid, (uintptr_t)(h->cf_sent + EN_OFF_NEXT), &e, 8) !=
      0) {
    pthread_mutex_unlock(&g_hosts_mtx);
    reply(fd, "sentinel.Next read failed\n");
    return;
  }

  /* pass over the whole ring: one summary line per entry, klass histogram
   * accumulated on the fly (hexdumps only after the walk, one per klass) */
  struct cf_hist {
    uint64_t klass, entry, key, obj;
    int32_t size;
    int count;
  } hist[CF_HIST_MAX];
  memset(hist, 0, sizeof(hist));
  int nhist = 0;

  int n = 0;
  while (e != h->cf_sent && n < CF_RING_MAX) {
    if (e < 0x1000 || e > 0x0000800000000000ULL || (e & 7))
      break;
    uint8_t ed[0x38]; /* Entry +0x10..+0x47: Key..NoLife */
    if (proc_read_dmap(h->pid, (uintptr_t)(e + EN_OFF_KEY), ed, sizeof(ed)) !=
        0)
      break;
    uint64_t cur = e, key, obj, next, expire;
    int32_t size;
    uint8_t nolife;
    memcpy(&key, ed, 8);
    memcpy(&obj, ed + 8, 8);
    memcpy(&next, ed + 16, 8);
    memcpy(&size, ed + 0x20, 4);
    memcpy(&expire, ed + 0x28, 8);
    memcpy(&nolife, ed + 0x30, 1);
    e = next;
    if (!(obj > 0x1000 && obj < 0x0000800000000000ULL && !(obj & 7)))
      continue;

    uint64_t k = 0;
    proc_read_dmap(h->pid, (uintptr_t)obj, &k, 8);
    plogf("  [%d] entry=0x%012" PRIx64 " key=0x%012" PRIx64
          " obj=0x%012" PRIx64 " klass=0x%012" PRIx64 " size=%d nolife=%u"
          " expire=%" PRIu64,
          n, cur, key, obj, k, size, (unsigned)nolife, expire);

    int hit = -1;
    for (int i = 0; i < nhist; i++)
      if (hist[i].klass == k) {
        hit = i;
        break;
      }
    if (hit < 0 && nhist < CF_HIST_MAX) {
      hit = nhist++;
      hist[hit].klass = k;
      hist[hit].entry = cur;
      hist[hit].key = key;
      hist[hit].obj = obj;
      hist[hit].size = size;
    }
    if (hit >= 0)
      hist[hit].count++;

    if (kur && k == kur) {
      uint8_t o[0x38];
      if (proc_read_dmap(h->pid, (uintptr_t)obj, o, sizeof(o)) == 0) {
        int32_t counts[4], lvl, prog, tier;
        uint64_t acct;
        memcpy(&acct, o + UR_ACCOUNTID, 8);
        for (int i = 0; i < 4; i++)
          memcpy(&counts[i], o + UR_NUMUNLOCKED_PT + (uint64_t)i * 4, 4);
        memcpy(&lvl, o + UR_LEVEL, 4);
        memcpy(&prog, o + UR_PROGRESS, 4);
        memcpy(&tier, o + UR_TIER, 4);
        plogf("      UserRecord: pt=%d gd=%d sv=%d br=%d lvl=%d prog=%d"
              " tier=%d acct=0x%012" PRIx64,
              counts[0], counts[1], counts[2], counts[3], lvl, prog, tier,
              acct);
        if (acct > 0x1000 && acct < 0x0000800000000000ULL) {
          uint8_t s[0x34];
          if (proc_read_dmap(h->pid, (uintptr_t)acct, s, sizeof(s)) == 0) {
            int32_t sl8, sl10;
            memcpy(&sl8, s + 8, 4);
            memcpy(&sl10, s + 0x10, 4);
            char txt[25];
            int m = 0;
            for (int i = 0; i < 12 && m < 24; i++) {
              uint16_t ch;
              memcpy(&ch, s + 0x14 + (size_t)i * 2, 2);
              if (ch < 0x20 || ch > 0x7e)
                break;
              txt[m++] = (char)ch;
            }
            txt[m] = 0;
            plogf("      acct str: len@8=%d len@10=%d \"%s\"", sl8, sl10,
                  txt);
          }
        }
      }
    }
    n++;
  }
  plogf("== cache end (%d entries shown) ==", n);

  /* per-klass detail: decoded key string + first object head - the key
   * text ("T/2/SC/...", "T/2/UR/...", ...) identifies the record family */
  for (int i = 0; i < nhist; i++) {
    plogf("  klass 0x%012" PRIx64 ": %d entries, size=%d", hist[i].klass,
          hist[i].count, hist[i].size);
    uint8_t ks[0x40];
    if (hist[i].key > 0x1000 && hist[i].key < 0x0000800000000000ULL &&
        proc_read_dmap(h->pid, (uintptr_t)hist[i].key, ks, sizeof(ks)) == 0) {
      int32_t sl8, sl10;
      memcpy(&sl8, ks + 8, 4);
      memcpy(&sl10, ks + 0x10, 4);
      char txt[26];
      int m = 0;
      for (int c = 0; c < 24 && c < sl10; c++) {
        uint16_t ch;
        memcpy(&ch, ks + 0x14 + (size_t)c * 2, 2);
        if (ch < 0x20 || ch > 0x7e)
          break;
        txt[m++] = (char)ch;
      }
      txt[m] = 0;
      plogf("    key: len@8=%d len@10=%d \"%s\"", sl8, sl10, txt);
    }
    uint8_t oh[0x40];
    if (proc_read_dmap(h->pid, (uintptr_t)hist[i].obj, oh, sizeof(oh)) == 0) {
      for (size_t off = 0; off < sizeof(oh); off += 16) {
        char line[128];
        size_t lo = 0;
        lo += (size_t)snprintf(line + lo, sizeof(line) - lo, "    +%02zx:",
                               off);
        for (size_t b = 0; b < 16; b++)
          lo += (size_t)snprintf(line + lo, sizeof(line) - lo, " %02x",
                                 oh[off + b]);
        plogf("%s", line);
      }
    }
  }
  pthread_mutex_unlock(&g_hosts_mtx);
  reply(fd, "OK cache dumped to report\n");
}

/* ---- /ccdump: full runtime snapshot for the before/after diff -------
 * The over-Apply crash workflow (2026-11-18): S1 = dump right after the
 * payload is armed (records born fake), the operator applies the value
 * patches, S2 = second dump; the byte diff of S1/S2 shows what the
 * over-write actually changed (and what it should have changed but
 * did not).  Everything lands in the report log (GET / serves it);
 * the HTTP reply is just an ack.  Dumps: the engine's own cf state
 * (slots/real/eff), every non-dead host (seam bytes as they are, the
 * ObjectCache ring with decoded keys and a hexdump of every klass-
 * matched UserRecord), the full TA RW page 0xFF000..0x100000 (merge
 * block, caves, diag slots, static fake UR, SH block/stubs) and the
 * NE cave+slot block when the seam is armed in this host. */

static void cc_hexdump(uint64_t va, const uint8_t *b, size_t n) {
  char line[144];
  size_t o = (size_t)snprintf(line, sizeof(line), "    %012" PRIx64 ":",
                              va);
  for (size_t i = 0; i < n; i++)
    o += (size_t)snprintf(line + o, sizeof(line) - o, " %02x", b[i]);
  o += (size_t)snprintf(line + o, sizeof(line) - o, "  |");
  for (size_t i = 0; i < n; i++) {
    uint8_t c = b[i];
    o += (size_t)snprintf(line + o, sizeof(line) - o, "%c",
                          (c >= 0x20 && c < 0x7f) ? (int)c : '.');
  }
  plogf("%s", line);
}

/* hexdump len bytes at base via the dmap path; stops at the first
 * unreadable row (region tail) - the caller picks ranges it knows are
 * mapped (one RW page each) */
static void cc_hexdump_range(pid_t pid, uint64_t base, uint32_t len) {
  uint8_t row[16];
  for (uint32_t off = 0; off < len; off += sizeof(row)) {
    size_t n = len - off < sizeof(row) ? (size_t)(len - off) : sizeof(row);
    if (proc_read_dmap(pid, (uintptr_t)(base + off), row, n) != 0) {
      plogf("    %012" PRIx64 ": <unreadable>", (base + off));
      return;
    }
    cc_hexdump(base + off, row, n);
  }
}

#define CC_TA_DUMP_OFF 0xFF000UL /* legacy RW page: data-only after the
                                  * RX migration (blocks, slots, diag)  */
#define CC_TA_DUMP_LEN 0x1000UL
#define CC_NE_DUMP_LEN 0x210UL /* NE_CAVE_T tramp 36 + body 485 = 0x209 */

static void cmd_ccdump_http(int fd) {
  time_t now = time(NULL);
  pthread_mutex_lock(&g_cf_mtx);
  struct cf_state st = g_cf;
  bool acc = g_acc_want, rnw = g_rn_want, mfl = g_mf_live;
  pthread_mutex_unlock(&g_cf_mtx);
  pthread_mutex_lock(&g_real_mtx);
  int32_t real[CF_SLOTS];
  bool rok[CF_SLOTS];
  memcpy(real, g_real, sizeof(real));
  memcpy(rok, g_real_ok, sizeof(rok));
  pthread_mutex_unlock(&g_real_mtx);

  plog("== ccdump begin t=%ld cmd_age=%lds write_age=%lds ==", (long)now,
       g_cc_last_cmd ? (long)(now - g_cc_last_cmd) : -1L,
       g_cc_last_write ? (long)(now - g_cc_last_write) : -1L);
  plogf("g_cf: klass_ur=0x%012" PRIx64 " auto=%d ticks=%u acc=%d rn=%d "
        "mf_live=%d err='%s'",
        st.klass_ur, (int)st.auto_calc, st.ticks,
        (int)acc, (int)rnw, (int)mfl, st.err);
  for (int i = 0; i < CF_SLOTS; i++)
    plogf("  slot[%d] on=%d val=%d revert=%d done=%d real_ok=%d real=%d", i,
          (int)st.on[i], st.val[i], (int)st.revert[i], (int)st.rev_done[i],
          (int)rok[i], real[i]);
  plogf("  last: lvl=%d prog=%d tier=%d", st.last_lvl, st.last_prog,
        st.last_tier);

  pthread_mutex_lock(&g_hosts_mtx);
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    plogf("[host %zu] pid=%d dead=%d hooked=%d latched=%d", k, h->pid,
          (int)h->dead, (int)h->hooked, (int)h->cf_init_latched);
    if (h->dead || !h->map_ta)
      continue;
    plogf("  mono=0x%012" PRIx64 " ta=0x%012" PRIx64 " rn=0x%012" PRIx64,
          h->map_mono, h->map_ta,
          h->rn_base);
    plogf("  seams: mf=%d mf2=%d rn=%d rn2=%d rn5=%d sh=%d arm=%d/%d",
          (int)h->mf_ok, (int)h->mf2_ok, (int)h->rn_ok, (int)h->rn2_ok,
          (int)h->rn5_ok, (int)h->sh_ok, (int)h->sh_armed[0],
          (int)h->sh_armed[1]);
    /* live RX-page PTE (the lost-X verdict check): NX=1 on the RX tail
     * would mean the next stub/cave fetch SIGSEGVs - the wd should have
     * re-armed it within a tick, so a persistent NX=1 also means the wd
     * is losing (2026-11-22: exec code lives on the RX pages now, so
     * NX=1 there is NOT expected even after a rebuild) */
    {
      uint64_t pa, plen, pte;
      if (proc_getpte(h->pid, (uintptr_t)(h->map_ta + TA_RX_CODE_PAGE),
                      &pa, &plen, &pte) == 0)
        plogf("  ta-rx page pte=%016" PRIx64 " NX=%d RW=%d PS=%d "
              "wd_x=[%u %u %u] wd_b=%u",
              pte, (int)((pte & PROC_PG_NX) != 0),
              (int)((pte & PROC_PG_RW) != 0), (int)((pte & PROC_PG_PS) != 0),
              h->wd_x_run[0], h->wd_x_run[1], h->wd_x_run[2], h->wd_b_run);
      else
        plog("  ta-rx page pte: probe failed (page not resident)");
      if (h->rn_ok &&
          proc_getpte(h->pid,
                      (uintptr_t)(h->map_ta + (MERGE_CAVE_OFF & ~0xFFFUL)),
                      &pa, &plen, &pte) == 0)
        plogf("  rn-rw page pte=%016" PRIx64 " NX=%d RW=%d PS=%d (legacy "
              "/rnarm caves)",
              pte, (int)((pte & PROC_PG_NX) != 0),
              (int)((pte & PROC_PG_RW) != 0), (int)((pte & PROC_PG_PS) != 0));
    }
    plogf("  mf_cur=[%d %d %d %d %d %d %d] acc=%d acc_ptr=0x%012" PRIx64,
          h->mf_cur[0], h->mf_cur[1], h->mf_cur[2], h->mf_cur[3],
          h->mf_cur[4], h->mf_cur[5], h->mf_cur[6], h->mf_acc_cur,
          h->mf_acc_ptr);
    plogf("  rn_fake_cur=[%d %d %d %d %d %d %d] rn_slot=0x%012" PRIx64
          " rn2_exp=0x%012" PRIx64,
          h->rn_fake_cur[0], h->rn_fake_cur[1], h->rn_fake_cur[2],
          h->rn_fake_cur[3], h->rn_fake_cur[4], h->rn_fake_cur[5],
          h->rn_fake_cur[6], h->rn_slot_cur,
          h->rn2_exp);
    plogf("  isa=[%u %u]", h->isa_state[0], h->isa_state[1]);

    plogf("  seam bytes (current):");
    uint8_t sb[16];
    if (h->mf_seam &&
        proc_read_dmap(h->pid, (uintptr_t)h->mf_seam, sb, 8) == 0)
      cc_hexdump(h->mf_seam, sb, 8);
    if (h->mf2_seam &&
        proc_read_dmap(h->pid, (uintptr_t)h->mf2_seam, sb, 8) == 0)
      cc_hexdump(h->mf2_seam, sb, 8);
    if (h->rn_base) {
      if (proc_read_dmap(h->pid, (uintptr_t)h->rn_seam, sb, RN_CATCH_LEN) == 0)
        cc_hexdump(h->rn_seam, sb, RN_CATCH_LEN);
      if (proc_read_dmap(h->pid, (uintptr_t)h->rn2_seam, sb, RN_SPLICE_LEN + 3) ==
          0)
        cc_hexdump(h->rn2_seam, sb, RN_SPLICE_LEN + 3);
      if (proc_read_dmap(h->pid, (uintptr_t)h->rn5_seam, sb, RN5_ORIG_LEN) == 0)
        cc_hexdump(h->rn5_seam, sb, RN5_ORIG_LEN);
    }

    if (cf_chain_resolve(h, true) == 0) {
      plogf("  ring: mgr=0x%012" PRIx64 " cache=0x%012" PRIx64
            " sent=0x%012" PRIx64,
            h->cf_mgr, h->cf_cache,
            h->cf_sent);
      uint64_t e = 0;
      if (proc_read_dmap(h->pid, (uintptr_t)(h->cf_sent + EN_OFF_NEXT), &e,
                         8) == 0) {
        int n = 0;
        while (e != h->cf_sent && n < CF_RING_MAX) {
          if (e < 0x1000 || e > 0x0000800000000000ULL || (e & 7))
            break;
          uint8_t ed[0x38];
          if (proc_read_dmap(h->pid, (uintptr_t)(e + EN_OFF_KEY), ed,
                             sizeof(ed)) != 0)
            break;
          uint64_t cur = e, key, obj, next, expire;
          int32_t size;
          uint8_t nolife;
          memcpy(&key, ed, 8);
          memcpy(&obj, ed + 8, 8);
          memcpy(&next, ed + 16, 8);
          memcpy(&size, ed + 0x20, 4);
          memcpy(&expire, ed + 0x28, 8);
          memcpy(&nolife, ed + 0x30, 1);
          e = next;
          if (!(obj > 0x1000 && obj < 0x0000800000000000ULL && !(obj & 7)))
            continue;
          uint64_t kls = 0;
          proc_read_dmap(h->pid, (uintptr_t)obj, &kls, 8);
          char ks[96] = "";
          mono_read_str(h->pid, key, ks, sizeof(ks));
          plogf("  [%d] e=0x%012" PRIx64 " key=\"%s\" obj=0x%012" PRIx64
                " klass=0x%012" PRIx64 " size=%d nolife=%u exp=%" PRIu64,
                n, cur, ks, obj,
                kls, size, (unsigned)nolife,
                expire);
          if (st.klass_ur && kls == st.klass_ur) {
            uint8_t o[0x38];
            if (proc_read_dmap(h->pid, (uintptr_t)obj, o, sizeof(o)) == 0)
              for (size_t off = 0; off < sizeof(o); off += 16) {
                size_t nn = sizeof(o) - off < 16 ? sizeof(o) - off : 16;
                cc_hexdump(obj + off, o + off, nn);
              }
          }
          n++;
        }
        plogf("  ring end (%d entries)", n);
      }
    } else {
      plogf("  ring: chain not resolved");
    }

    plogf("  TA RW page (ta+0xFF000, 0x1000) - data-only after the RX "
          "migration:");
    cc_hexdump_range(h->pid, h->map_ta + CC_TA_DUMP_OFF, CC_TA_DUMP_LEN);
    if (g_ne_installed && g_ne_pid == h->pid && g_ne_map) {
      plogf("  NE RX cave code (ne=0x%012" PRIx64 " +0x5FB40, 0x210):",
            g_ne_map);
      cc_hexdump_range(h->pid, g_ne_map + NE_CAVE_T, CC_NE_DUMP_LEN);
      plogf("  NE slots (ne+0x%05x, 0x%x):", NE_SLOTS, NE_SLOTS_LEN);
      cc_hexdump_range(h->pid, g_ne_map + NE_SLOTS, NE_SLOTS_LEN);
    }
  }
  pthread_mutex_unlock(&g_hosts_mtx);
  plog("== ccdump end ==");
  reply(fd, "OK ccdump written to the report log\n");
}

/* /calc?pt=&gd=&sv=&br= - fake the trophy counts AND keep level/progress/
 * tier recomputed from them every tick (auto mode);
 * /calc?pts=N          - fake level/progress/tier directly from a raw
 *                        point total (counters untouched, auto off) */
static void cmd_calc_http(int fd, const char *req) {
  g_cc_last_cmd = time(NULL); /* /ccdump: command-age timeline */
  long pt = 0, gd = 0, sv = 0, br = 0, pts = 0;
  bool have_counts = parse_int_after(req, "pt=", &pt) == 0 &&
                     parse_int_after(req, "gd=", &gd) == 0 &&
                     parse_int_after(req, "sv=", &sv) == 0 &&
                     parse_int_after(req, "br=", &br) == 0;
  bool have_pts = parse_int_after(req, "pts=", &pts) == 0;
  if (!have_counts && !have_pts) {
    reply(fd, "usage: /calc?pt=P&gd=G&sv=S&br=B | /calc?pts=N\n");
    return;
  }
  char out[192];
  if (have_counts) {
    long c[4] = {pt, gd, sv, br};
    for (int i = 0; i < 4; i++) {
      if (c[i] < 0)
        c[i] = 0;
      if (c[i] > 100000)
        c[i] = 100000;
    }
    int32_t lvl, prog, tier;
    cf_calc_counts(c[0], c[1], c[2], c[3], &lvl, &prog, &tier);
    pthread_mutex_lock(&g_cf_mtx);
    g_cf.auto_calc = true;
    g_cf.on[CF_SLOT_PT] = g_cf.on[CF_SLOT_GD] = true;
    g_cf.on[CF_SLOT_SV] = g_cf.on[CF_SLOT_BR] = true;
    /* v0.4.9: freshly enforced slots must not carry a stale revert */
    g_cf.revert[CF_SLOT_PT] = g_cf.revert[CF_SLOT_GD] = false;
    g_cf.revert[CF_SLOT_SV] = g_cf.revert[CF_SLOT_BR] = false;
    g_cf.val[CF_SLOT_PT] = (int32_t)c[0];
    g_cf.val[CF_SLOT_GD] = (int32_t)c[1];
    g_cf.val[CF_SLOT_SV] = (int32_t)c[2];
    g_cf.val[CF_SLOT_BR] = (int32_t)c[3];
    pthread_mutex_unlock(&g_cf_mtx);
    snprintf(out, sizeof(out),
             "OK calc pt=%ld gd=%ld sv=%ld br=%ld -> lvl=%d prog=%d"
             " tier=%d (auto recalc ON)\n",
             c[0], c[1], c[2], c[3], lvl, prog, tier);
    plogf("cmd: calc counts -> lvl=%d prog=%d tier=%d (auto on)", lvl, prog,
          tier);
  } else {
    if (pts < 0)
      pts = 0;
    int32_t lvl, prog;
    cf_calc_pts((uint64_t)pts, &lvl, &prog);
    int32_t tier = cf_tier_of((uint32_t)lvl);
    pthread_mutex_lock(&g_cf_mtx);
    g_cf.auto_calc = false;
    g_cf.on[CF_SLOT_LEVEL] = g_cf.on[CF_SLOT_PROG] = true;
    g_cf.on[CF_SLOT_TIER] = true;
    /* v0.4.9: freshly enforced slots must not carry a stale revert */
    g_cf.revert[CF_SLOT_LEVEL] = g_cf.revert[CF_SLOT_PROG] = false;
    g_cf.revert[CF_SLOT_TIER] = false;
    g_cf.val[CF_SLOT_LEVEL] = lvl;
    g_cf.val[CF_SLOT_PROG] = prog;
    g_cf.val[CF_SLOT_TIER] = tier;
    pthread_mutex_unlock(&g_cf_mtx);
    snprintf(out, sizeof(out),
             "OK calc pts=%ld -> lvl=%d prog=%d tier=%d (fixed, auto off)\n",
             pts, lvl, prog, tier);
    plogf("cmd: calc pts=%ld -> lvl=%d prog=%d tier=%d (fixed)", pts, lvl,
          prog, tier);
  }
  cf_apply_all();
  config_save();
  reply(fd, out);
}

/* /auto?on=0|1 - toggle the auto recalc (level/progress/tier follow the
 * effective trophy counts every tick) */
static void cmd_auto_http(int fd, const char *req) {
  long on;
  if (parse_int_after(req, "on=", &on) != 0 || on < 0 || on > 1) {
    reply(fd, "usage: /auto?on=0|1\n");
    return;
  }
  pthread_mutex_lock(&g_cf_mtx);
  g_cf.auto_calc = on != 0;
  pthread_mutex_unlock(&g_cf_mtx);
  char b[48];
  snprintf(b, sizeof(b), "OK auto=%ld\n", on);
  plog("cmd: auto=%ld", on);
  cf_apply_all();
  config_save();
  reply(fd, b);
}

static void cmd_persist(long on) {
  pthread_mutex_lock(&g_hosts_mtx);
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    if (!h->hooked || !h->blob_va || !host_sane(h))
      continue;
    ctl_write_u32_pt(h, CTL_PERSIST, on ? 1u : 0u);
  }
  pthread_mutex_unlock(&g_hosts_mtx);
  plog("cmd: persist=%ld", on);
}

/* thread-mode commands: 1 = reader v1, 2 = worker exit */
static void cmd_thr(long cmd) {
  pthread_mutex_lock(&g_hosts_mtx);
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    if (!h->hooked || !h->blob_va || !host_sane(h))
      continue;
    ctl_write_u32_pt(h, CTL_THR_CMD, (uint32_t)cmd);
  }
  pthread_mutex_unlock(&g_hosts_mtx);
  plog("cmd: thr=%ld", cmd);
}

static void cmd_restore(void) {
  g_cc_last_cmd = time(NULL); /* /ccdump: command-age timeline */
  pthread_mutex_lock(&g_cf_mtx);
  memset(&g_cf, 0, sizeof(g_cf)); /* all slots off, auto off, re-learn */
  g_acc_want = false;             /* slot 7 (accountId) off as well */
  pthread_mutex_unlock(&g_cf_mtx);
  g_mf_live = false;
  pthread_mutex_lock(&g_hosts_mtx);
  for (size_t k = 0; k < g_nhosts; k++)
    restore_host_locked(&g_hosts[k]);
  pthread_mutex_unlock(&g_hosts_mtx);
  notify("TrophyInfo: fake disarmed");
  config_save(); /* persist the cleared state */
}

static void cmd_status(void) {
  plog("== status ==");
  pthread_mutex_lock(&g_hosts_mtx);
  size_t hooked_n = 0;
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    plogf("host pid=%d mono=%" PRIu32 " ta=%" PRIu32 " state=%d attempts=%d",
          h->pid, h->h_mono, h->h_ta, (int)h->istate, h->attempts);
    if (h->note[0])
      plogf("  note: %s", h->note);
    if (!h->hooked)
      continue;
    hooked_n++;
    if (!h->blob_va) {
      /* v5-b cachefake host: no ctl block - show the cache chain */
      plogf("  cf: chain mgr=0x%012" PRIx64 " cache=0x%012" PRIx64
            " sent=0x%012" PRIx64 " ok=%d",
            h->cf_mgr, h->cf_cache, h->cf_sent, h->cf_chain_ok ? 1 : 0);
      plogf("  cf: entries=%d patched=%d", h->cf_entries, h->cf_patched);
      if (h->mf_ok)
        plogf("  mf: armed, block=[lvl=%d prog=%d tier=%d pt=%d gd=%d sv=%d "
              "br=%d acc=%d]%s",
              h->mf_cur[0], h->mf_cur[1], h->mf_cur[2], h->mf_cur[3],
              h->mf_cur[4], h->mf_cur[5], h->mf_cur[6], h->mf_acc_cur,
              h->mf_any ? " (live)" : " (neutral)");
      continue;
    }
    uint8_t hdr[0x140];
    if (ctl_read(h, 0, hdr, sizeof(hdr)) != 0) {
      plogf("  ctl read failed errno=%d", errno);
      continue;
    }
    uint64_t magic;
    memcpy(&magic, hdr + CTL_MAGIC, sizeof(magic));
    if (magic != WORKER_MAGIC) {
      plogf("  ctl garbage (magic=0x%016" PRIx64
            ") - read path unreliable for this VA",
            magic);
      continue;
    }
    uint32_t flags[FAKE_HOOK_MAX], counters[HK_MAX];
    int32_t vals[FAKE_HOOK_MAX];
    uint32_t first_mask, dump_cmd, dump_done, persist, log_gen, log_len;
    uint64_t log_pos;
    memcpy(flags, hdr + CTL_FAKE_FLAGS, sizeof(flags));
    memcpy(vals, hdr + CTL_FAKE_VALS, sizeof(vals));
    memcpy(counters, hdr + CTL_COUNTERS, sizeof(counters));
    memcpy(&first_mask, hdr + CTL_FIRST_MASK, sizeof(first_mask));
    memcpy(&dump_cmd, hdr + CTL_DUMP_CMD, sizeof(dump_cmd));
    memcpy(&dump_done, hdr + CTL_DUMP_DONE, sizeof(dump_done));
    memcpy(&persist, hdr + CTL_PERSIST, sizeof(persist));
    memcpy(&log_pos, hdr + CTL_LOG_POS, sizeof(log_pos));
    memcpy(&log_gen, hdr + CTL_LOG_GEN, sizeof(log_gen));
    memcpy(&log_len, hdr + CTL_LOG_LEN, sizeof(log_len));
    plogf("  fake: lvl=%s/%d prog=%s/%d tier=%s/%d persist=%u",
          flags[0] ? "ON" : "off", vals[0], flags[1] ? "ON" : "off", vals[1],
          flags[2] ? "ON" : "off", vals[2], (unsigned)persist);
    plogf("  calls: lvl=%u prog=%u tier=%u trk_tr=%u trk_ids=%u tyr_id=%u "
          "exec=%u tick=%u",
          (unsigned)counters[0], (unsigned)counters[1], (unsigned)counters[2],
          (unsigned)counters[3], (unsigned)counters[4], (unsigned)counters[5],
          (unsigned)counters[6], (unsigned)counters[HK_TICK]);
    plogf("  first_mask=0x%02x dump_cmd=0x%08x dump_done=%u log_pos=%" PRIu64
          " log_gen=%u log_len=%u",
          (unsigned)first_mask, (unsigned)dump_cmd, (unsigned)dump_done,
          log_pos, (unsigned)log_gen, (unsigned)log_len);
    for (int i = 0; i < HK_MAX; i++) {
      uint64_t self;
      memcpy(&self, hdr + CTL_SELF + (uint64_t)i * 8, sizeof(self));
      if (self)
        plogf("  self[%d]=0x%012" PRIx64 " (%s)", i, self,
              i < HK_COUNT ? kHooks[i].name : "tick-resume");
    }
    if (h->tick_count > 0) {
      for (int i = 0; i < TICK_MAX; i++)
        if (h->tick_on[i])
          plogf("  tick[%d]: 0x%012" PRIx64 " orig_len=%zu", i,
                h->tick_addr[i], h->tick_len[i]);
    } else {
      plog("  tick: not installed");
    }
    /* v4 thread state (fields live past the log ring) */
    {
      uint32_t thr[2];
      if (ctl_read(h, CTL_THR_CMD, thr, sizeof(thr)) == 0)
        plogf("  thr: cmd=%u done=%u (%s)", (unsigned)thr[0],
              (unsigned)thr[1],
              thr[0] == thr[1]
                  ? "idle"
                  : (thr[1] ? "busy" : "pending"));
    }
  }
  pthread_mutex_unlock(&g_hosts_mtx);
  pthread_mutex_lock(&g_cf_mtx);
  plogf("cf: klass_ur=0x%012" PRIx64 " auto_calc=%d ticks=%u",
        g_cf.klass_ur, g_cf.auto_calc ? 1 : 0, (unsigned)g_cf.ticks);
  plogf("cf: lvl=%s/%d prog=%s/%d tier=%s/%d pt=%s/%d gd=%s/%d"
        " sv=%s/%d br=%s/%d",
        g_cf.on[0] ? "ON" : "off", g_cf.val[0], g_cf.on[1] ? "ON" : "off",
        g_cf.val[1], g_cf.on[2] ? "ON" : "off", g_cf.val[2],
        g_cf.on[3] ? "ON" : "off", g_cf.val[3], g_cf.on[4] ? "ON" : "off",
        g_cf.val[4], g_cf.on[5] ? "ON" : "off", g_cf.val[5],
        g_cf.on[6] ? "ON" : "off", g_cf.val[6]);
  plogf("cf: last lvl=%d prog=%d tier=%d err=%s", g_cf.last_lvl,
        g_cf.last_prog, g_cf.last_tier,
        g_cf.err[0] ? g_cf.err : "-");
  pthread_mutex_unlock(&g_cf_mtx);
  plog("== %zu host(s), %zu hooked ==", g_nhosts, hooked_n);
}

/* ------------------------------------------------------------------ */
/* Worker log tail                                                      */

static void tail_emit(const struct mono_host *h, uint64_t start,
                      uint64_t len) {
  while (len > 0) {
    uint8_t buf[0x401]; /* one extra byte for the NUL terminator */
    size_t n = len > (sizeof(buf) - 1) ? (sizeof(buf) - 1) : (size_t)len;
    if (proc_read_dmap(h->pid,
                       h->blob_va + CTL_BLOB_OFF + CTL_LOG_BUF +
                           (size_t)start,
                       buf, n) != 0)
      return;
    /* line-buffered print */
    size_t off = 0;
    while (off < n) {
      size_t e = off;
      while (e < n && buf[e] != '\n')
        e++;
      if (e < n) {
        buf[e] = 0;
        plogf("W[%d] %s", h->pid, (char *)(buf + off));
        off = e + 1;
      } else {
        buf[n] = 0;
        plogf("W[%d] %s", h->pid, (char *)(buf + off));
        off = n;
      }
    }
    start += n;
    len -= n;
  }
}

static void *tail_thread(void *arg) {
  (void)arg;
  plog("tail: worker log drain started");
  while (g_http_run) {
    sleep(2);
    pthread_mutex_lock(&g_hosts_mtx);
    for (size_t k = 0; k < g_nhosts; k++) {
      struct mono_host *h = &g_hosts[k];
      if (!h->hooked || !h->blob_va)
        continue;
      uint64_t pos = 0;
      uint32_t gen = 0;
      /* dmap-direct: the mdbg memop lies for the blob VA (success without
       * copying -> stale/zero buffer), it once blinded the whole tail */
      if (proc_read_dmap(h->pid, h->blob_va + CTL_BLOB_OFF + CTL_LOG_POS,
                         &pos, sizeof(pos)) != 0 ||
          proc_read_dmap(h->pid, h->blob_va + CTL_BLOB_OFF + CTL_LOG_GEN,
                         &gen, sizeof(gen)) != 0)
        continue;
      if (pos >= WORKER_LOG_LEN)
        pos = 0; /* corrupt pointer guard */
      if (!h->tail_init) {
        h->tail_init = true;
        h->tail_pos = pos;
        h->tail_gen = gen;
        if (pos)
          tail_emit(h, 0, pos); /* backlog */
        continue;
      }
      if (gen != h->tail_gen) {
        tail_emit(h, 0, pos); /* wrapped: dump what's there now */
      } else if (pos != h->tail_pos) {
        if (pos > h->tail_pos) {
          tail_emit(h, h->tail_pos, pos - h->tail_pos);
        } else {
          /* wrapped between our two reads */
          tail_emit(h, h->tail_pos, WORKER_LOG_LEN - h->tail_pos);
          if (pos)
            tail_emit(h, 0, pos);
        }
      }
      h->tail_pos = pos;
      h->tail_gen = gen;
    }
    pthread_mutex_unlock(&g_hosts_mtx);
  }
  plog("tail: stopped");
  return NULL;
}

/* The SDK libc (libSceLibcInternal) does not export dprintf; the header
 * declares it, so this local definition satisfies compiler and linker. */
int dprintf(int fd, const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n <= 0)
    return 0;
  if (n >= (int)sizeof(buf))
    n = (int)sizeof(buf) - 1;
  return (int)write(fd, buf, (size_t)n);
}

/* ------------------------------------------------------------------ */
/* HTTP server                                                          */

static int http_bind(int port) {
  int srv = socket(AF_INET, SOCK_STREAM, 0);
  if (srv < 0)
    return -1;
  int one = 1;
  setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  sa.sin_port = htons((uint16_t)port);
  if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
      listen(srv, 4) != 0) {
    close(srv);
    return -1;
  }
  return srv;
}

static void serve_file(int fd, const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    dprintf(fd, "HTTP/1.0 404 Not Found\r\nContent-Type: text/plain\r\n\r\n"
                "report not available\n");
    return;
  }
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  fseek(f, 0, SEEK_SET);
  dprintf(fd, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n"
              "Content-Length: %ld\r\nConnection: close\r\n\r\n", sz);
  char buf[0x1000];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
    ssize_t w = write(fd, buf, n);
    if (w <= 0)
      break;
  }
  fclose(f);
}

static void reply(int fd, const char *body) {
  dprintf(fd,
          "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu"
          "\r\nConnection: close\r\n\r\n%s",
          strlen(body), body);
}

static int parse_int_after(const char *hay, const char *key, long *out) {
  const char *p = strstr(hay, key);
  if (!p)
    return -1;
  p += strlen(key);
  char *end = NULL;
  long v = strtol(p, &end, 10);
  if (end == p)
    return -1;
  *out = v;
  return 0;
}

static void http_serve_one(int fd) {
  char req[1024];
  ssize_t got = recv(fd, req, sizeof(req) - 1, 0);
  if (got <= 0)
    return;
  req[got] = 0;

  if (strstr(req, "GET /quit")) {
    g_http_run = false;
    reply(fd, "bye\n");
    return;
  }
  if (g_fwd_mode &&
      (strstr(req, "GET /set") || strstr(req, "GET /real") ||
       strstr(req, "GET /calc") || strstr(req, "GET /auto") ||
       strstr(req, "GET /restore") || strstr(req, "GET /persist"))) {
    /* coexistence: the auto engine owns the host.  Applying a profile
     * change here would only edit this process's copy of config.json
     * while the auto engine keeps patching from its own view - point
     * the caller at the auto engine instead (the web UI forwards
     * automatically through ti_api.c). */
    reply(fd, "FORWARDED: the auto engine owns the host - send profile "
              "control calls to its control ports 5919/5920 (the web UI "
              "does this automatically)\n");
    return;
  }
  if (strstr(req, "GET /set")) {
    long slot = -1, val = 0;
    if (parse_int_after(req, "slot=", &slot) == 0 &&
        parse_int_after(req, "v=", &val) == 0) {
      cmd_set(slot, val);
      char b[96];
      snprintf(b, sizeof(b), "OK set slot=%ld val=%ld\n", slot, val);
      reply(fd, b);
    } else {
      reply(fd, "usage: /set?slot=0..7&v=VALUE (0 lvl 1 prog 2 tier 0..4\n"
                "      3 pt 4 gd 5 sv 6 br; 7 accountid flag on/off; v<0=off)\n");
    }
    return;
  }
  if (strstr(req, "GET /real")) {
    long slot = -1;
    if (parse_int_after(req, "slot=", &slot) == 0) {
      cmd_real(slot);
      char b[64];
      snprintf(b, sizeof(b), "OK real slot=%ld\n", slot);
      reply(fd, b);
    } else {
      reply(fd, "usage: /real?slot=0..7\n");
    }
    return;
  }
  if (strstr(req, "GET /dump")) {
    long id = -1;
    if (parse_int_after(req, "id=", &id) == 0) {
      cmd_dump(id);
      char b[64];
      snprintf(b, sizeof(b), "OK dump id=%ld queued\n", id);
      reply(fd, b);
    } else {
      reply(fd, "usage: /dump?id=0..5\n");
    }
    return;
  }
  if (strstr(req, "GET /scanheap")) {
    cmd_scanheap();
    reply(fd, "OK scanheap queued (result lands in the worker log)\n");
    return;
  }
  if (strstr(req, "GET /thr")) {
    long cmd = -1;
    if (parse_int_after(req, "cmd=", &cmd) == 0 && cmd >= 0 && cmd <= 2) {
      cmd_thr(cmd);
      char b[64];
      snprintf(b, sizeof(b), "OK thr=%ld queued\n", cmd);
      reply(fd, b);
    } else {
      reply(fd, "usage: /thr?cmd=1 (reader v1) | 2 (worker exit)\n");
    }
    return;
  }
  if (strstr(req, "GET /mem")) {
    cmd_mem_http(fd, req);
    return;
  }
  if (strstr(req, "GET /dmem")) {
    cmd_dmem_http(fd, req);
    return;
  }
  if (strstr(req, "GET /vmmap")) {
    cmd_vmmap_http(fd);
    return;
  }
  if (strstr(req, "GET /pdump")) {
    cmd_pdump_http(fd, req);
    return;
  }
  if (strstr(req, "GET /jmpatch")) {
    cmd_jmpatch_http(fd);
    return;
  }
  if (strstr(req, "GET /rnpsdec")) {
    cmd_rnpsdec_http(fd, req);
    return;
  }
  if (strstr(req, "GET /mods")) {
    cmd_mods_http(fd);
    return;
  }
  if (strstr(req, "GET /rnarm")) {
    cmd_rnarm_http(fd);
    return;
  }
  if (strstr(req, "GET /rnunarm")) {
    cmd_rnunarm_http(fd);
    return;
  }
  if (strstr(req, "GET /ur")) {
    cmd_ur_http(fd);
    return;
  }
  if (strstr(req, "GET /cache")) {
    cmd_cache_http(fd);
    return;
  }
  if (strstr(req, "GET /ccdump")) {
    cmd_ccdump_http(fd);
    return;
  }
  if (strstr(req, "GET /calc")) {
    cmd_calc_http(fd, req);
    return;
  }
  if (strstr(req, "GET /auto")) {
    cmd_auto_http(fd, req);
    return;
  }
  if (strstr(req, "GET /persist")) {
    long on = 0;
    if (parse_int_after(req, "on=", &on) != 0)
      on = -1; /* toggle request without param: report only */
    if (on >= 0)
      cmd_persist(on);
    reply(fd, on >= 0 ? "OK\n" : "usage: /persist?on=0|1\n");
    return;
  }
  if (strstr(req, "GET /restore")) {
    cmd_restore();
    reply(fd, "OK restored\n");
    return;
  }
  if (strstr(req, "GET /state")) {
    /* full state JSON (slots + real + eff + fwd) - the coexistence
     * proxy target: when the full payload's engine is in forward mode,
     * its web UI forwards /api/ti/trophy/state HERE so the profile
     * panel shows the auto engine's live view */
    char b[1024];
    ti_fake_state_json(b, sizeof(b));
    reply(fd, b);
    return;
  }
  if (strstr(req, "GET /status")) {
    cmd_status();
    reply(fd, "OK status written to report\n");
    return;
  }
  if (strstr(req, "GET /rescan")) {
    g_scan_end = time(NULL) + 120;
    if (!g_init_seen) {
      g_init_seen = true; /* manual trigger = consent: arm now */
      plog("init marker forced manually (GET /rescan) - patchers armed");
    }
    reply(fd, "OK rescanning for 120s\n");
    return;
  }
  char lpath[576];
  snprintf(lpath, sizeof(lpath), "%s/%s", LOG_DIR, g_log_name);
  serve_file(fd, lpath);
}

static void *http_thread(void *arg) {
  (void)arg;
  /* coexistence: the ports come from g_eng_ports - 5917/5918 for the
   * full build, 5919/5920 for the auto build (ti_fake_set_variant) */
  int srv = http_bind((int)g_eng_ports[0]);
  int port = (int)g_eng_ports[0];
  if (srv < 0) {
    port = (int)g_eng_ports[1];
    srv = http_bind(port);
  }
  if (srv < 0) {
    plog("http: bind :%d and :%d failed errno=%d", (int)g_eng_ports[0],
         (int)g_eng_ports[1], errno);
    return NULL;
  }
  plog("http: serving on :%d (GET /quit stops)", port);
  /* no lifetime cap: a 12h timeout used to kill the control server while
   * the engine kept running, leaving /quit and all diagnostics dead
   * (audit 2026-11-14).  /quit is the only stop switch. */
  while (g_http_run) {
    fd_set fds;
    struct timeval tv = {1, 0};
    FD_ZERO(&fds);
    FD_SET(srv, &fds);
    if (select(srv + 1, &fds, NULL, NULL, &tv) <= 0)
      continue;
    int cli = accept(srv, NULL, NULL);
    if (cli < 0)
      continue;
    struct timeval rto = {HTTP_RECV_TIMEOUT_SEC, 0};
    setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &rto, sizeof(rto));
    http_serve_one(cli);
    close(cli);
  }
  close(srv);
  plog("http: server stopped");
  return NULL;
}

/* ------------------------------------------------------------------ */
/* main                                                                 */

/* Zombie/stale-host detection.  For a dead proc the mdbg read memop can
 * return success without copying anything (the caller's buffer keeps its
 * old stack content), while the dmap page-walk over a stale vmspace
 * resolves to reused physical pages.  A live process returns identical
 * bytes on both paths - module headers never change at runtime. */
static bool host_sane(const struct mono_host *h) {
  uint8_t a[32], b[32];
  /* 2026-11-15: a VA the target does not have mapped right now must
   * never reach a memop - the kernel proxies foreign mdbg reads into a
   * thread of the target process and a fault there kills that thread
   * (ShellUI "proxied exception" crash).  A zombie/stale host fails the
   * PTE gate before the mdbg leg runs. */
  {
    uint64_t pa, plen;
    if (proc_getpaddr(h->pid, (uintptr_t)h->map_mono, &pa, &plen) != 0 ||
        plen < sizeof(a))
      return false;
  }
  if (proc_read_mdbg(h->pid, (uintptr_t)h->map_mono, a, sizeof(a)) != 0)
    return false;
  if (proc_read_dmap(h->pid, (uintptr_t)h->map_mono, b, sizeof(b)) != 0)
    return false;
  return memcmp(a, b, sizeof(a)) == 0;
}

static void try_installs_locked(void) {
  for (size_t k = 0; k < g_nhosts; k++) {
    struct mono_host *h = &g_hosts[k];
    if (h->dead)
      continue;
    if (!h->h_mono || !h->h_ta)
      continue;
    if (h->istate == INS_INSTALLED || h->istate == INS_REFRESHED ||
        h->istate == INS_CONFLICT)
      continue;
    if (h->attempts >= MAX_INSTALL_ATTEMPTS)
      continue;
    if (!host_sane(h)) {
      /* do NOT burn an install attempt and NEVER write into a stale
       * vmspace: its page tables resolve to reused physical pages, so a
       * blob/E9 write lands in arbitrary memory of some other process */
      plog("host pid=%d not sane (mdbg!=dmap read) - zombie/stale, skip",
           h->pid);
      continue;
    }
    h->attempts++;
    install_cachefake(h); /* arms unconditionally (chain may be pending) */
  }
}

static bool any_installed_locked(void) {
  for (size_t k = 0; k < g_nhosts; k++)
    if (!g_hosts[k].dead &&
        (g_hosts[k].istate == INS_INSTALLED ||
         g_hosts[k].istate == INS_REFRESHED))
      return true;
  return false;
}

/* ------------------------------------------------------------------ */
/* Single-instance guard                                                */

/* Two copies of the SAME engine variant would fight over the same host
 * state: RN splices re-patch the same call sites (the second signature
 * scan sees the first engine's patched bytes), merge-fix blocks get
 * duplicated, the worker blob inject would PT_ATTACH an already-traced
 * ShellUI, and two cachefake tickers would race on the same UserRecord
 * fields.  Each variant keeps its OWN pidfile in LOG_DIR (full build:
 * engine.pid, auto build: engine-auto.pid - selected by
 * ti_fake_set_variant), so a second starter of the same variant backs
 * off or takes over cleanly, while the full and auto builds coexist
 * through the ownership handover below (the auto engine owns the
 * host, the full engine forwards to it).
 *
 * The file holds "<pid> <mono>" - mono = CLOCK_MONOTONIC seconds at the
 * last heartbeat, refreshed by the ticker every ~20 s.  A bare
 * kill(pid,0) is NOT enough: the pidfile survives a console reboot in
 * /data and the old pid gets reused by a transient loader process, so
 * the auto payload backed off forever (2026-11-13 lesson: pre-reboot
 * pid 103 was held by a loader-chain process after the reboot).  The
 * claim is stale - and reclaimed - when the pid is dead, when the
 * heartbeat is too old (engine died / pid reused) or when the
 * timestamp lies in the future (reboot: CLOCK_MONOTONIC restarts).
 *
 * Second 2026-11-13 lesson: the "heartbeat in the future" check only
 * saves us while the NEW uptime is below the stale heartbeat value -
 * with the stale pidfile "107 791" and the rebooted console holding
 * pid 107 = ScePfs past uptime 791s the guard ABORTed on a live
 * impostor.  So when the pidfile looks fresh AND the pid is alive, the
 * pid must also ANSWER on the engine control ports (5917/5918): a real
 * engine always listens there, ScePfs never does.
 *
 * 2026-11-16: a live claim no longer makes the second starter abort.
 * Instead the starter takes over: it SIGKILLs the current owner, waits
 * for the control ports to close, clears the pidfile and runs as the
 * only engine.  The dead engine never restores (fake values stay in
 * the host cache), the winner reloads the same config.json - the
 * profile switches over without falling back to the offline real
 * values (zeros).  Takeover keeps the double-patch protection: at any
 * moment at most one engine owns the host. */

#define ENGINE_PID_STALE_SEC 75 /* ~3 missed heartbeats */

/* seconds since boot; resets on reboot */
static long engine_mono_sec(void) {
  struct timespec ts;
  if (syscall(SYS_clock_gettime, CLOCK_ID_MONOTONIC, &ts) != 0)
    return 0;
  return (long)ts.tv_sec;
}

static void engine_pidfile_clear(void) {
  remove(g_pidfile_path);
}

/* heartbeat: proves the claiming engine is still alive even when its
 * pid got reused by another process */
static void engine_pidfile_touch(void) {
  FILE *f = fopen(g_pidfile_path, "w");
  if (f) {
    fprintf(f, "%ld %ld\n", (long)getpid(), engine_mono_sec());
    fclose(f);
  }
}

/* probe the engine control ports: 1 = an engine answers, 0 = definitively
 * nothing listens (ECONNREFUSED on both), -1 = cannot tell (socket or
 * connect failed in an unexpected way) - the caller then falls back to
 * the conservative kill() verdict.  A live engine always listens on its
 * variant's control ports (full: 5917/5918, auto: 5919/5920); a
 * pid-reuse impostor (ScePfs, a game loader, ...) never does. */
static int engine_port_alive(void) {
  const unsigned short ports[2] = {g_eng_ports[0], g_eng_ports[1]};
  for (int i = 0; i < 2; i++) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
      return -1;
    struct timeval tv = {0, 300000}; /* 300ms connect timeout */
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(0x7f000001ull); /* 127.0.0.1 */
    sa.sin_port = htons(ports[i]);
    int rc = connect(s, (struct sockaddr *)&sa, sizeof(sa));
    int ce = errno;
    close(s);
    if (rc == 0)
      return 1;
    if (ce != ECONNREFUSED)
      return -1; /* timeout/unreachable: ambiguous, be conservative */
  }
  return 0;
}

/* returns 1 when another live engine holds the pidfile (its pid is
 * stored in *out_pid, optional); otherwise claims the pidfile (our pid
 * + heartbeat) and returns 0 */
static int engine_already_running(long *out_pid) {
  FILE *f = fopen(g_pidfile_path, "r");
  if (f) {
    long pid = 0, mono = 0;
    int n = fscanf(f, "%ld %ld", &pid, &mono);
    fclose(f);
    long now = engine_mono_sec();
    if (n == 2 && pid > 0 && pid != (long)getpid() && mono > 0 &&
        mono <= now && now - mono <= ENGINE_PID_STALE_SEC &&
        kill((pid_t)pid, 0) == 0) {
      int pa = engine_port_alive();
      if (pa == 1) {
        plog("guard: pid %ld alive + control port answers - engine running",
             pid);
        if (out_pid) *out_pid = pid;
        return 1;
      }
      if (pa == 0) {
        plog("guard: pid %ld alive but control ports closed - pid reuse, "
             "taking over",
             pid);
        /* fall through: claim the pidfile */
      } else {
        plog("guard: pid %ld alive, port probe unavailable - assuming "
             "engine running (delete the stale pidfile to override)",
             pid);
        return 1;
      }
    }
  }
  engine_pidfile_touch();
  return 0;
}

/* ---- coexistence: auto/full ownership handover (2026-11-17) ---------- */
/* The AUTO engine (trophy-info-auto.elf, variant 1) always owns the
 * host patches.  The full engine polls the auto claim every ~1-2 s:
 * while a live auto engine holds /data/TrophyInfo/engine-auto.pid this
 * engine demotes itself to FORWARD mode (patches_allowed() goes false,
 * every patcher thread idles and the web UI forwards profile control
 * calls to the auto engine's control ports); when the auto engine dies
 * it promotes itself back and opens a fresh scan window.  Cave
 * handover is seamless: a demoted/killed engine never restores its
 * caves, so the winner's adopt path re-arms the SAME caves with the
 * current build's code (adopt restores the seam bytes first and
 * rewrites the cave body).  The auto build never demotes: its
 * auto_claim_alive excludes its own pid, and a second auto copy still
 * goes through the normal single-instance takeover above. */

#define AUTO_PID_PATH LOG_DIR "/engine-auto.pid"
#define FULL_PID_PATH LOG_DIR "/engine.pid"

/* 1 = a live (fresh heartbeat + kill(pid,0) pass) AUTO engine claim
 * exists.  The port probe is deliberately NOT used here: the auto
 * engine's control server may still be starting (or be wedged) while
 * its patchers are fully live. */
static int auto_claim_alive(void) {
  FILE *f = fopen(AUTO_PID_PATH, "r");
  if (!f)
    return 0;
  long pid = 0, mono = 0;
  int n = fscanf(f, "%ld %ld", &pid, &mono);
  fclose(f);
  if (n != 2 || pid <= 0 || pid == (long)getpid())
    return 0;
  long now = engine_mono_sec();
  if (mono <= 0 || mono > now || now - mono > ENGINE_PID_STALE_SEC)
    return 0;
  return kill((pid_t)pid, 0) == 0;
}

/* full engine: the auto engine owns the host now - hold every patcher.
 * Idempotent (the main loop polls every ~1-2 s). */
static void engine_demote_to_forward(void) {
  if (g_auto_variant || g_fwd_mode)
    return;
  g_fwd_mode = 1;
  plog("fwd: auto engine owns the host - this engine holds its patchers "
       "(profile control calls are forwarded to the auto engine)");
  notify("TrophyInfo: auto engine active - forwarding");
}

/* full engine: the auto engine is gone - resume patching with a fresh
 * scan window so the host is re-found and the caves re-adopted */
static void engine_promote_from_forward(void) {
  if (g_auto_variant || !g_fwd_mode)
    return;
  g_fwd_mode = 0;
  /* the auto engine may have changed the shared profile while this
   * engine was forwarding - reload before enforcing it again */
  config_load();
  real_load();
  g_scan_end = time(NULL) + SCAN_WINDOW_SEC;
  plog("fwd: auto engine gone - this engine owns the host again "
       "(fresh %ds scan window)", (int)SCAN_WINDOW_SEC);
  notify("TrophyInfo: auto engine gone - resuming");
}

/* 1 = a live FULL engine claim exists (engine.pid fresh + pid alive).
 * Used by the auto build only: the full engine learns about a new auto
 * claim through its own ~1-2 s ownership poll, so the auto build holds
 * its first install pass briefly instead of racing it on the caves. */
static int full_engine_claim_alive(void) {
  FILE *f = fopen(FULL_PID_PATH, "r");
  if (!f)
    return 0;
  long pid = 0, mono = 0;
  int n = fscanf(f, "%ld %ld", &pid, &mono);
  fclose(f);
  if (n != 2 || pid <= 0 || pid == (long)getpid())
    return 0;
  long now = engine_mono_sec();
  if (mono <= 0 || mono > now || now - mono > ENGINE_PID_STALE_SEC)
    return 0;
  return kill((pid_t)pid, 0) == 0;
}

/* ---- kstuff readiness gate (ShadowMountPlus scheme) -------------------- */
/* ShadowMountPlus holds its whole startup until kstuff answers its private
 * readiness probe: a raw syscall with the magic number 0xffffffff00000027
 * (KEKCALL_CHECK, rdi=rsi=rdx=0).  When kstuff's kernel patch is installed
 * the syscall is intercepted and returns 0; without it the number is
 * invalid and the call errors out.  The probe is copied verbatim from
 * ShadowMountPlus sm_kstuff.c (2026-11-16 branch) and every patching
 * activity of this engine (initial scan/arm, cachefake ticker, JWFAST +
 * JWPOLL writers) starts only after kstuff is loaded, so kstuff's one-shot
 * ShellUI trophy patch always gets the head start its autoload slot
 * implies.  Poll every 2s, abort on engine stop (GET /quit) exactly like
 * SM's should_stop_requested() path - no timeout, SM waits indefinitely. */
#define KSTUFF_KEKCALL_CHECK 0xffffffff00000027ull
#define KSTUFF_READY_POLL_US (2u * 1000000u)

static __attribute__((unused)) bool kstuff_is_loaded(void) {
  register uint64_t r10 __asm__("r10") = 0;
  register uint64_t r8 __asm__("r8") = 0;
  register uint64_t r9 __asm__("r9") = 0;
  uint64_t result;
  unsigned char is_error;

  /* keep this probe identical to ps5-kstuff's KEKCALL_CHECK contract */
  __asm__ __volatile__("syscall"
                       : "=a"(result), "=@ccc"(is_error), "+r"(r10),
                         "+r"(r8), "+r"(r9)
                       : "a"(KSTUFF_KEKCALL_CHECK), "D"(0ull), "S"(0ull),
                         "d"(0ull)
                       : "rcx", "r11", "memory");

  return !is_error && result == 0;
}

static __attribute__((unused)) void wait_for_kstuff_ready(void) {
  bool waiting = false;
  while (g_http_run) {
    if (kstuff_is_loaded()) {
      plog(waiting ? "kstuff ready (KEKCALL ack) - starting patchers"
                   : "kstuff present at start (KEKCALL ack)");
      return;
    }
    if (!waiting) {
      waiting = true;
      plog("kstuff not loaded yet - arming held back (poll 2s, /quit aborts)");
      notify("TrophyInfo: waiting for kstuff");
    }
    usleep(KSTUFF_READY_POLL_US);
  }
  plog("kstuff wait aborted by engine stop");
}

void *ti_fake_engine_thread(void *arg) {
  (void)arg;
  if (mkdir(LOG_DIR, 0777) != 0 && errno != EEXIST)
    printf("mkdir " LOG_DIR " FAILED errno=%d\n", errno);

  char path[512];
  snprintf(path, sizeof(path), "%s/%s", LOG_DIR, g_log_name);
  g_report = fopen(path, "w");
  if (!g_report) {
    printf("FATAL: cannot open %s (errno=%d %s)\n", path, errno,
           strerror(errno));
    g_report = fopen("/dev/null", "w");
  }

  plog("trophy-info fake engine start: pid=%ld fw=0x%x", (long)getpid(),
       (unsigned)kernel_get_fw_version());
  long other = 0;
  if (engine_already_running(&other)) {
    /* Takeover (2026-11-16): launching the full payload while the auto
     * runner holds the engine used to ABORT here - and when the auto
     * runner later died or ShellUI rebuilt its cache, the profile fell
     * back to the offline real values (zeros: MergeT1T2 never fills
     * Level/Tier/Progress).  Now the starter KILLS the current owner
     * and takes over: the loser never restores on death (fake values
     * stay in the host cache), the winner reloads the same config.json
     * and keeps enforcing them.  Last starter wins, one engine at a
     * time - the double-patch protection still holds. */
    plog("takeover: live engine pid %ld - killing it and taking over the "
         "host", other);
    notify("TrophyInfo: taking over from running engine");
    if (kill((pid_t)other, SIGKILL) != 0) {
      plog("ABORT: cannot kill engine pid %ld (errno=%d) - two engines "
           "would double-patch the host; stop it or delete the stale "
           "pidfile", other, errno);
      notify("TrophyInfo: engine already running");
      return NULL;
    }
    bool stopped = false;
    for (int i = 0; i < 40 && !stopped; i++) { /* <= 4 s */
      usleep(100 * 1000);
      if (engine_port_alive() == 0)
        stopped = true;
    }
    if (!stopped) {
      plog("ABORT: engine pid %ld did not stop after SIGKILL", other);
      notify("TrophyInfo: engine already running");
      return NULL;
    }
    engine_pidfile_clear();
    engine_pidfile_touch(); /* claim for us (heartbeat refreshed by ticker) */
    plog("takeover: previous engine stopped - claiming %s", g_pidfile_path);
  }
  /* Coexistence (2026-11-17): a live AUTO engine owns the host - this
   * full engine does NOT fight it for the caves, it demotes to forward
   * mode right away (the main loop keeps polling; promote happens when
   * the auto engine dies).  The auto build never demotes. */
  if (!g_auto_variant && auto_claim_alive())
    engine_demote_to_forward();
  if (g_auto_variant) {
    /* the auto build owns the host from the start, but a live full
     * engine first needs its ~1-2 s ownership poll to notice this
     * claim and demote - hold the start briefly so the two never race
     * on the same caves (full_engine_claim_alive is false at once when
     * no full engine runs, so the normal boot path is not delayed) */
    for (int i = 0; i < 12 && full_engine_claim_alive(); i++)
      usleep(250 * 1000);
  }
  config_load(); /* saved profile settings (LOG_DIR/config.json) */
  real_load();   /* persisted real profile (LOG_DIR/real.json) */
  /* (1.0.4) the "earlyfake" bypass used to live right here: it forced
   * g_init_seen so the patchers armed from second zero.  Retired - the
   * live test re-confirmed the 0.5.2 lesson (arming the writers before
   * the first clean initialization broke EVERY trophy open for the whole
   * ShellUI session).  The ordering that flag was chasing is already the
   * SH slot-hook's contract: GetOrCreate runs to completion first (the
   * record is born and stored in the cache), THEN the stub rep-copies
   * the effective fake image over the fresh record's value fields - so
   * once armed, every birth carries the fake and no time-zero arm is
   * needed or wanted. */
  notify("TrophyInfo: fake engine starting");

  uint64_t saved_authid = 0;
  if (!elevate(&saved_authid)) {
    notify("TrophyInfo: fake elevation FAILED");
    plog("ABORT: no elevation");
    engine_pidfile_clear();
    return NULL;
  }
  if (mdbg_self_test() != 0) {
    notify("TrophyInfo: mdbg unavailable");
    plog("ABORT: mdbg self-test failed");
    kernel_set_ucred_authid(getpid(), saved_authid);
    engine_pidfile_clear();
    return NULL;
  }
  if (load_worker_blob() != 0) {
    /* v5-b: the blob is only needed by the legacy thread mode - the
     * cachefake ticker works entirely from outside */
    plog("WARNING: worker blob not usable - continuing WITHOUT it "
         "(v5-b cachefake mode needs none)");
  }

  pthread_t srv;
  bool have_srv = (pthread_create(&srv, NULL, http_thread, NULL) == 0);
  if (!have_srv)
    plog("WARNING: http thread failed (continuing)");

  /* ShadowMountPlus-style gate: no patcher thread starts and no scan/arm
   * happens until kstuff answers its KEKCALL_CHECK readiness probe.  The
   * http thread is already up, so GET /quit can still abort the wait.
   * 0.7 test: the gate is disabled - patchers start at once (kstuff was
   * ready at +8s on the last live run, i.e. the wait cost 8 of the 20s
   * to the first patch).  The probe stays compiled in; restore the
   * wait_for_kstuff_ready() call to re-enable.  Risk: kstuff's one-shot
   * ShellUI trophy patch loses its head start - if the patchers race,
   * kstuff's stub may not land first. */
  plog("kstuff wait disabled (0.7 test) - patchers start immediately");
  /* wait_for_kstuff_ready(); */

  /* 0.5.2: no timer anymore.  Every automatic patcher stays held until
   * the primary-init marker - the cf ticker's read-only probe sees a
   * non-empty ObjectCache, i.e. the trophy app completed its first clean
   * initialization - or a manual GET /rescan.  kstuff's own stub is left
   * alone: kstuff alone on boot works, and stripping its stub made every
   * open land on the offline error screen (0.5.1 run A). */
  plog("hold: automatic patchers wait for the primary-init marker "
       "(non-empty ObjectCache; GET /rescan forces)");

  pthread_t tail;
  bool have_tail = (pthread_create(&tail, NULL, tail_thread, NULL) == 0);
  if (!have_tail)
    plog("WARNING: tail thread failed (worker log won't drain)");

  /* v5-b cachefake ticker (no join: daemon-style, dies with the payload) */
  pthread_t cft;
  bool have_cft = (pthread_create(&cft, NULL, cf_thread, NULL) == 0);
  if (!have_cft)
    plog("WARNING: cf ticker thread failed (no fake without it)");

  /* patch-on-load watcher: catches NPXS40025/40013 HBC mappings and
   * patches the offline gates before the first render */
  pthread_t jwt;
  bool have_jwt = (pthread_create(&jwt, NULL, jw_poll_thread, NULL) == 0);
  if (!have_jwt)
    plog("WARNING: jwpoll thread failed (/jmpatch stays manual)");

  /* JWFAST: patch-on-decrypt prober - patches fresh bundle copies within
   * ~300ms of their appearance, beating the app's first render */
  pthread_t jwft;
  bool have_jwft = (pthread_create(&jwft, NULL, jw_fast_thread, NULL) == 0);
  if (!have_jwft)
    plog("WARNING: jwfast thread failed (/jmpatch stays manual)");

  /* crash-catcher: armed-host death watch + evidence capture
   * (diagnostic build - see the block comment at cc_watch_thread) */
  pthread_t ccw;
  if (pthread_create(&ccw, NULL, cc_watch_thread, NULL) != 0)
    plog("WARNING: crash-catcher thread failed (no death capture)");

  /* Stage 1+2 loop: scan, probe, install until success or window over */
  g_scan_end = time(NULL) + SCAN_WINDOW_SEC;
  bool window_logged = false;
  while (g_http_run) {
    /* coexistence ownership poll (full build only): the auto engine
     * claims the host -> demote to forward mode; the auto engine dies
     * -> promote and open a fresh scan window (the auto engine never
     * restores the caves, so the fake survives the handover) */
    if (!g_auto_variant) {
      if (!g_fwd_mode && auto_claim_alive())
        engine_demote_to_forward();
      else if (g_fwd_mode && !auto_claim_alive())
        engine_promote_from_forward();
    }
    time_t now = time(NULL);
    if (!g_fwd_mode && now < g_scan_end) {
      pthread_mutex_lock(&g_hosts_mtx);
      scan_pass_locked();
      if (patches_allowed())
        try_installs_locked(); /* 0.5.2: held until the primary-init marker
                                * (scanning stays on - the marker probe in
                                * the cf ticker needs the discovered host) */
      bool any = any_installed_locked();
      pthread_mutex_unlock(&g_hosts_mtx);
      if (any && !g_notify_installed) {
        g_notify_installed = true;
        notify("TrophyInfo: fake active");
        plog("fake armed - cachefake ticker is live, see the report");
      }
      if (any)
        g_scan_end = 0; /* stop scanning, enter control mode */
      /* v0.7.1: sleep in 1 s slices so an install performed by the cf
       * ticker (the marker tick) is reported ("fake active" notify)
       * without waiting the full poll period - the ticker arms the host
       * the moment the init marker is raised, the old flat sleep could
       * stall the report by up to SCAN_POLL_SEC (marker +11 s, armed
       * +21 s on the 2026-11-17 log) */
      for (int s = 0; s < SCAN_POLL_SEC; s++) {
        sleep(1);
        if (!g_auto_variant && g_fwd_mode)
          break; /* demoted mid-slice: re-evaluate at the loop top */
        pthread_mutex_lock(&g_hosts_mtx);
        bool done_now = any_installed_locked();
        pthread_mutex_unlock(&g_hosts_mtx);
        if (done_now)
          break;
      }
    } else {
      if (!g_fwd_mode && !window_logged) {
        window_logged = true;
        plog("scan window over; control mode (GET /rescan to scan again, "
             "GET /quit to stop the engine)");
        notify("TrophyInfo: fake control mode");
      }
      sleep(2);
    }
  }

  if (have_srv)
    pthread_join(srv, NULL);
  if (have_tail)
    pthread_join(tail, NULL);
  kernel_set_ucred_authid(getpid(), saved_authid);
  engine_pidfile_clear();
  plog("fake engine exit (hooks stay installed in the host)");
  return NULL;
}

/* ------------------------------------------------------------------ */
/* Public control API (see ti_fake.h)                                   */

void ti_fake_set(long slot, long val) { cmd_set(slot, val); }

void ti_fake_real(long slot) { cmd_real(slot); }

void ti_fake_restore(void) { cmd_restore(); }

void ti_fake_auto(long on) {
  pthread_mutex_lock(&g_cf_mtx);
  g_cf.auto_calc = on != 0;
  pthread_mutex_unlock(&g_cf_mtx);
  plog("api: auto=%ld", on);
  cf_apply_all();
  config_save();
}

/* trophy counts -> points -> level/progress/tier, counts slots forced on
 * (same semantics as the HTTP /calc?pt&gd&sv&br) */
int ti_fake_calc_counts(long pt, long gd, long sv, long br) {
  long c[4] = {pt, gd, sv, br};
  for (int i = 0; i < 4; i++) {
    if (c[i] < 0)
      return -1;
    if (c[i] > 100000)
      c[i] = 100000;
  }
  int32_t lvl, prog, tier;
  cf_calc_counts(c[0], c[1], c[2], c[3], &lvl, &prog, &tier);
  pthread_mutex_lock(&g_cf_mtx);
  g_cf.auto_calc = true;
  g_cf.on[CF_SLOT_PT] = g_cf.on[CF_SLOT_GD] = true;
  g_cf.on[CF_SLOT_SV] = g_cf.on[CF_SLOT_BR] = true;
  g_cf.val[CF_SLOT_PT] = (int32_t)c[0];
  g_cf.val[CF_SLOT_GD] = (int32_t)c[1];
  g_cf.val[CF_SLOT_SV] = (int32_t)c[2];
  g_cf.val[CF_SLOT_BR] = (int32_t)c[3];
  pthread_mutex_unlock(&g_cf_mtx);
  plog("api: calc counts pt=%ld gd=%ld sv=%ld br=%ld -> lvl=%d prog=%d "
       "tier=%d (auto on)",
       c[0], c[1], c[2], c[3], lvl, prog, tier);
  cf_apply_all();
  config_save();
  return 0;
}

/* raw points -> fixed level/progress/tier (auto recalc off) */
int ti_fake_calc_pts(long pts) {
  if (pts < 0)
    return -1;
  int32_t lvl, prog;
  cf_calc_pts((uint64_t)pts, &lvl, &prog);
  int32_t tier = cf_tier_of((uint32_t)lvl);
  pthread_mutex_lock(&g_cf_mtx);
  g_cf.auto_calc = false;
  g_cf.on[CF_SLOT_LEVEL] = g_cf.on[CF_SLOT_PROG] = true;
  g_cf.on[CF_SLOT_TIER] = true;
  g_cf.val[CF_SLOT_LEVEL] = lvl;
  g_cf.val[CF_SLOT_PROG] = prog;
  g_cf.val[CF_SLOT_TIER] = tier;
  pthread_mutex_unlock(&g_cf_mtx);
  plog("api: calc pts=%ld -> lvl=%d prog=%d tier=%d (fixed)", pts, lvl, prog,
       tier);
  cf_apply_all();
  config_save();
  return 0;
}

int ti_fake_state_json(char *out, size_t cap) {
  if (!out || cap < 64)
    return -1;
  struct cf_state st;
  bool acc_want;
  pthread_mutex_lock(&g_cf_mtx);
  st = g_cf;
  acc_want = g_acc_want;
  pthread_mutex_unlock(&g_cf_mtx);

  /* snprintf returns the WOULD-BE length, so the running offset must be
   * clamped to cap after EVERY call: once k passes cap, "cap - k"
   * underflows size_t and the next call writes past the buffer
   * (audit 2026-11-14). */
#define TJ_APPEND(...)                                                     \
  do {                                                                     \
    if (k + 1 < cap) {                                                     \
      int tn_ = snprintf(out + k, cap - k, __VA_ARGS__);                   \
      if (tn_ > 0) {                                                       \
        k += (size_t)tn_;                                                  \
        if (k >= cap)                                                      \
          k = cap - 1;                                                     \
      }                                                                    \
    }                                                                      \
  } while (0)

  size_t k = 0;
  pthread_mutex_lock(&g_hosts_mtx);
  size_t hooked = 0;
  for (size_t i = 0; i < g_nhosts; i++)
    if (g_hosts[i].hooked)
      hooked++;
  size_t nhosts = g_nhosts;
  pthread_mutex_unlock(&g_hosts_mtx);
  /* real profile snapshot: the persisted global store (real.json) -
   * values captured at substitution time, surviving restarts */
  int real_ok = 0;
  int32_t real[CF_SLOTS] = {0};
  pthread_mutex_lock(&g_real_mtx);
  for (int i = 0; i < CF_SLOTS; i++) {
    real[i] = g_real[i];
    real_ok |= g_real_ok[i] ? 1 : 0;
  }
  pthread_mutex_unlock(&g_real_mtx);

  TJ_APPEND("{\"ok\":true,\"engine\":true,\"fwd\":%d,\"auto\":%s,"
            "\"acc\":%s,\"hosts\":%zu,\"hooked\":%zu,"
            "\"slots\":[",
            g_fwd_mode,
            st.auto_calc ? "true" : "false",
            acc_want ? "true" : "false", nhosts, hooked);
  for (int i = 0; i < CF_SLOTS; i++) {
    TJ_APPEND("%s{\"i\":%d,\"on\":%s,\"val\":%d}", i ? "," : "", i,
              st.on[i] ? "true" : "false", st.val[i]);
  }
  TJ_APPEND("],\"real\":{\"ok\":%s,\"lvl\":%d,\"prog\":%d,\"tier\":%d,"
            "\"pt\":%d,\"gd\":%d,\"sv\":%d,\"br\":%d},"
            "\"eff\":{\"lvl\":%d,\"prog\":%d,\"tier\":%d}}",
            real_ok ? "true" : "false", real[CF_SLOT_LEVEL],
            real[CF_SLOT_PROG], real[CF_SLOT_TIER], real[CF_SLOT_PT],
            real[CF_SLOT_GD], real[CF_SLOT_SV], real[CF_SLOT_BR],
            st.last_lvl, st.last_prog, st.last_tier);
#undef TJ_APPEND
  if (k >= cap)
    k = cap - 1;
  out[k] = 0;
  return 0;
}

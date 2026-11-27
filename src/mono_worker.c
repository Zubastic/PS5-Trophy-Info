/*
 * mono_worker.c - freestanding in-process worker blob for the trophy mono
 * payload.  Compiled as position-independent freestanding code, linked by
 * worker.ld into a flat binary (build/worker.bin), embedded into the
 * payload ELF (gen/worker_blob.c) and copied from there into a fresh RWX
 * mapping inside the host process
 * (ptrace inject, OnionHEN scheme - see ptrace_inject.h).
 *
 * Execution context: worker_thread_main (blob+0x200, .thrent) runs as
 * a real pthread inside the host.  It attaches to mono (thread_attach via
 * the fn table the payload resolved with kernel_dynlib_dlsym) and polls
 * CTL_THR_CMD, so mono_* calls happen on a live, properly attached thread.
 *
 * Legacy E9-hook context is kept for reference: the entry stubs below
 * are no longer patched into any getter, but the blob layout (entry slots,
 * .cabi trampoline, .ctl offsets) is unchanged so old ctl tooling keeps
 * working.
 *
 * Behaviour:
 *   - every hooked getter call is counted; the first call per hook logs a
 *     "brief" decode of the live object;
 *   - /dump (outside bumps ctl.dump_cmd) triggers a full decode;
 *   - ids 0..2 (UserRecord getters) can return fake values from ctl
 *     (fake_flags) - the stub then skips the original body entirely;
 *   - ctl.persist additionally writes the fake values into the object
 *     fields themselves (plain int32 stores, GC-safe);
 *   - decode is name-gated: the object class name is queried through the
 *     mono API ("UserRecord"/"TrackerData"/"TrophyRecord"); on mismatch
 *     only the raw qwords are logged (FW-resilient degradation);
 *   - all output goes to the append-only ctl.log ring; the outside
 *     payload tail-reads it via PTE-validated dmap reads (no mdbg).
 *
 * No libc.  No allocation.  Bounded loops only.
 */

#include <stdint.h>
#include <stddef.h>

#include "worker_ctl.h"
#include "fake_offsets.h"

/* ------------------------------------------------------------------ */
/* Control block                                                        */

struct worker_ctl {
  uint64_t magic;          /* 0x000 */
  uint32_t version;        /* 0x008 */
  uint32_t fn_count;       /* 0x00C */
  void *fntab[16];         /* 0x010 (MF_COUNT used, rest reserved) */
  uint32_t fake_flags[FAKE_HOOK_MAX]; /* 0x090 */
  uint32_t pad_09c;        /* 0x09C */
  int32_t fake_vals[FAKE_HOOK_MAX];   /* 0x0A0 */
  uint32_t pad_0ac;        /* 0x0AC */
  uint32_t counters[HK_MAX];          /* 0x0B0 */
  uint32_t first_mask;     /* 0x0D0 */
  uint32_t dump_cmd;       /* 0x0D4 */
  uint32_t dump_done;      /* 0x0D8 */
  uint32_t persist;        /* 0x0DC */
  void *self[HK_MAX];      /* 0x0E0 (self[HK_WEB_EXEC] = resume addr) */
  uint64_t log_pos;        /* 0x120 */
  uint32_t log_gen;        /* 0x128 */
  uint32_t log_len;        /* 0x12C */
  char log[WORKER_LOG_LEN];/* 0x130 (ends 0x1930)                    */
  uint8_t pad_1930[0x10];  /* explicit: thr fields at 0x1940          */
  /* thread-mode fields (offsets asserted below)    */
  uint32_t thr_cmd;        /* 0x1940 outside -> thread                 */
  uint32_t thr_done;       /* 0x1944 thread echo                       */
  uint32_t flags2;         /* 0x1948 (bit0: mono-fake, future)         */
  uint32_t pad_194c;
  void *map_ta;            /* 0x1950 host mapbase(TrophyAccessor)      */
  void *map_mono;          /* 0x1958 host mapbase(libmonosgen)         */
};

_Static_assert(offsetof(struct worker_ctl, fntab) == CTL_FNTAB, "ctl fntab");
_Static_assert(offsetof(struct worker_ctl, fake_flags) == CTL_FAKE_FLAGS,
               "ctl flags");
_Static_assert(offsetof(struct worker_ctl, fake_vals) == CTL_FAKE_VALS,
               "ctl vals");
_Static_assert(offsetof(struct worker_ctl, counters) == CTL_COUNTERS,
               "ctl counters");
_Static_assert(offsetof(struct worker_ctl, first_mask) == CTL_FIRST_MASK,
               "ctl first_mask");
_Static_assert(offsetof(struct worker_ctl, self) == CTL_SELF, "ctl self");
_Static_assert(offsetof(struct worker_ctl, log_pos) == CTL_LOG_POS,
               "ctl log_pos");
_Static_assert(offsetof(struct worker_ctl, log_gen) == CTL_LOG_GEN,
               "ctl log_gen");
_Static_assert(offsetof(struct worker_ctl, log_len) == CTL_LOG_LEN,
               "ctl log_len");
_Static_assert(offsetof(struct worker_ctl, log) == CTL_LOG_BUF, "ctl log");
_Static_assert(offsetof(struct worker_ctl, thr_cmd) == CTL_THR_CMD,
               "ctl thr_cmd");
_Static_assert(offsetof(struct worker_ctl, thr_done) == CTL_THR_DONE,
               "ctl thr_done");
_Static_assert(offsetof(struct worker_ctl, flags2) == CTL_FLAGS2,
               "ctl flags2");
_Static_assert(offsetof(struct worker_ctl, map_ta) == CTL_MAPTA, "ctl map_ta");
_Static_assert(offsetof(struct worker_ctl, map_mono) == CTL_MAPMONO,
               "ctl map_mono");

/* static: direct RIP-relative references from both the C code and the
 * entry stubs (no GOT indirection in the freestanding blob). */
__attribute__((section(".ctl"), used, aligned(0x10)))
static struct worker_ctl g_ctl;

/* ------------------------------------------------------------------ */
/* Tiny logging (append-only ring inside g_ctl)                         */

static void wputn(const char *s, unsigned n) {
  struct worker_ctl *C = &g_ctl;
  for (unsigned i = 0; i < n; i++) {
    if (C->log_pos >= WORKER_LOG_LEN) {
      C->log_pos = 0;
      C->log_gen++;
    }
    C->log[C->log_pos++] = s[i];
  }
}

static void wputs(const char *s) {
  while (*s)
    wputn(s++, 1);
}

static void wput_hex(uint64_t v, unsigned digits) {
  char tmp[16];
  const char *hex = "0123456789abcdef";
  for (unsigned i = 0; i < digits; i++) {
    tmp[digits - 1 - i] = hex[v & 0xF];
    v >>= 4;
  }
  wputn(tmp, digits);
}

static void wput_dec(int32_t v) {
  char tmp[12];
  unsigned n = 0;
  uint32_t u = (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
  if (v < 0)
    tmp[n++] = '-';
  do {
    tmp[n++] = (char)('0' + (u % 10));
    u /= 10;
  } while (u);
  /* reverse digits after optional sign */
  for (unsigned i = (v < 0) ? 1 : 0, j = n - 1; i < j; i++, j--) {
    char t = tmp[i];
    tmp[i] = tmp[j];
    tmp[j] = t;
  }
  wputn(tmp, n);
}

/* ------------------------------------------------------------------ */
/* Freestanding shims (the compiler may emit calls to these)            */

void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  while (n--)
    *d++ = (uint8_t)c;
  return dst;
}

void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  while (n--)
    *d++ = *s++;
  return dst;
}

static int wstreq(const char *a, const char *b) {
  while (*a && *a == *b) {
    a++;
    b++;
  }
  return *a == *b;
}

/* ------------------------------------------------------------------ */
/* mono API through the resolved fn table                               */

typedef void *(*fn_object_get_class_t)(void *obj);
typedef const char *(*fn_class_get_name_t)(void *klass);
typedef const char *(*fn_class_get_namespace_t)(void *klass);

/* Returns 1 and fills name/ns (ns may stay 0) when the mono API is
 * available and the object looks sane. */
static int class_of(void *obj, const char **name, const char **ns) {
  struct worker_ctl *C = &g_ctl;
  fn_object_get_class_t get_class =
      (fn_object_get_class_t)C->fntab[MF_OBJECT_GET_CLASS];
  fn_class_get_name_t get_name =
      (fn_class_get_name_t)C->fntab[MF_CLASS_GET_NAME];
  fn_class_get_namespace_t get_ns =
      (fn_class_get_namespace_t)C->fntab[MF_CLASS_GET_NAMESPACE];
  if (!obj || !get_class || !get_name)
    return 0;
  void *k = get_class(obj);
  if (!k)
    return 0;
  const char *n = get_name(k);
  if (!n)
    return 0;
  *name = n;
  *ns = get_ns ? get_ns(k) : 0;
  return 1;
}

/* ------------------------------------------------------------------ */
/* GC heap walk (the TrophyAccessor hooks are dead; the live UI objects */
/* are found by walking the mono heap directly)                         */

typedef int (*heap_cb_t)(void *obj, void *desc, void *user);
typedef void (*fn_walk_heap_t)(heap_cb_t cb, void *user);

struct hs_ctx {
  uint32_t objs;
  uint32_t matches;
};

/* substring search (name gate: "Trophy") */
static int wstrhas(const char *hay, const char *needle) {
  if (!hay)
    return 0;
  for (; *hay; hay++) {
    const char *h = hay, *n = needle;
    while (*n && *h == *n) {
      h++;
      n++;
    }
    if (!*n)
      return 1;
  }
  return 0;
}

/* mono walk-heap callback: runs under the GC lock - keep it allocation
 * free.  The class name is read directly via vtable->klass + the
 * mono_class_get_name fn pointer (object_get_class is skipped). */
#define HS_OBJ_CAP 200000u

static int heap_cb(void *obj, void *desc, void *user) {
  (void)desc;
  struct hs_ctx *h = (struct hs_ctx *)user;
  struct worker_ctl *C = &g_ctl;
  fn_class_get_name_t get_name =
      (fn_class_get_name_t)C->fntab[MF_CLASS_GET_NAME];
  fn_class_get_namespace_t get_ns =
      (fn_class_get_namespace_t)C->fntab[MF_CLASS_GET_NAMESPACE];
  if (!h)
    return 0;
  h->objs++;
  /* bound the walk: a full ShellUI heap can be huge; returning non-zero
   * asks mono_gc_walk_heap to stop (safe no-op if the semantics differ) */
  if (h->objs >= HS_OBJ_CAP)
    return 1;
  if (!obj || !get_name)
    return 0;
  /* MonoObject: [vtable @0x00]; MonoVTable: [klass @0x00] */
  void *vt = *(void **)obj;
  if (!vt)
    return 0;
  void *k = *(void **)vt;
  if (!k)
    return 0;
  const char *n = get_name(k);
  if (wstrhas(n, "Trophy")) {
    h->matches++;
    if (h->matches <= 24) {
      const char *ns = get_ns ? get_ns(k) : 0;
      wputs("HS ");
      wput_hex((uint64_t)obj, 12);
      wputs(" ");
      if (ns && ns[0]) {
        wputs(ns);
        wputs(".");
      }
      wputs(n ? n : "?");
      wputs("\n");
    }
  }
  return 0; /* keep walking */
}

/* single-flight guard for the GC heap walk: several tick hooks can fire
 * on different threads between the dump_cmd read and the dump_done store,
 * and two concurrent stop-the-world walks killed the host once. */
static volatile uint32_t g_scan_inflight;

static void do_heapscan(void) {
  struct worker_ctl *C = &g_ctl;
  fn_walk_heap_t walk = (fn_walk_heap_t)C->fntab[MF_WALK_HEAP];
  struct hs_ctx ctx;
  wputs("HS start\n");
  if (!walk) {
    wputs("HS walk_fn missing\n");
    return;
  }
  ctx.objs = 0;
  ctx.matches = 0;
  walk(heap_cb, &ctx);
  wputs("HS done objs=");
  wput_dec((int32_t)ctx.objs);
  wputs(" matches=");
  wput_dec((int32_t)ctx.matches);
  wputs("\n");
}

/* ------------------------------------------------------------------ */
/* Managed object readers (layouts: fake_offsets.h, FW 11.20)           */

/* string: [klass 0x00][pad 0x08][int32 len @0x10][UTF-16 chars @0x14] */
static void dec_string(const char *label, void *obj) {
  if (!obj) {
    wputs(label);
    wputs("=null ");
    return;
  }
  int32_t len;
  memcpy(&len, (char *)obj + 0x10, sizeof(len));
  if (len < 0 || len > 4096) {
    wputs(label);
    wputs("=badlen ");
    wput_dec(len);
    wputs(" ");
    return;
  }
  wputs(label);
  wputs("=\"");
  int32_t i = len > 24 ? 24 : len;
  const uint16_t *ch = (const uint16_t *)((char *)obj + 0x14);
  for (int k = 0; k < i; k++) {
    uint16_t c = ch[k];
    wputn((char[1]){(char)((c >= 0x20 && c < 0x7f) ? c : '?')}, 1);
  }
  if (len > i)
    wputs("...");
  wputs("\" ");
}

/* int[]: [klass 0x00][pad][int32 len @0x10][int32 elems @0x14] */
static void dec_intarray(const char *label, void *obj) {
  if (!obj) {
    wputs(label);
    wputs("=null ");
    return;
  }
  int32_t len;
  memcpy(&len, (char *)obj + 0x10, sizeof(len));
  wputs(label);
  wputs("[");
  wput_dec(len);
  wputs("]=");
  if (len < 0 || len > 65536) {
    wputs("badlen ");
    return;
  }
  int32_t i = len > 16 ? 16 : len;
  const int32_t *e = (const int32_t *)((char *)obj + 0x14);
  for (int32_t k = 0; k < i; k++) {
    wput_dec(e[k]);
    wputs(k + 1 < i ? "," : "");
  }
  if (len > i)
    wputs(",...");
  wputs(" ");
}

static void dec_userrecord(void *o) {
  wputs("UR{ ");
  dec_string("acct", *(void **)((char *)o + UR_ACCOUNTID));
  int32_t v;
#define URI(off, label)                                                        \
  do {                                                                         \
    memcpy(&v, (char *)o + (off), sizeof(v));                                  \
    wputs(label);                                                              \
    wput_dec(v);                                                               \
    wputs(" ");                                                                \
  } while (0)
  URI(UR_NUMUNLOCKED_PT, "pt=");
  URI(UR_NUMUNLOCKED_GD, "gd=");
  URI(UR_NUMUNLOCKED_SV, "sv=");
  URI(UR_NUMUNLOCKED_BR, "br=");
  URI(UR_LEVEL, "lvl=");
  URI(UR_PROGRESS, "prog=");
  URI(UR_TIER, "tier=");
#undef URI
  wputs("}");
}

static void dec_titlerecord(void *o) {
  wputs("TR{ ");
  dec_string("tid", *(void **)((char *)o + TR_TITLEID));
  dec_string("tlu", *(void **)((char *)o + TR_TIMESTR));
  int32_t v;
#define TRI(off, label)                                                        \
  do {                                                                         \
    memcpy(&v, (char *)o + (off), sizeof(v));                                  \
    wputs(label);                                                              \
    wput_dec(v);                                                               \
    wputs(" ");                                                                \
  } while (0)
  TRI(TR_PT, "pt=");
  TRI(TR_GD, "gd=");
  TRI(TR_SV, "sv=");
  TRI(TR_BR, "br=");
  TRI(TR_PROGRESS, "prog=");
#undef TRI
  uint8_t hidden;
  memcpy(&hidden, (char *)o + TR_HIDDEN, sizeof(hidden));
  wputs("hidden=");
  wput_dec(hidden);
  wputs(" }");
}

static void dec_trackerdata(void *o) {
  wputs("TRK{ ");
  void *tc = *(void **)((char *)o + TRK_TITLECONF);
  void *tr = *(void **)((char *)o + TRK_TITLERECORD);
  const char *n = 0, *ns = 0;
  if (tc && class_of(tc, &n, &ns)) {
    wputs("tc=");
    wputs(n);
    wputs(" ");
  } else {
    wputs("tc=");
    wput_hex((uint64_t)tc, 12);
    wputs(" ");
  }
  if (tr) {
    wputs("tr=");
    if (class_of(tr, &n, &ns))
      wputs(n);
    else
      wput_hex((uint64_t)tr, 12);
    wputs(" ");
    dec_titlerecord(tr);
  } else {
    wputs("tr=null ");
  }
  dec_intarray("tids", *(void **)((char *)o + TRK_TROPHYIDS));
  dec_intarray("unl", *(void **)((char *)o + TRK_UNLOCKEDTROPHYIDS));
  wputs("}");
}

static void dec_trophyrecord(void *o) {
  wputs("TYR{ ");
  dec_string("tun", *(void **)((char *)o + TYR_TIMESTR_UNLOCKED));
  dec_string("tlp", *(void **)((char *)o + TYR_TIMESTR_LASTPROG));
  dec_string("rate", *(void **)((char *)o + TYR_EARNEDRATESTR));
  int32_t tid;
  memcpy(&tid, (char *)o + TYR_TROPHYID, sizeof(tid));
  wputs("id=");
  wput_dec(tid);
  wputs(" ");
  uint8_t unl, prog;
  memcpy(&unl, (char *)o + TYR_UNLOCKED, sizeof(unl));
  memcpy(&prog, (char *)o + TYR_ISPROGRESSIVE, sizeof(prog));
  wputs("unl=");
  wput_dec(unl);
  wputs(" prg=");
  wput_dec(prog);
  wputs(" ");
  uint64_t p64;
  memcpy(&p64, (char *)o + TYR_PROGRESS, sizeof(p64));
  wputs("p64=");
  wput_hex(p64, 8);
  wputs(" ");
  int32_t rar;
  memcpy(&rar, (char *)o + TYR_RARITY, sizeof(rar));
  wputs("rar=");
  wput_dec(rar);
  wputs(" }");
}

/* raw fallback: header + qwords */
static void dec_raw(void *o, unsigned qwords) {
  wputs("RAW{ ");
  for (unsigned i = 0; i < qwords; i++) {
    uint64_t q;
    memcpy(&q, (char *)o + i * 8, sizeof(q));
    wput_hex(q, 8);
    wputs(" ");
  }
  wputs("}");
}

/* ------------------------------------------------------------------ */
/* Per-hook decode                                                      */

static void decode(int id, void *o) {
  const char *n = 0, *ns = 0;
  int have_name = class_of(o, &n, &ns);

  wputs("D");
  wput_dec(id);
  wputs(" ");
  if (have_name) {
    if (ns && ns[0]) {
      wputs(ns);
      wputs(".");
    }
    wputs(n);
    wputs(" ");
  } else {
    wputs("cls? ");
  }

  if (!have_name || !n) {
    dec_raw(o, 8);
    wputs("\n");
    return;
  }
  if (wstreq(n, "UserRecord"))
    dec_userrecord(o);
  else if (wstreq(n, "TrackerData"))
    dec_trackerdata(o);
  else if (wstreq(n, "TrophyRecord"))
    dec_trophyrecord(o);
  else if (wstreq(n, "TitleRecord"))
    dec_titlerecord(o);
  else
    dec_raw(o, 8);
  wputs("\n");
}

/* ------------------------------------------------------------------ */
/* C worker body                                                        */

/* Stub convention: rdi = this (original first arg), esi = hook id.
 * c_worker(self, id) reads them in exactly that order - the old
 * c_worker(int id, void *self) silently swapped them and bailed out. */
void c_worker(void *self, int id) {
  struct worker_ctl *C = &g_ctl;
  if (C->magic != WORKER_MAGIC || (unsigned)id >= HK_MAX)
    return;
  /* tick calls come with self = 0: the tick stub sits on a plain hot
   * function whose rdi is NOT a hook context - never deref it. */
  if (!self && id != HK_TICK)
    return;

  C->counters[id]++;

  if (id != HK_TICK && !(C->first_mask & (1u << id))) {
    C->first_mask |= (1u << id);
    if (!C->self[id]) /* slot 6 self[] is prefilled (resume addr): keep it */
      C->self[id] = self;
    wputs("F");
    wput_dec(id);
    wputs(" ");
    if (id == HK_WEB_EXEC) {
      /* first Execute arg is a native ctx - chasing it as a MonoObject
       * would walk garbage pointers; raw dump only */
      dec_raw(self, 8);
      wputs("\n");
    } else {
      decode(id, self); /* decode() appends its own newline */
    }
  }

  /* optional: persist fake values into the object (ids 0..2 only) */
  if (C->persist && self && id < FAKE_HOOK_MAX) {
    int32_t *dst = (int32_t *)((char *)self + UR_LEVEL + (uint32_t)id * 4);
    *dst = C->fake_vals[id];
  }

  /* dump request: cmd = (hook_id << 8) | seq; hook_id 0xFF = GC heap
   * scan, executed from any hook tick (incl. the tick channel) */
  uint32_t want = C->dump_cmd;
  if ((want & 0xFFu) != C->dump_done) {
    uint32_t cmd_id = want >> 8;
    if (cmd_id == 0xFFu) {
      C->dump_done = want & 0xFFu;
      if (__sync_bool_compare_and_swap(&g_scan_inflight, 0, 1)) {
        do_heapscan();
        g_scan_inflight = 0;
      } else {
        wputs("HS busy (scan already running)\n");
      }
    } else if (cmd_id < HK_COUNT && (int)cmd_id == id) {
      C->dump_done = want & 0xFFu;
      wputs("X");
      wput_dec(id);
      wputs(" ");
      if (id == HK_WEB_EXEC) {
        dec_raw(self, 8);
        wputs("\n");
      } else {
        decode(id, self);
      }
    }
  }
}

/* ------------------------------------------------------------------ */
/* Fixed-offset C ABI entry (blob+0x1C0, ASSERTed in worker.ld).        */
/* The payload's synthetic tick stub does: call rel32 -> blob+0x1C0;    */
/* a data pointer would need a relocation the flat binary cannot carry. */

__attribute__((section(".cabi"), noinline, used))
void cabi_worker(void) {
  c_worker(0, HK_TICK);
}

/* ------------------------------------------------------------------ */
/* Entry stubs (one 64-byte slot per hook, order = enum hook_ids)       */
/* Called via E9 rel32 from the patched getter; rdi = this.             */

__asm__(
    ".text\n"
    ".section .text.entry,\"ax\"\n"
    ".balign 64\n"
    ".globl worker_entry_0\n"
    "worker_entry_0:\n"
    "  pushq %rdi\n"
    "  movl $0, %esi\n"
    "  call c_worker\n"
    "  popq %rdi\n"
    "  cmpl $0, g_ctl+0x90(%rip)\n"
    "  jne 90f\n"
    "  pushq %rbp\n"
    "  movq %rsp, %rbp\n"
    "  movl 0x28(%rdi), %eax\n"
    "  popq %rbp\n"
    "  ret\n"
    "90:\n"
    "  movl g_ctl+0xA0(%rip), %eax\n"
    "  ret\n"

    ".balign 64\n"
    ".globl worker_entry_1\n"
    "worker_entry_1:\n"
    "  pushq %rdi\n"
    "  movl $1, %esi\n"
    "  call c_worker\n"
    "  popq %rdi\n"
    "  cmpl $0, g_ctl+0x94(%rip)\n"
    "  jne 91f\n"
    "  pushq %rbp\n"
    "  movq %rsp, %rbp\n"
    "  movl 0x2c(%rdi), %eax\n"
    "  popq %rbp\n"
    "  ret\n"
    "91:\n"
    "  movl g_ctl+0xA4(%rip), %eax\n"
    "  ret\n"

    ".balign 64\n"
    ".globl worker_entry_2\n"
    "worker_entry_2:\n"
    "  pushq %rdi\n"
    "  movl $2, %esi\n"
    "  call c_worker\n"
    "  popq %rdi\n"
    "  cmpl $0, g_ctl+0x98(%rip)\n"
    "  jne 92f\n"
    "  pushq %rbp\n"
    "  movq %rsp, %rbp\n"
    "  movl 0x30(%rdi), %eax\n"
    "  popq %rbp\n"
    "  ret\n"
    "92:\n"
    "  movl g_ctl+0xA8(%rip), %eax\n"
    "  ret\n"

    /* reader roots: always passthrough (fake_flags never set for ids>=3) */
    ".balign 64\n"
    ".globl worker_entry_3\n"
    "worker_entry_3:\n" /* TrackerData.get_TitleRecord -> [rdi+0x18] */
    "  pushq %rdi\n"
    "  movl $3, %esi\n"
    "  call c_worker\n"
    "  popq %rdi\n"
    "  pushq %rbp\n"
    "  movq %rsp, %rbp\n"
    "  movq 0x18(%rdi), %rax\n"
    "  popq %rbp\n"
    "  ret\n"

    ".balign 64\n"
    ".globl worker_entry_4\n"
    "worker_entry_4:\n" /* TrackerData.get_TrophyIds -> [rdi+0x20] */
    "  pushq %rdi\n"
    "  movl $4, %esi\n"
    "  call c_worker\n"
    "  popq %rdi\n"
    "  pushq %rbp\n"
    "  movq %rsp, %rbp\n"
    "  movq 0x20(%rdi), %rax\n"
    "  popq %rbp\n"
    "  ret\n"

    ".balign 64\n"
    ".globl worker_entry_5\n"
    "worker_entry_5:\n" /* TrophyRecord.get_TrophyId -> [rdi+0x28] */
    "  pushq %rdi\n"
    "  movl $5, %esi\n"
    "  call c_worker\n"
    "  popq %rdi\n"
    "  pushq %rbp\n"
    "  movq %rsp, %rbp\n"
    "  movl 0x28(%rdi), %eax\n"
    "  popq %rbp\n"
    "  ret\n"

    /* slot 6: TrophyWebApi_Execute passthrough trampoline.  Saves the live
     * args (rdi/rsi/rdx) plus rax/rcx around c_worker, re-emits the original
     * 8-byte prologue and jmps through self[6] (= g_ctl+0x110), which the
     * payload prefills with the resume address rva+8 (0x423A8).  Entered
     * via E9, so rsp = 8 (mod 16) here; 5 pushes realign the call. */
    ".balign 64\n"
    ".globl worker_entry_6\n"
    "worker_entry_6:\n"
    "  pushq %rax\n"
    "  pushq %rcx\n"
    "  pushq %rdi\n"
    "  pushq %rsi\n"
    "  pushq %rdx\n"
    "  movl $6, %esi\n"
    "  call c_worker\n" /* c_worker(self=rdi, id=esi) */
    "  popq %rdx\n"
    "  popq %rsi\n"
    "  popq %rdi\n"
    "  popq %rcx\n"
    "  popq %rax\n"
    /* ---- re-emitted original prologue (byte-exact) ----
     * push rbp; mov rbp,rsp (48 8b ec - NOT 89 e5); sub rsp,0x70 */
    "  .byte 0x55, 0x48, 0x8b, 0xec\n"
    "  .byte 0x48, 0x83, 0xec, 0x70\n"
    "  movq g_ctl+0x110(%rip), %rax\n" /* ctl.self[HK_WEB_EXEC] */
    "  jmpq *%rax\n"

    /* restore the compiler's assumed section and mark the stack as
     * non-executable so the link does not warn about a missing note. */
    ".section .text\n"
    ".section .note.GNU-stack,\"\",@progbits\n"
);

/* ------------------------------------------------------------------ */
/* Thread mode (OnionHEN scheme)                                        */
/* The payload attaches with ptrace, mmaps a fresh RWX buffer in the    */
/* host, copies this blob there and spawns worker_thread_main as a real */
/* thread via a pthread_create stager.  The thread attaches to mono on  */
/* a live runtime and then polls CTL_THR_CMD - no E9 hooks, no tick     */
/* stubs, no .text patches anywhere.                                    */

typedef void *(*fn_rootdom_t)(void);
typedef void *(*fn_attach_t)(void *dom);
typedef void *(*fn_asmopen_t)(void *dom, const char *path);
typedef void *(*fn_asm_image_t)(void *assembly);
typedef const char *(*fn_img_name_t)(void *img);
typedef void *(*fn_cls_from_name_t)(void *img, const char *ns,
                                    const char *name);
typedef void *(*fn_cls_vtable_t)(void *dom, void *klass);
typedef void *(*fn_vt_static_t)(void *vt);
typedef int (*fn_usleep_t)(unsigned usec);

/* reader v1: prove the in-process mono API works and enumerate what is
 * reachable without any struct-layout knowledge:
 *   - root domain from THIS thread
 *   - open the TrophyAccessor assembly by path, log the image name
 *   - probe the known record classes with candidate namespaces
 *   - for each hit: vtable + static field data pointer
 *   - cross-check the TA .bss statics (cacheBoxA/B) via map_ta mirror
 */
static void do_reader_v1(void) {
  struct worker_ctl *C = &g_ctl;
  fn_rootdom_t f_root = (fn_rootdom_t)C->fntab[MF_GET_ROOT_DOMAIN];
  fn_asmopen_t f_open = (fn_asmopen_t)C->fntab[MF_DOMAIN_ASSEMBLY_OPEN];
  fn_asm_image_t f_img = (fn_asm_image_t)C->fntab[MF_ASSEMBLY_GET_IMAGE];
  fn_img_name_t f_name = (fn_img_name_t)C->fntab[MF_IMAGE_GET_NAME];
  fn_cls_from_name_t f_cls = (fn_cls_from_name_t)C->fntab[MF_CLASS_FROM_NAME];
  fn_cls_vtable_t f_vt = (fn_cls_vtable_t)C->fntab[MF_CLASS_VTABLE];
  fn_vt_static_t f_sd = (fn_vt_static_t)C->fntab[MF_VTABLE_GET_STATIC_FIELD_DATA];

  wputs("R1 begin\n");
  if (!f_root || !f_open || !f_img || !f_name || !f_cls) {
    wputs("R1 fntab missing\n");
    return;
  }

  void *dom = f_root();
  wputs("R1 dom=0x");
  wput_hex((uint64_t)dom, 12);
  wputs("\n");
  if (!dom)
    return;

  /* NB: 2D char arrays, NOT arrays of pointers - a flat binary is loaded
   * at an arbitrary base, so link-time-relocated pointer values would be
   * garbage.  Only rip-relative code references are base-safe. */
  static const char paths[2][64] = {
      "/system_ex/common_ex/lib/Sce.Vsh.Np.TrophyAccessor.dll",
      "Sce.Vsh.Np.TrophyAccessor",
  };
  void *img = 0;
  for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]) && !img; i++) {
    void *a = f_open(dom, paths[i]);
    wputs("R1 open[");
    wput_dec((int32_t)i);
    wputs("]=0x");
    wput_hex((uint64_t)a, 12);
    if (a) {
      img = f_img(a);
      wputs(" img=0x");
      wput_hex((uint64_t)img, 12);
      const char *n = img ? f_name(img) : 0;
      wputs(" name=");
      wputs(n ? n : "?");
    }
    wputs("\n");
  }
  if (!img) {
    wputs("R1 no image\n");
    return;
  }

  static const char nss[3][32] = {"", "Sce.Vsh.Np.TrophyAccessor",
                                  "Sce.Np.Trophy"};
  static const char cls[4][16] = {"UserRecord", "TrackerData", "TrophyRecord",
                                  "TitleRecord"};
  unsigned found = 0;
  for (unsigned c = 0; c < sizeof(cls) / sizeof(cls[0]); c++) {
    for (unsigned nsi = 0; nsi < sizeof(nss) / sizeof(nss[0]); nsi++) {
      void *k = f_cls(img, nss[nsi], cls[c]);
      if (!k)
        continue;
      found++;
      wputs("R1 cls ");
      wputs(nss[nsi][0] ? nss[nsi] : "(root)");
      wputs(".");
      wputs(cls[c]);
      wputs("=0x");
      wput_hex((uint64_t)k, 12);
      if (f_vt && f_sd) {
        void *vt = f_vt(dom, k);
        void *sd = vt ? f_sd(vt) : 0;
        wputs(" sd=0x");
        wput_hex((uint64_t)sd, 12);
      }
      wputs("\n");
      break;
    }
  }
  if (!found)
    wputs("R1 no classes found\n");

  /* plain in-process loads: the TA .bss statics the outside payload used
   * to read cross-process; correlate with the mono-API view above */
  if (C->map_ta) {
    uint64_t a = *(uint64_t *)((char *)C->map_ta + 0x103F98ULL);
    uint64_t b = *(uint64_t *)((char *)C->map_ta + 0x103FA0ULL);
    wputs("R1 ta cacheA=0x");
    wput_hex(a, 12);
    wputs(" cacheB=0x");
    wput_hex(b, 12);
    wputs("\n");
  }
  wputs("R1 end\n");
}

/* Thread entry, fixed offset blob+0x200 (worker.ld .thrent, ASSERTed).
 * pthread_create convention: arg in rdi, ignored - the ctl block is
 * reached RIP-relative like everywhere else in the blob. */
__attribute__((section(".thrent"), noinline, used))
void *worker_thread_main(void *arg) {
  (void)arg;
  struct worker_ctl *C = &g_ctl;
  fn_rootdom_t f_root = (fn_rootdom_t)C->fntab[MF_GET_ROOT_DOMAIN];
  fn_attach_t f_att = (fn_attach_t)C->fntab[MF_THREAD_ATTACH];
  fn_usleep_t f_us = (fn_usleep_t)C->fntab[MF_USLEEP];

  wputs("W thr start mono=0x");
  wput_hex((uint64_t)C->map_mono, 12);
  wputs(" ta=0x");
  wput_hex((uint64_t)C->map_ta, 12);
  wputs("\n");

  if (f_root && f_att) {
    void *dom = f_root();
    wputs("W thr root=0x");
    wput_hex((uint64_t)dom, 12);
    wputs("\n");
    if (dom) {
      void *t = f_att(dom);
      wputs("W thr attach=0x");
      wput_hex((uint64_t)t, 12);
      wputs("\n");
    }
  } else {
    wputs("W thr fntab missing (root/attach)\n");
  }

  for (;;) {
    uint32_t cmd = C->thr_cmd;
    if (cmd != C->thr_done) {
      C->thr_done = cmd; /* echo first: a crash mid-command is visible */
      if (cmd == THR_CMD_READER)
        do_reader_v1();
      else if (cmd == THR_CMD_EXIT) {
        wputs("W thr exit\n");
        return 0;
      }
    }
    if (f_us)
      f_us(200000); /* 200ms poll; the payload refuses to inject without */
    else {          /* usleep, so this busy loop is a degenerate case   */
      volatile unsigned s = 0;
      for (unsigned i = 0; i < 1000000u; i++)
        s += i;
    }
  }
}

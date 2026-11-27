/*
 * worker_ctl.h - control block shared by the trophy_mono payload (outside)
 * and the in-process mono worker blob (mono_worker.c).
 *
 * The control block lives INSIDE the worker blob image, in a dedicated
 * section placed at a FIXED blob offset (CTL_BLOB_OFF, linker script
 * worker.ld).  The outside payload copyin's function pointers / flags /
 * fake values into it; the worker reads them on every getter call.
 * Logging: append-only buffer inside the same struct; the outside
 * tail-reads it through the PTE-validated dmap walk (ctl.log_pos tracks
 * the write cursor; the mdbg read memop is banned on the foreign path
 * entirely).
 *
 * Layout is covered by fixed offset macros so both sides agree without
 * relying on struct packing.
 */

#ifndef WORKER_CTL_H
#define WORKER_CTL_H

/* ---- blob layout constants (must match worker.ld) ------------------ */
#define BLOB_ENTRY_SLOT   0x40UL   /* per-entry asm stub slot size       */
#define CTL_BLOB_OFF      0x3000UL /* .ctl section offset inside blob
                                     * (was 0x2000 - the reader's
                                     * rodata outgrew the old gap)       */
#define BLOB_MAX_SIZE     0x6000UL /* install sanity cap                 */

#define WORKER_MAGIC      0x31344B524F4D5457ULL /* "TWMORK41" LE-ish     */
#define WORKER_VERSION    4 /* thread entry (.thrent), reader v1,
                           * MF_USLEEP slot 15, thr_cmd thr_cmd_done,
                           * map_ta/map_mono mirrors */

/* thread entry offset inside the blob (worker.ld .thrent @0x200); the
 * payload passes it to pthread_create via the ptrace stager */
#define THREAD_ENTRY_OFF  0x200UL

/* legacy layout ctl offset (still used only to DETECT a resident blob
 * in the TA padding - it sat at blob+0x2000)         */
#define LEGACY_CTL_BLOB_OFF 0x2000UL

/* worker thread commands (CTL_THR_CMD -> worker copies to CTL_THR_DONE) */
enum thr_cmds {
    THR_CMD_NONE = 0,
    THR_CMD_READER = 1, /* mono-API reader v1 (assembly/class/statics) */
    THR_CMD_EXIT = 2,   /* worker thread returns (no unmap: blob stays) */
};

/* ---- mono function table (resolved outside via kernel_dynlib_dlsym)  */
enum mono_fn_idx {
    MF_GET_ROOT_DOMAIN = 0,
    MF_DOMAIN_GET,
    MF_DOMAIN_ASSEMBLY_OPEN,
    MF_ASSEMBLY_GET_IMAGE,
    MF_IMAGE_GET_NAME,
    MF_CLASS_FROM_NAME,
    MF_OBJECT_GET_CLASS,
    MF_CLASS_GET_NAME,
    MF_CLASS_GET_NAMESPACE,
    MF_CLASS_VTABLE,
    MF_VTABLE_GET_STATIC_FIELD_DATA,
    MF_CLASS_GET_FIELD_FROM_NAME,
    MF_RUNTIME_INVOKE,
    MF_THREAD_ATTACH,
    MF_WALK_HEAP, /* slot 14: mono_gc_walk_heap      */
    MF_USLEEP,    /* slot 15: usleep from libkernel (thread poll loop)     */
    MF_COUNT
};

/* ---- hook ids (order matches main payload hook table) --------------- */
enum hook_ids {
    HK_UR_LEVEL = 0,      /* UserRecord.get_Level        (fake target) */
    HK_UR_PROGRESS,       /* UserRecord.get_Progress     (fake target) */
    HK_UR_TIER,           /* UserRecord.get_Tier         (fake target) */
    HK_TRK_TITLE_RECORD,  /* TrackerData.get_TitleRecord (reader root) */
    HK_TRK_TROPHY_IDS,    /* TrackerData.get_TrophyIds   (reader root) */
    HK_TYR_TROPHY_ID,     /* TrophyRecord.get_TrophyId   (reader root) */
    HK_WEB_EXEC,          /* TrophyWebApiExecute passthrough trampoline:
                           * the real UI data path (getters are dead code);
                           * self[HK_WEB_EXEC] is PREFILLED by the payload
                           * with the resume address (rva+orig_len), so the
                           * c_worker "if (!self[id])" guard must not
                           * overwrite it with the object pointer */
    HK_COUNT
};
/* array sizing inside ctl: room for HK_COUNT plus one spare slot */
#define HK_MAX 8
#define FAKE_HOOK_MAX 3 /* only the three UserRecord getters support fake */

/* slot 7 = "tick" trampoline on a hot mono runtime function (the stub is
 * synthesized by the payload at runtime, see install_tick_locked).  It is
 * the in-process execution channel used while the TrophyAccessor hooks
 * stay silent; c_worker(id=HK_TICK) only counts calls. */
#define HK_TICK 7

/* ---- control block offsets ----------------------------------------- */
#define CTL_MAGIC       0x00UL /* u64                                  */
#define CTL_VERSION     0x08UL /* u32                                  */
#define CTL_FN_COUNT    0x0CUL /* u32                                  */
#define CTL_FNTAB       0x10UL /* u64[MF_COUNT]; slot 14 = walk_heap,
                                * slot 15 spare                       */
#define CTL_FAKE_FLAGS  0x90UL /* u32[FAKE_HOOK_MAX]  1=fake active    */
#define CTL_FAKE_VALS   0xA0UL /* i32[FAKE_HOOK_MAX]                  */
#define CTL_COUNTERS    0xB0UL /* u32[HK_MAX]                          */
#define CTL_FIRST_MASK  0xD0UL /* u32 bitmask of first-seen hooks      */
#define CTL_DUMP_CMD    0xD4UL /* u32 outside bumps -> worker performs */
#define CTL_DUMP_DONE   0xD8UL /* u32 last performed                   */
#define CTL_PERSIST     0xDCUL /* u32 1 = worker stores fake into obj  */
#define CTL_SELF        0xE0UL /* u64[HK_MAX] first this-pointer;
                                * self[HK_WEB_EXEC] = trampoline resume */
#define CTL_LOG_POS     0x120UL /* u64 ring index (wraps, gen++ on wrap)*/
#define CTL_LOG_GEN     0x128UL /* u32 wrap generation                  */
#define CTL_LOG_LEN     0x12CUL /* u32 = WORKER_LOG_LEN                */
#define CTL_LOG_BUF     0x130UL /* char[WORKER_LOG_LEN]                */

/* thread-mode fields: live AFTER the log buffer, inside the .ctl
 * section (0x2000), so the blob footprint grows only by these bytes */
#define CTL_THR_CMD     0x1940UL /* u32 outside -> worker thread         */
#define CTL_THR_DONE    0x1944UL /* u32 worker echo                      */
#define CTL_FLAGS2      0x1948UL /* u32 bit0: mono-fake enable (future)  */
#define CTL_MAPTA       0x1950UL /* u64 host mapbase(TrophyAccessor)     */
#define CTL_MAPMONO     0x1958UL /* u64 host mapbase(libmonosgen)        */

#define WORKER_LOG_LEN  0x1800UL

#define CTL_SIZE        0x2000UL /* keep .ctl section this big          */

/* Blob footprint inside the target: everything from blob base up to the
 * end of the thread-mode ctl fields (log ring + thread command words).
 * 0x3000 + 0x1958 + 8 = 0x4960 (the old "0x3960" comment predates the
 * ctl move to 0x3000). */
#define BLOB_FOOTPRINT  (CTL_BLOB_OFF + CTL_MAPMONO + 8) /* 0x4960 */

#endif /* WORKER_CTL_H */

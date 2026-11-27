/*
 * fake_offsets.h - Sce.Vsh.Np.TrophyAccessor.dll.sprx (FW 11.20)
 * Module-relative offsets for the B2 getter-stub patch.
 *
 * Source of truth: fake_sync_notes.md, "Дополнение (финал)".
 * All RVAs verified offline against the runtime dump (mapbase = 0x83655c000,
 * code-table @va 0x88a6b5000, 2028 in-module slots; verify_getters.py).
 *
 * UserRecord = zone 0x16E00..0x16F5B. Proof (structural, not by MethodDef id):
 *   exactly 7 dword get/set pairs (+0x18..+0x30)  <-> 7 int32 properties,
 *   exactly 1 ref pair (+0x10)                    <-> AccountId (string),
 *   SIMD sum of the first 4 dwords @0x16E00       <-> NumUnlockedTrophies,
 *   empty function @0x16F20                       <-> .ctor(0 args),
 *   zero byte-pairs                               <-> no bool fields.
 *
 * Getter body bytes (dword): 55 48 89 e5 8b 47 XX 5d c3   (9 bytes)
 * Setter body bytes (dword): 55 48 89 e5 89 77 XX 5d c3   (9 bytes)
 * cc padding follows every body (>=3 bytes) - a 5-byte E9 patch fits.
 *
 */

#ifndef FAKE_OFFSETS_H
#define FAKE_OFFSETS_H

/* ---- .text RVAs: UserRecord getters/setters ------------------------ */

#define RVA_USER_GET_NUMUNLOCKED 0x16E00UL /* SIMD sum +0x18+0x1c+0x20+0x24 */

#define RVA_USER_GET_PT          0x16E40UL
#define RVA_USER_SET_PT          0x16E50UL
#define RVA_USER_GET_GD          0x16E60UL
#define RVA_USER_SET_GD          0x16E70UL
#define RVA_USER_GET_SV          0x16E80UL
#define RVA_USER_SET_SV          0x16E90UL
#define RVA_USER_GET_BR          0x16EA0UL
#define RVA_USER_SET_BR          0x16EB0UL

/* The three targets of the fake */
#define RVA_USER_GET_LEVEL       0x16EC0UL /* mov eax,[rdi+0x28] */
#define RVA_USER_SET_LEVEL       0x16ED0UL
#define RVA_USER_GET_PROGRESS    0x16EE0UL /* mov eax,[rdi+0x2c] */
#define RVA_USER_SET_PROGRESS    0x16EF0UL
#define RVA_USER_GET_TIER        0x16F00UL /* mov eax,[rdi+0x30] */
#define RVA_USER_SET_TIER        0x16F10UL

#define RVA_USER_CTOR            0x16F20UL /* empty (55 48 89 e5 5d c3) */
#define RVA_USER_GET_ACCOUNTID   0x16DD0UL /* mov rax,[rdi+0x10]        */
#define RVA_USER_SET_ACCOUNTID   0x16DE0UL /* write-barrier store       */

/* ---- merge-fix: level fix INSIDE GetUserRecordLocalQuery.Execute ---- */
/* R18: Execute (0x346C0) merges ONLY the four counters of the T1+T2
 * sub-records into a FRESHLY ALLOCATED UserRecord; Level/Progress/Tier
 * stay 0 forever -> the trophy UI hides the level on local accounts.  */
#define RVA_UR_LOCALQ_EXECUTE    0x346C0UL /* UR_LocalQuery_MergeT1T2 */
#define RVA_UR_LOCALQ_CTOR       0x345F0UL /* stores m_query1/+0x10, m_query2/+0x18 */
#define RVA_UR_KLASS_SLOT        0x1038E8UL /* .data: UserRecord MethodTable* (read: klass_ur = *(mapbase+slot)) */
#define RVA_UR_RESULT_BOX_KLASS  0x103900UL /* .data: SingleResult<UserRecord> box klass */
/* Fix (no getter patching): redirect the LAST counter store of the T2
 * pass through a 37-byte cave that also copies +0x28..+0x30 from the
 * T2 sub-record (r15) into the merged one (r12):
 *   seam @0x34873 (mov [r12+24h],eax, 5 bytes) -> E9 cave
 *   cave: displaced store; mov eax,[r15+28h]; mov [r12+28h],eax;
 *         mov ecx,[r15+2Ch]; mov [r12+2Ch],ecx;
 *         mov eax,[r15+30h]; mov [r12+30h],eax; jmp 0x34878
 * r15 = T2 record only on the success path; the bool-check jz (0x347E4)
 * enters at 0x34878 and bypasses the seam, so a failed query never
 * copies garbage.  Cave CODE lives in the RX tail of the .text mapping
 * (Rebuild-proof X verdict: executable bytes must sit in
 * already-executable mappings - the vm_map entry prot R|X survives
 * mapping rebuilds, while the arm-time kernel_mprotect X on an RW
 * padding page lives ONLY in the leaf PTE and is lost on every rebuild;
 * the first fetch then faults at cave+0 = both SceShellUI SIGSEGVs).
 * The fake DATA block stays on the RW page (entry prot R|W survives
 * rebuilds by itself); the cave reads it rip-relative (disp32 holds).
 * Value source: the cached T2 UserRecord fields - faked by the
 * cache ticker (slots 0..2).  */
/* the RX-tail cave/stub offsets below are LIVE again (the in-image
 * architecture, every hosting page wired at arm time).  Kept as adopt
 * targets all the same: an older engine build leaves live seams/slots
 * pointed at them and the installers heal/re-point everything at the
 * RX tail. */
#define RVA_UR_LOCALQ_LASTSTORE  0x34873UL /* mov [r12+0x24],eax (5B seam) */
#define RVA_UR_LOCALQ_MERGE_END  0x34878UL /* box alloc = cave return addr */
#define MF_CAVE_CODE_OFF         0x75E00UL /* RX-tail merge cave (live)   */
/* RETIRED RW-page cave address (pre-rework payloads): kept ONLY so
 * mf_install can adopt a seam left by an older engine run on a live
 * host (payload updated without a ShellUI restart). */
#define MERGE_CAVE_OFF           0xFFC00UL
/* 5 displaced + 3x19 (lvl/prog/tier: load-fake/test/jne/copy/store)
 * + 4x19 (counts: SAME shape - runtime lesson: the "leave
 *   the T1+T2 sum" arm summed the T1 record's REF fields whenever the
 *   ticker had not zeroed a fresh T1 stub yet (cache-rebuild race):
 *   +0x18/+0x1c = NULL ref -> pt/gd = 0, +0x20/+0x24 = live string ref
 *   -> sv = ptr_lo, br = ptr_hi (= 8) - exactly the garbage the UI showed
 *   in every consumer.  The copy arm reads the LIVE T2 sub-record (r15,
 *   success-path only) so the merge result always carries T2's true
 *   counts and is immune to a dead or unzeroed T1.)
 * + 22 (accountId: push rax; mov rax,[rip+ptr]; cmp blk+28,0; je;
 *       mov [r12+10h],rax; pop rax) + 5 jmp back                      */
#define MERGE_CAVE_LEN           165
/* fake block the cave reads (rip-relative), payload-maintained:
 * int32 per slot, 0 = "off" (lvl/prog/tier -> copy T2's real field,
 * counts -> leave the T1+T2 sum untouched). Same page as the cave. */
#define MERGE_BLOCK_OFF          0xFF800UL
#define MERGE_BLOCK_LEN          32UL    /* 7 x int32 used, pad to 32  */
#define MF_BLK_LVL               0
#define MF_BLK_PROG              4
#define MF_BLK_TIER              8
#define MF_BLK_PT                12
#define MF_BLK_GD                16
#define MF_BLK_SV                20
#define MF_BLK_BR                24
/* slot 7: block pad dword, flag for the accountId store (0 = off).
 * Never touched by mf_set_fake (7 dwords) - owned by the acc plumbing. */
#define MF_BLK_ACC               28
/* slot 7 pointer slot (qword right past the block): the LIVE cache-key
 * MonoString* the cave stores into UserRecord.AccountId (+0x10).
 * Refreshed every tick while the slot-7 flag is up (variant B, R24 -
 * the R23 fake string built in the padding crashed SceShellUI on the
 * trophy-app open). */
#define MERGE_ACC_PTR_OFF        0xFF820UL
#define GETTER_V6_PATCH_LEN      14

/* ---- UserRecord field offsets (object layout, header 0x10) --------- */

#define UR_ACCOUNTID             0x10UL /* string ref                       */
#define UR_NUMUNLOCKED_PT        0x18UL /* int32 NumUnlockedPlatinum        */
#define UR_NUMUNLOCKED_GD        0x1CUL /* int32 NumUnlockedGold            */
#define UR_NUMUNLOCKED_SV        0x20UL /* int32 NumUnlockedSilver          */
#define UR_NUMUNLOCKED_BR        0x24UL /* int32 NumUnlockedBronze          */
#define UR_LEVEL                 0x28UL /* int32 TrophyLevel (1..999)       */
#define UR_PROGRESS              0x2CUL /* int32 progress percent           */
#define UR_TIER                  0x30UL /* int32 tier                       */
#define UR_SIZE                  0x38UL /* object size                      */

/* ---- Original getter bytes (verify-before-patch) ------------------- */
/* { 55 48 89 e5 8b 47 XX 5d c3 } */
#define GETTER_ORIG_LEN          9
#define GETTER_PATCH_LEN         5   /* E9 rel32                          */

/* ---- FIELD signature decode (ECMA-335 II.23.2.4) ------------------- */
/* Field sigs in metadata start with 0x06 = FIELD marker, the SECOND byte
 * is the ELEMENT_TYPE:
 *   06 02 = bool, 06 08 = I4 (int32), 06 09 = U4 (uint32),
 *   06 0b = U8 (uint64!), 06 0c = R4, 06 0e = string,
 *   06 11 <tok> = valuetype, 06 12 <tok> = class, 06 1d 08 = int[].
 * Code is truth: Progress (TrophyRecord) is U8 -> qword accessor, no barrier. */

/* ---- TrophyRecord zone 0x171E0..0x17315 (17 bodies = m#1076..1092) --- */

#define RVA_TROPHY_GET_TROPHYID  0x171E0UL /* dword +0x28 */
#define RVA_TROPHY_SET_TROPHYID  0x171F0UL
#define RVA_TROPHY_GET_UNLOCKED  0x17200UL /* byte  +0x2c */
#define RVA_TROPHY_SET_UNLOCKED  0x17210UL
#define RVA_TROPHY_GET_ISPROG    0x17220UL /* byte  +0x2d */
#define RVA_TROPHY_SET_ISPROG    0x17230UL
#define RVA_TROPHY_GET_PROGRESS  0x17240UL /* qword +0x30, U8, no barrier */
#define RVA_TROPHY_SET_PROGRESS  0x17250UL
#define RVA_TROPHY_GET_TIMEUNLOCKED  0x17260UL /* ref +0x10 */
#define RVA_TROPHY_SET_TIMEUNLOCKED  0x17270UL /* ref +0x10 + barrier */
#define RVA_TROPHY_GET_TIMELASTPROG  0x17290UL /* ref +0x18 */
#define RVA_TROPHY_SET_TIMELASTPROG  0x172A0UL
#define RVA_TROPHY_GET_RARITY    0x172C0UL /* enum dword +0x38 (TD195) */
#define RVA_TROPHY_SET_RARITY    0x172D0UL
#define RVA_TROPHY_GET_EARNEDRATE  0x172E0UL /* ref +0x20 */
#define RVA_TROPHY_SET_EARNEDRATE  0x172F0UL
#define RVA_TROPHY_CTOR          0x17310UL /* empty */

#define TYR_TIMESTR_UNLOCKED     0x10UL /* string ref                    */
#define TYR_TIMESTR_LASTPROG     0x18UL /* string ref                    */
#define TYR_EARNEDRATESTR        0x20UL /* string ref                    */
#define TYR_TROPHYID             0x28UL /* int32                         */
#define TYR_UNLOCKED             0x2CUL /* bool                          */
#define TYR_ISPROGRESSIVE        0x2DUL /* bool                          */
#define TYR_PROGRESS             0x30UL /* uint64 (U8), qword in memory  */
#define TYR_RARITY               0x38UL /* enum TD195: 0 Unknown, 1 UltraRare,
                                           2 VeryRare, 3 Rare, 4 Common   */
#define TYR_SIZE                 0x40UL

/* ---- TrackerData zone 0x17320..0x173E8 (9 bodies = m#1095..1103) ----- */

#define RVA_TRACKER_GET_TITLECONF   0x17320UL /* ref +0x10 (TD200)      */
#define RVA_TRACKER_SET_TITLECONF   0x17330UL
#define RVA_TRACKER_GET_TITLERECORD 0x17350UL /* ref +0x18 (TD207)      */
#define RVA_TRACKER_SET_TITLERECORD 0x17360UL
#define RVA_TRACKER_GET_TROPHYIDS   0x17380UL /* ref +0x20, int[]       */
#define RVA_TRACKER_SET_TROPHYIDS   0x17390UL
#define RVA_TRACKER_GET_UNLOCKEDIDS 0x173B0UL /* ref +0x28, int[]       */
#define RVA_TRACKER_SET_UNLOCKEDIDS 0x173C0UL
#define RVA_TRACKER_CTOR            0x173E0UL /* empty                  */

#define TRK_TITLECONF            0x10UL /* TitleConf*                    */
#define TRK_TITLERECORD          0x18UL /* TitleRecord*                  */
#define TRK_TROPHYIDS            0x20UL /* int[] (SZARRAY I4)            */
#define TRK_UNLOCKEDTROPHYIDS    0x28UL /* int[] (SZARRAY I4)            */
#define TRK_SIZE                 0x30UL

/* .NET object memory-reading recipe (all record classes):
 *   +0x00 klass/MethodTable pointer, +0x08 sync block / padding
 *   string ref  -> [klass][int32 len][UTF-16 chars @+0x14]
 *   int[] ref   -> [klass][int32 length][int32 elems... @+0x14]
 * Refs precede primitives; primitives keep declaration order (see notes). */

/* ---- Neighbour zones (context / future use, do not patch) ---------- */

/* TitleRecord @0x16F30: TitleId get/set 0x16F30/0x16F40 (ref +0x10),
 * SIMD sum @0x16F60 (+0x20..+0x2c), Pt/Gd/Sv/Br +0x20..+0x2c,
 * Progress +0x30, Hidden byte +0x34, TimeLastUpdateStr ref +0x18. */
#define RVA_TITLE_GET_TITLEID    0x16F30UL /* mov rax,[rdi+0x10]        */
#define RVA_TITLE_SET_TITLEID    0x16F40UL /* write-barrier store       */
#define RVA_TITLE_GET_NUMUNLOCKED 0x16F60UL /* SIMD +0x20+0x24+0x28+0x2c */
#define TR_TITLEID               0x10UL
#define TR_PT                    0x20UL
#define TR_GD                    0x24UL
#define TR_SV                    0x28UL
#define TR_BR                    0x2CUL
#define TR_PROGRESS              0x30UL
#define TR_HIDDEN                0x34UL
#define TR_TIMESTR               0x18UL

/* GroupRecord @0x170A0: GroupId int32 @+0x18 (sig 06 08 = FIELD+I4, dword
 * accessor confirms), SIMD sum @0x170C0 (+0x1c..+0x28),
 * Progress +0x2c, TimeLastUpdateStr ref+0x10. */
#define RVA_GROUP_GET_GROUPID    0x170A0UL /* dword +0x18 (int32)      */
#define RVA_GROUP_SET_GROUPID    0x170B0UL
#define RVA_GROUP_GET_NUMUNLOCKED 0x170C0UL /* SIMD +0x1c+0x20+0x24+0x28 */
#define GR_TIMESTR               0x10UL
#define GR_GROUPID               0x18UL /* int32                        */
#define GR_PT                    0x1CUL
#define GR_GD                    0x20UL
#define GR_SV                    0x24UL
#define GR_BR                    0x28UL
#define GR_PROGRESS              0x2CUL

/* Old anchor 0x16910 - NOT UserRecord (byte getters 8a 47 44; TrophyConf-like).
 * Kept here only so nobody re-hooks it by mistake. */
#define RVA_NOT_USERRECORD_ANCHOR 0x16910UL

/* TrophyWebApi_Execute @0x423A0 (0x29d3 bytes) - the LIVE UI data path.
 * Dispatches WebApi routes ("v1_users" @0x103F78, "trophySummary" @0x103F80,
 * call nidf_routekey_305bcc_tramp @0x423CD) and fills cacheBoxA/B.
 * Hooked as a PASSTHROUGH trampoline: stub re-emits the 8-byte prologue
 * {55 48 8b ec 48 83 ec 70} and jmps to rva+8 (0x423A8). */
#define RVA_WEBAPI_EXECUTE       0x423A0UL

/* ---- cave #2: single-tier UserRecord producer (sub_3ECD0) ---------- */
/* R27: the trophy app (NPXS40025) and the profile (NPXS40013) get their
 * JS userRecord from a FRESH UserRecord built by the single-tier query
 * Execute (0x3ECD0) - it fills ONLY the four counters (+0x18..+0x24)
 * straight from the native call; +0x10 (AccountId) and +0x28..+0x30
 * (Level/Progress/Tier) stay 0 and the JS marshaller maps them to null
 * ("-" in the UI).  The merged-record cave never sees this object, and
 * the ticker patches it only after the response is already serialized.
 * Seam (verified bytes): 0x3EFED mov [rax+24h],ecx (3B) + 0x3EFF0
 * mov r15,rax (3B) -> E9 into the same RW padding page; ret 0x3EFF3.
 * Cave (85B): both displaced stores, then the klass teach
 * (mov r10,[r15] ; mov [rip+RVA_UR_KLASS_SLOT],r10 - writes the record's
 * MethodTable* into the slot the SH stub's klass gate reads, so the gate
 * passes on the SAME GetOrCreate activation: the first record is born
 * fully fake), then fake lvl/prog/tier from the SAME MERGE_BLOCK_OFF
 * block (fake!=0 -> store, else leave 0) via r15 (rax is the record here
 * and mov eax zero-extends - rax is saved), then the slot-7 accountId
 * store of MERGE_ACC_PTR_OFF into [r15+10h], then jmp back.  One /set
 * drives both caves. */
#define RVA_UR1_SEAM             0x3EFEDUL /* mov [rax+24h],ecx (3B)   */
#define RVA_UR1_RET              0x3EFF3UL /* mov r15,rax done; next   */
#define UR1_CAVE_CODE_OFF        0x75EB0UL /* RX-tail single-tier
                                              * cave (live)                 */
#define UR1_CAVE_OFF             0xFFD00UL /* RETIRED RW-page cave: kept
                                              * only for legacy-seam adopt
                                              * (plus 0xFFCFF = the stale
                                              * off-by-one seam)         */
#define UR1_CAVE_LEN             85

/* ---- cave #3: RN GetUserRecord catch hijack ------------------------ */
/* ReactNative.Modules.Vsh.Trophy.dll.sprx (FW 11.20, imagebase 0: IDA
 * address == p_vaddr; runtime VA = mapbase + p_vaddr).  The async
 * GetUserRecord state machine (sub_2FAE0) completes as:
 *   get_Result -> r15 -> converter nidf_1ec9e51ddd060e2e (PLT 0x128578,
 *   resolved LIVE to the UserRecord marshal sub_750 @0x750) -> response
 *   event via invoker [vtable-0x68].  Its catch handler @0x2FDA9 logs
 *   'GetUserRecord error' and SWALLOWS the exception -> the JS promise
 *   rejects -> the Trophies app (NPXS40025) renders "-" (blocked-DTO).
 * Fix: 5-byte E9 at the seam reroutes into a 35-byte cave in the TA RW
 * PT_LOAD padding (same page as the merge cave, 0xFF828..0xFFC00
 * verified zero at runtime): load the ticker-published fake UserRecord
 * pointer (UR_RN_PTR_OFF, refreshed every tick), klass-check it, put it
 * in r15 and jmp into the SUCCESS path (0x2FD76: mov r14,r15) so sub_750
 * marshals the fake and the response event carries level/tier to JS.
 * The slot points at a STATIC fake UserRecord (UR_FAKE_OFF, payload-
 * owned module padding): sub_750 only READS the record's fields
 * (+0x10..+0x30, klass never dereferenced), so a static 0x38-byte
 * struct works forever - the ticker refreshes its fields every tick
 * and the GC can never free it (live heap pointers go stale within
 * seconds: the cache churns, records are freed and reused).
 * Empty slot / klass mismatch -> r15=0 -> sub_750(0) returns null
 * (verified null-check @0x771) -> null response, no crash.  Original
 * catch bytes (12): 48 89 45 c8 48 89 45 d8 48 8b 45 88.
 * Update: + activation counter (diag) and body sanity (sv/br
 * must both be <= 1e6): a dying record passes the klass check on its
 * stale header but carries freelist garbage in its body - the body
 * check neutralizes it to r15=0.  The displaced catch-entry stores
 * (mov [rbp-0x38/-0x28],rax) are NOT re-emitted: the success path
 * (0x2FD76..) and the common tail (0x2FDE9+) never read var_38/var_28
 * (verified in the disassembly). */
#define RN_RVA_CATCHPATCH        0x2FDA9UL /* catch: 2 stores + load (12B) */
#define RN_CATCH_LEN             12UL    /* orig bytes saved for restore  */
#define RN_RVA_SUCCESS           0x2FD76UL /* mov r14,r15 (success path)  */
#define UR_RN_PTR_OFF            0xFF840UL /* qword: pointer to the fake   */
#define RN_CAVE_OFF              0xFF900UL /* 64B cave (61 used), TA RW padding */
#define RN_CAVE_LEN              64
/* static fake UserRecord the RN cave marshals (same RW page as the
 * caves, verified zero at runtime).  Layout == the real object:
 * +0x00 klass (UserRecord MethodTable*, seeded at arm time),
 * +0x08 sync, +0x10 AccountId (NULL - matches real records),
 * +0x18..+0x24 counts, +0x28 Level, +0x2C Progress, +0x30 Tier.
 * Fields +0x18..+0x33 (28 bytes) are rewritten every tick by
 * rn_update_fake from the effective slot values / live T2 snapshot. */
#define UR_FAKE_OFF              0xFFA00UL
#define UR_FAKE_LEN              0x38UL

/* ---- cave #4: RN GetUserRecord SUCCESS splice ---------------------- */
/* Runtime fact: with the fake armed the Trophies app still
 * renders "0" - the catch handler @0x2FDA9 is NEVER reached, the native
 * GetUserRecord completes SUCCESSFULLY with a genuine level=0 record
 * (mf/mf2 patch a different TA producer; the ticker only rewrites live
 * objects after they were marshalled).  So the swap must happen on the
 * success path itself, right where the record is unwrapped:
 *   0x2FD60 mov r10,cs:[qword_1267C0]           (method-table const)
 *   0x2FD67 mov rdi,rbp ; add rdi,-0x20         (result wrapper)
 *   0x2FD6E call nidf_69b35d96b353181b (PLT 0x87D00) -> rax = UserRecord
 *   0x2FD73 mov r15,rax ; 0x2FD76 mov r14,r15   -> converter sub_750
 * Seam: the 5-byte CALL @0x2FD6E -> E9 into a 48-byte cave; the cave
 * calls the ORIGINAL PLT stub (args rdi/r10 are already set by the
 * displaced-free context), klass-checks the result and replaces it with
 * the static fake (UR_FAKE_OFF) before returning to 0x2FD73.  A null
 * unwrap result and a klass mismatch both pass through untouched.
 * Both hijacks coexist: catch (cave #3) covers the error path, splice
 * (cave #4) covers the success path. */
#define RN_RVA_SPLICE            0x2FD6EUL /* call nidf_69b35 (5B E8)     */
#define RN_SPLICE_LEN            5UL     /* orig call bytes for restore    */
#define RN_RVA_UNWRAP            0x87D00UL /* PLT stub of nidf_69b35       */
#define RN_RVA_SPLICE_RET        0x2FD73UL /* mov r15,rax                  */
/* sub_750 entry (the UserRecord->DTO converter itself): prologue is 14B
 * of pushes with NO rip-relative or rdi use - safe to displace whole;
 * the first rip-relative insn (cmp byte [rip+..],0) and the rdi capture
 * (mov r12,rdi @0x765) both live at 0x75E+ and execute at their real
 * address after the cave jumps back */
#define RN_RVA_CONVERTER         0x750UL
#define RN5_ORIG_LEN             14UL    /* displaced prologue bytes       */
#define RN2_CAVE_OFF             0xFF940UL /* 96B cave, TA RW padding      */
#define RN2_CAVE_LEN             96
/* runtime fact: the splice cave DID execute - the UI received
 * a resolved level=0 DTO, which can only come from sub_750 consuming the
 * unwrapped record - but the embedded klass check did not match, so the
 * swap never happened.  The cave therefore no longer swaps the object
 * (GC-unsafe anyway): it FIELD-COPIES the fake's 7 dwords over the real
 * record (the mf/mf2 trick, applied at the RN conversion point).  The
 * expected klass lives in a slot the payload can rewrite at runtime, and
 * the cave publishes what it actually sees for the ticker to adopt. */
#define RN2_DIAG_KLS_OFF         0xFF9A0UL /* klass the cave saw at [rax]  */
#define RN2_DIAG_OBJ_OFF         0xFF9A8UL /* the result object itself     */
#define RN2_EXP_OFF              0xFF9B0UL /* expected klass (payload-writable, 0 = inert) */
#define RN2_FAKEP_OFF            0xFF9B8UL /* fake UserRecord source       */
#define RN3_CNT_OFF              0xFF9C0UL /* cave #3 activation counter   */
#define RN2_DIAG_MIS_OFF         0xFF9C8UL /* last MISMATCHED klass seen at the splice
                                            * (the unwrap CAN hand back a non-UserRecord;
                                            * this records what it was) */
/* cave #5: converter guard.  sub_750 (the UserRecord->DTO marshal, RN
 * vaddr 0x750) is reachable from THREE paths: the spliced call site
 * (0x2FD88), the deliver callback sub_49E0 (@0x4a66) and the module's
 * own NID export table (@0x1027ea) - only the first one is covered by
 * the splice, the other two marshal RAW records, and sub_750 SUMS the
 * four counter dwords into a total (mov ebx,[r12+18h]; add [+1c/20/24]):
 * a fresh T1 stub whose +0x18..+0x24 still hold REF pointers therefore
 * yields total = ptr_lo + ptr_hi = ~2.4e9 - the "2 billion silver"
 * the UI showed with the RN caves armed.  The guard sits at the
 * converter ENTRY: klass-match -> copy the fake's 7 field dwords over
 * the record, klass mismatch -> publish the seen klass to RN5_MIS and
 * pass through.  Covers every caller and also neutralizes dying
 * klass-matched bodies that would pass any single call-site check.
 * The guard reads the SPLICE's policy slots (RN2_EXP_OFF expected
 * klass, RN2_FAKEP_OFF fake source) so one payload-side adoption
 * (rn2_tick) retargets both caves at once; 0 slots = inert passthrough. */
#define RN5_CAVE_OFF             0xFFA40UL /* TA RW padding, after the fake */
#define RN5_CAVE_LEN             96      /* 88 used                        */
#define RN5_CNT_OFF              0xFF9D0UL /* converter activations        */
#define RN5_MIS_OFF              0xFF9D8UL /* last non-UR klass at sub_750 */

/* ---- RETIRED slot-hook: PLT redirect at the cache-fill funnels ------ */
/* Дополнение 7 (IDB 13339): every managed call in
 * TrophyAccessor goes through a lazy-PLT NID stub
 *   mov eax,<ticket>; vmovq xmm8,rax; lea rax,[bss slot];
 *   vmovq xmm9,rax; jmp [slot]
 * and the .bss slots are RW, filled by the AOT image init with the real
 * method bodies (static IDB value 0xFFFF... = never at runtime; there
 * is NO in-module writer).  UserRecord creation funnels through ONE
 * slot from 8 call sites, TitleRecord through another from 8 call
 * sites, so redirecting the slot is a one-point hook per record type:
 * the stub calls the original body, klass-checks the result and
 * field-copies the effective fake image over the fresh record BEFORE
 * the caller (and the cache, which stores the same object) sees it.
 *
 * CRASH VERDICT + gate post-mortem: the first
 * slot-hook build pointed the slot at stub code in the zero-fill tail
 * past seg0 p_filesz (0x75CFE).  A dmap write does not dirty the leaf
 * PTE, the kernel dropped the "clean" file page under game memory
 * pressure and the re-fault read ZEROS - the first UserRecord fetch
 * executed `add [rax],al` (rax=0): SIGSEGV, IP = TA+0x75D00 exactly.
 *
 * FINAL VERDICT (crash #16 + hooks=0 bisect): the slot
 * redirect itself was the whole disease, in every generation - the
 * file-backed stub (zero-refault), the same-page stubs (#15 kill in
 * the TA unload window), the anon SH home (si_addr 0x810000400 =
 * SH_HOME_UR_OFF, the published pointer dereferenced/fetched while the
 * wire guarantee failed).  Publishing an engine VA into a .bss slot
 * that ANY reader may follow at ANY moment - including kernel-context
 * readers that cannot fault pages in - is unfixable by relocation:
 * every new stub home only moved the fault address.  The entry-detour
 * design removes the class: the slots keep the STOCK loader-written
 * body VAs forever, and the hook becomes an in-image entry detour
 * (jmp at the GetOrCreate body entry -> in-image pad stub: displaced
 * prologue, counter inc, jmp back) - the exact pattern of the
 * mf/mf2/NE seams, which have never produced a crash.  The wire
 * placebo (kstuff remote mlock returned success for pre-load ISA
 * guard ranges that could not exist yet) is recorded in
 * ti_fake_mono.c host_wire_locked.
 *
 * CRASH #17 (kl-1795617009) killed the RX-tail cave
 * too: si_addr = TA+0x75D0B = the inc opcode INSIDE the UR detour
 * cave, rip = libkernel_sys+0x2A7C with r10=0x515ca11 (KEKCALL) and
 * r11=0x203 (SYS_mlock) on a borrowed Thread Pool Worker running the
 * trophy query path.  The zero-fill RX tail is a COLD page (real code
 * ends at p_filesz 0x75CFE): its residency is guaranteed only by the
 * wire, and a kernel memop touching it (the wire's own mlock among
 * candidates) takes a proxied SIGSEGV under the worker's nonsleeping
 * lock.  Verdict: engine CODE must not live in cold pages at all -
 * same class as the slot publication, third generation. */
#define TA_SLOT_UR               0x104E98UL /* qword: UserRecord GetOrCreate body  */
#define TA_SLOT_TR               0x104F18UL /* qword: TitleRecord GetOrCreate body */
#define TA_THUNK_UR              0x6AD38UL  /* nidf_0x6c3b8ad4 stub (mov eax,0x86AB) */
#define TA_THUNK_TR              0x6AEF8UL  /* nidf_0x0a881bd7 stub (mov eax,0x86FB) */
#define TA_THUNK_SIG_UR          {0xB8, 0xAB, 0x86, 0x00, 0x00}
#define TA_THUNK_SIG_TR          {0xB8, 0xFB, 0x86, 0x00, 0x00}
#define TA_TEXT_LO               0x000D0UL  /* .text: plausible-body guard  */
#define TA_TEXT_HI               0x75C40UL
/* SH block: DATA stays in the free gap between the RN5 slots (ends
 * 0xFFAA0) and the retired caves (0xFFC00) on the RW page; the stub
 * CODE lives in the RX tail of the .text mapping.  History note: the
 * RW page lost its kernel_mprotect X on every mapping rebuild and the
 * first stub fetch faulted; the RX tail is the zero-fill region past
 * seg0 p_filesz = 0x75CFE, and a dmap write does NOT dirty the leaf
 * PTE - under memory pressure the page was dropped as a "clean" file
 * page and re-faulted as ZEROS (four ShellUI SIGSEGVs in one day:
 * tids 102166, 101580, 102140, 101300 - the last one 14 s after a
 * full re-arm
 * with the trophy app NEVER opened: the trigger is any first execution
 * through the dropped page, not the trophy app itself).  Verdicts
 * that killed the interim fixes: dirty-pinning the leaf PTE does not
 * survive the drop path (the page daemon consults vm_page state, not
 * leaf-PTE A|M), wd byte-restore cannot prevent the crash either
 * (drop + re-fault + first-execute fits inside one 100 ms wd tick,
 * and after a drop proc_read_dmap fails so the wd skips silently),
 * and the COW-arm/privacy schemes died with the cave-home crashes.
 * THE FIX is the wire: every hosting page is mlocked via the
 * kstuff remote syscall BEFORE the first byte is written and stays
 * wired for the host lifetime (the kstuff/ShadowMountPlus pattern).
 * The stubs reach the data block rip-relative (disp32, both
 * module-relative).  Block 0x60 @0xFFAA0. */
#define SH_BLK_OFF               0xFFAA0UL
#define SH_REAL_UR               0xFFBE0UL  /* 28B: legacy real-capture
                                                 * stash of the RETIRED
                                                 * slot wrapper; the
                                                 * engine ZEROES it at arm
                                                 * time and the cf walk
                                                 * still drains a cap==1
                                                 * leftover into real.json
                                                 * (birth drain) - offsets
                                                 * are load-bearing          */
#define SH_CAP_UR                0xFFBFCUL  /* u32: legacy capture flag,
                                                 * same role as above        */
/* PADDING DETOUR - the stub lives in the alignment NOPs DIRECTLY
 * in front of each GetOrCreate body, on the SAME hot page the body
 * executes on (the funnels run there on every record creation, so the
 * page is resident by definition; no wire needed, and mlock on a cold
 * page - the crash-#17 kill - is gone entirely).  Crash-safety by
 * construction: a clean drop refaults the page from the FILE, which
 * restores pad AND entry to stock in one page-granular step - a
 * consistent stock pair (the hook flaps until the wd re-arms), never
 * zeros.  Layout (12B, S = body-12; the pad is file-backed and
 * gate-checked live):
 *   S+0: 55              displaced push rbp (the body's first byte)
 *   S+1: FF 05 d32       inc dword [rip+d32] -> SH_CNT_* (rip base S+7)
 *   S+7: E9 01 00 00 00  jmp orig+1 - the instruction ENDS exactly at
 *                        the body, so rel32 is the constant +1
 * entry (2B @body): EB F2 = jmp short S (rel8 -14; next-insn body+2,
 *   target body+2-14 = body-12 = S for BOTH funnels - the 11.20 build
 *   gives each body >= 12B of identical NOP fill: 66 66 66 2e 0f 1f 84
 *   00 00 00 00 00, verified in the decrypted sprx @0x33034 and
 *   @0x33BC4).  Torn-fetch safe: the only displaced instruction is the
 *   1-byte push rbp, and a torn body[1] decodes benignly either way
 *   (48 8b ec = mov rbp,rsp; F2 8b ec = repne-prefixed mov rbp,rsp). */
#define SH_STUB_LEN              12UL    /* pad stub bytes                */
#define SH_ENTRY_LEN             2UL     /* entry patch bytes (EB F2)     */
/* RETIRED detour cave homes in the RX tail - kept as HEAL
 * anchors only: a live stale entry E9 points here (sh_try restores the
 * stock prologue from the cave and re-arms the pad stub), and a
 * an older slot generation can still point a SLOT at these wrappers
 * (healed to the stock body VA).  The mf/mf2 caves on the same page
 * stay LIVE (they were never part of a crash). */
#define TA_RX_CODE_PAGE          0x75000UL  /* report PTE probe page       */
#define SH_UR_CODE_OFF           0x75D00UL  /* RETIRED: legacy UR cave     */
#define SH_TR_CODE_OFF           0x75D80UL  /* RETIRED: legacy TR cave     */
/* RETIRED RW-page stub addresses (pre-rework payloads): kept ONLY
 * so sh_try_locked can HEAL a slot redirect left by an older engine
 * run on a live host (slot -> stock body again, never engine code). */
#define SH_UR_OFF                0xFFB00UL
#define SH_TR_OFF                0xFFB78UL
#define SH_EN_UR                 (SH_BLK_OFF + 0x00) /* u32: UR fake enable */
#define SH_EN_TR                 (SH_BLK_OFF + 0x04) /* u32: TR fake enable */
#define SH_KLS_TR                (SH_BLK_OFF + 0x08) /* u64: expected TitleRecord
                                                     * klass, 0 = inert    */
#define SH_ORIG_UR               (SH_BLK_OFF + 0x10) /* u64: saved slot value */
#define SH_ORIG_TR               (SH_BLK_OFF + 0x18) /* u64: saved slot value */
#define SH_CNT_UR                (SH_BLK_OFF + 0x20) /* u32: UR activations   */
#define SH_CNT_TR                (SH_BLK_OFF + 0x24) /* u32: TR activations   */
#define SH_FAKE_UR               (SH_BLK_OFF + 0x2C) /* 7 x i32, UR field order
                                                     * (+0x18..+0x30)      */
#define SH_FAKE_TR               (SH_BLK_OFF + 0x48) /* 5 x i32: pt gd sv br prog */
#define SH_HID_TR                (SH_BLK_OFF + 0x5C) /* u32: Hidden byte value    */

/* ---- CAVE HOME: retired, once revived (stub-only) ------------------- */
/* The per-host anon RWX mapping crashed the host three times running
 * (#9 NX-resident stubs, #10 clean-anon drop under the Target Manager's
 * mdbg op-17 read, #11 dirty-pin falsified - the pinned home STILL
 * dropped: fault addr 0x810000000 = the home base).  The wire rework
 * moved all engine code back into the target's own image (RX tail / RW
 * padding) and wires every hosting page with kstuff remote mlock
 * instead - the kstuff/ShadowMountPlus pattern.
 * A later step moved the SH stubs back OUT of the TA image (crash #15:
 * a file-backed stub VA goes stale in the TA unload window and kills a
 * borrowed host thread that dereferences the slot) - into the SH HOME
 * above, i.e. the SAME anon mapping idea REVISITED WITH THE WIRE: all
 * three cave-home-era crashes were pre-wire failure modes (no mlock,
 * no fault-under-raised-prot ordering), and the home is wired + RWX
 * before its first write now.  The mf/mf2/NE caves stay in-image.
 * The constants below survive ONLY so the installers can HEAL the
 * leftovers of a cave-home-era run still alive in the host: seams that
 * point into the hint region are restored to stock and re-armed
 * in-image, slots pointing there are re-pointed. */
#define CAVE_HOME_HINT 0x00000810000000ULL /* the VA a cave-home-era home
                                            * sat at (adopt/heal anchor)   */
#define CAVE_HOME_LEN  0x2000UL            /* two pages: page 0 = TA code,  */
                                           /* page 1 = NE tramp + body      */
#define CH_D_SH_UR   0x0000UL /* UserRecord stub (0x78 emitted, 0x80 slot) */
#define CH_D_SH_TR   0x0080UL /* TitleRecord stub (0x70 slot)              */
#define CH_D_MF      0x0100UL /* merge cave (165B -> 0x100..0x1A5)         */
#define CH_D_UR1     0x01C0UL /* single-tier cave (85B -> 0x1C0..0x215)    */
#define CH_D_NE_T    0x1000UL /* NE trampoline (36B); body kept at +0x40    */
#define CH_D_NE_BODY 0x1040UL /* so the baked lea disp 0x25 stays valid     */

#endif /* FAKE_OFFSETS_H */

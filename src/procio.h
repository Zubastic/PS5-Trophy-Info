/*
 * procio.h - cross-process memory IO for the trophy payloads.
 *
 * The Sony mdbg memop syscall (573) accepts READ memops under the
 * COREDUMP authid, but WRITE memops fail with EPERM on FW 11.20
 * (verified live: read self-test OK, write EPERM errno=1).
 *
 * Writes therefore go straight through the kernel direct map, the same
 * way as ps5-payload-sdk crt/kernel_procio.c does after its mdbg
 * attempt: walk the target's page tables (PML4 via vmspace->vm_pmap,
 * all reads with kernel_copyout), then kernel_copyin into
 * dmap_base + physical address.  kernel_copyin is the pipe/IPV6_PKTINFO
 * primitive and only needs kernel-space addresses, so user-space page
 * protections of the target do not matter.
 *
 * Requires the ps5 payload crt to have initialized
 * KERNEL_OFFSET_VMSPACE_VM_PMAP (done by __kernel_init).  The dmap base
 * is not taken from the crt (libkernel.a does not export
 * KERNEL_ADDRESS_DMAP_BASE) - proc_dmap_base() derives it at runtime
 * from our own pmap: pml4u - cr3.
 *
 * Crash verdict (SceShellUI "proxied exception", Thread Pool
 * Worker): the kernel executes a foreign mdbg memop by borrowing a
 * thread of the TARGET process (restricted mode, syscall whitelist
 * 0x1B0/0x259/0x27A in amd64_syscall).  A fault inside the proxied op
 * is delivered to that innocent host thread as SIGSEGV - one stale
 * pointer that reaches a read memop kills the host.  Foreign READS are
 * therefore PTE-validated dmap walks ONLY (proc_read): a not-present
 * page fails the read (rc=-1) instead of the host.  proc_getpaddr also
 * rejects zombie/stale kernel pointers (vmspace == 0 after the target
 * died) before touching any table.
 *
 * Verdict upgrade (23 captured crashes, ONE signature: rip
 * = libkernel_sys+0x2a7c, the syscall 0x259 stub tail, "copyin: Thread
 * Pool Worker has nonsleeping lock"): the borrow lottery kills even
 * WITHOUT a stale pointer.  A foreign read of a NOT-RESIDENT file page
 * needs a lazy page-in, which must SLEEP inside the borrowed context -
 * the kernel answers with the proxied SIGSEGV.  And every borrow is a
 * race with the target's own threads: hit one that holds a
 * nonsleeping lock and it dies.  The last mdbg read call sites
 * (host_sane's cross-check leg, the adopt blob probe, the ISA fault-in
 * in ti_fake_mono.c) are removed; the trophy sprx pages are
 * non-resident exactly until the user opens the trophies, which made
 * the ISA fault-in a near-certain kill on every trophy open (the
 * "constant crash").  mdbg reads remain ONLY for the self-test
 * on getpid().
 */

#ifndef PROCIO_H
#define PROCIO_H

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#include "sdk_lock.h"

/* be gentle with the redirected pipe buffer */
#define PROC_CHUNK 0x1000UL

/*
 * The installed libkernel.a does not export KERNEL_ADDRESS_DMAP_BASE,
 * so compute it ourselves with the same trick the page-table walk uses:
 * for our own process, vmspace->vm_pmap holds the dmap alias of the user
 * PML4 (+0x20) and the physical cr3 (+0x28); pml4u - cr3 == dmap base
 * (mirrors crt/kernel_procio.c, which subtracts the raw cr3 as well).
 */
static uint64_t
proc_dmap_base(void) {
  static uint64_t base;
  uint64_t proc, vmspace, pml4u, cr3;

  if (base)
    return base;
  if ((proc = (uint64_t)ti_sdk_get_proc(getpid())) == 0)
    return 0;
  if (ti_sdk_copyout((intptr_t)(proc + KERNEL_OFFSET_PROC_P_VMSPACE),
                     &vmspace, sizeof(vmspace)) != 0)
    return 0;
  if (ti_sdk_copyout((intptr_t)(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20),
                     &pml4u, sizeof(pml4u)) != 0)
    return 0;
  if (ti_sdk_copyout((intptr_t)(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28),
                     &cr3, sizeof(cr3)) != 0)
    return 0;
  base = pml4u - cr3;
  return base;
}

#define PROC_PG_FRAME 0xffffffffff000ULL
#define PROC_PG_V     0x01
#define PROC_PG_RW    0x02
#define PROC_PG_A     0x20 /* leaf-PTE Accessed  (bit 5) */
#define PROC_PG_M     0x40 /* leaf-PTE Modified/Dirty (bit 6) */
#define PROC_PG_PS    0x80
#define PROC_PG_NX    (1ULL << 63)

/* mirror of SDK kernel_is_heap_addr / jw_kptr_ok: rejects NULL,
 * misaligned and kernel .text/.rodata windows (hi16 0x0000/0xffff).
 * Guards every kernel pointer BEFORE it is dereferenced by a copyout -
 * a zombie proc has vmspace == 0 and a stale slot can hold anything. */
static int
proc_kptr_ok(uint64_t p) {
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

/*
 * Walk the 4-level page tables of pid and return the physical address
 * backing vaddr plus the remaining length within that page/big page.
 * When pte_out is non-NULL the LEAF PTE is stored there as well - the
 * caller can inspect present/RW/NX without a second walk.  (Live
 * verdict: the arm-time kernel_mprotect X bit lives ONLY in the leaf
 * PTE; when the kernel rebuilds the mapping under memory pressure
 * (page-out/page-in, superpage demote) the page comes back with the
 * vm_map_entry prot (R|W) and the first fetch of an installed cave
 * faults exactly at its E9 target - the wd_* watchdog probes this.)
 */
static int
proc_getpte(pid_t pid, uintptr_t vaddr, uint64_t *paddr, uint64_t *plen,
            uint64_t *pte_out) {
  uintptr_t proc = (uintptr_t)ti_sdk_get_proc(pid);
  uint64_t vmspace = 0, pml4u = 0, cr3 = 0, pte = 0;

  if (!proc)
    return -1;
  if (ti_sdk_copyout((intptr_t)(proc + KERNEL_OFFSET_PROC_P_VMSPACE),
                     &vmspace, sizeof(vmspace)) != 0)
    return -1;
  if (!proc_kptr_ok(vmspace))
    return -1; /* zombie/released vmspace (0) or a stale proc slot */
  if (ti_sdk_copyout((intptr_t)(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20),
                     &pml4u, sizeof(pml4u)) != 0)
    return -1;
  if (ti_sdk_copyout((intptr_t)(vmspace + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x28),
                     &cr3, sizeof(cr3)) != 0)
    return -1;
  if (!(pml4u & ~0xfffull) || (pml4u >> 48) != 0xffffull ||
      !(cr3 & ~0xfffull) || cr3 >= pml4u || cr3 >= 0x8000000000ull)
    return -1; /* pmap shape check: dmap alias above raw phys cr3 */

  /* pml4u - cr3 == dmap base: user-space alias minus physical address */
  pte = cr3;
  for (long bitpos = 39; bitpos >= 12; bitpos -= 9) {
    uint64_t table_offset = ((vaddr >> bitpos) & 0x1ffULL) * 8;
    pte &= PROC_PG_FRAME;
    if (ti_sdk_copyout((intptr_t)(pml4u - cr3 + table_offset + pte),
                       &pte, sizeof(pte)) != 0)
      return -1;
    if (!(pte & PROC_PG_V))
      return -1;
    if (!(pte & PROC_PG_FRAME) ||
        (pte & PROC_PG_FRAME) >= 0x8000000000ull)
      return -1; /* garbage frame: never deref it as the next table */
    if ((pte & PROC_PG_PS) || bitpos == 12) {
      if (pte_out)
        *pte_out = pte; /* the leaf: V/RW/PS/NX live here */
      *paddr = (pte & ((1ULL << 52) - (1ULL << bitpos))) |
               (vaddr & ((1ULL << bitpos) - 1));
      *plen = ((*paddr | ((1ULL << bitpos) - 1)) + 1) - *paddr;
      return 0;
    }
  }
  return -1;
}

/* thin wrapper: callers that do not care about the leaf PTE */
static int
proc_getpaddr(pid_t pid, uintptr_t vaddr, uint64_t *paddr, uint64_t *plen) {
  return proc_getpte(pid, vaddr, paddr, plen, NULL);
}

/*
 * KP guard (session verdict): every dmap access must land
 * inside the kernel dmap window and far from the device/MMIO apertures
 * (DRAM on the PS5 sits below them; phys >= 0x400000000 is already
 * apertures).  A present user PTE maps RAM, but a wrong frame or an
 * overflowed dmap address would touch unmapped kernel space - and the
 * kernel memops do NOT handle faults (KP).  The JWFAST page-walk keeps
 * its own identical checks (jw_readphys), this one protects the generic
 * proc_read_dmap/proc_write_dmap paths.
 */
static int
proc_paddr_safe(uint64_t dmap, uint64_t paddr) {
  if (paddr == 0 || paddr >= 0x8000000000ull)
    return 0;
  if (((dmap + paddr) >> 48) != 0xffffull)
    return 0;
  return 1;
}

/* ------------------------------------------------------------------ */
/* kstuff remote-syscall gateway (drakmor kstuff-lite contract - the   */
/* same two raw syscalls ShadowMountPlus issues in sm_kstuff.c).       */
/* Used for REMOTE MLOCK: every page that hosts engine code/data or    */
/* carries a seam is wired (mlocked) in the TARGET's address space     */
/* BEFORE any byte is written there, and stays wired for the host's    */
/* lifetime.  A wired page cannot be dropped by the page daemon, so it */
/* can never re-fault with stock bytes or zeros - the crash #9/#10/#11 */
/* kill-chain.  This replaces the dirty-pin (leaf A|M -                */
/* falsified by crash #11) and the COW-arm experiments.                */
#define KSTUFF_KEKCALL_CHECK          UINT64_C(0xffffffff00000027)
#define KSTUFF_KEKCALL_REMOTE_SYSCALL UINT64_C(0x500000027)
#ifndef SYS_mlock
#define SYS_mlock 203
#endif

/* readiness probe: kstuff answers its own KEKCALL_CHECK with rax = 0. */
static int
kstuff_probe(void) {
  uint64_t result;
  unsigned char is_error;
  register uint64_t r10 __asm__("r10") = 0;
  register uint64_t r8 __asm__("r8") = 0;
  register uint64_t r9 __asm__("r9") = 0;

  __asm__ __volatile__("syscall"
                       : "=a"(result), "=@ccc"(is_error), "+r"(r10),
                         "+r"(r8), "+r"(r9)
                       : "a"(KSTUFF_KEKCALL_CHECK), "D"(UINT64_C(0)),
                         "S"(UINT64_C(0)), "d"(UINT64_C(0))
                       : "rcx", "r11", "memory");
  return (!is_error && result == 0) ? 0 : -1;
}

/* SYS_mlock in ANOTHER process through kstuff's remote-syscall service.
 * Ranges are rounded to PS5 pages (0x4000).  Mirrors ShadowMountPlus
 * sm_kstuff_remote_mlock.  Returns 0 on success, -1 otherwise. */
static int
proc_remote_mlock(pid_t pid, uintptr_t address, size_t size) {
  const uintptr_t page_size = 0x4000u;
  uint64_t args[6];
  register uint64_t r10 __asm__("r10") = 0;
  register uint64_t r8 __asm__("r8") = 0;
  register uint64_t r9 __asm__("r9") = 0;
  uint64_t first_page, span, result;
  unsigned char is_error;

  if (pid <= 0 || size == 0 || size - 1 > UINTPTR_MAX - address)
    return -1;
  first_page = address & ~(page_size - 1);
  span = ((address + size - 1) & ~(page_size - 1)) - first_page + page_size;
  args[0] = first_page;
  args[1] = span;
  args[2] = 0;
  args[3] = 0;
  args[4] = 0;
  args[5] = 0;
  __asm__ __volatile__("syscall"
                       : "=a"(result), "=@ccc"(is_error), "+r"(r10),
                         "+r"(r8), "+r"(r9)
                       : "a"(KSTUFF_KEKCALL_REMOTE_SYSCALL),
                         "D"((uint64_t)(uint32_t)pid),
                         "S"((uint64_t)SYS_mlock), "d"((uint64_t)args)
                       : "rcx", "r11", "memory");
  return (!is_error && result == 0) ? 0 : -1;
}

/* read through the dmap (the ONLY foreign read channel anymore:
 * PTE-validated, refuses cleanly when a page is not resident - the mdbg
 * read memop is self-test-only, see the header comment) */
static int
proc_read_dmap(pid_t pid, uintptr_t addr, void *buf, size_t len) {
  uint8_t *dst = (uint8_t *)buf;
  uint64_t dmap = proc_dmap_base();
  size_t done = 0;

  if (dmap == 0)
    return -1;
  while (done < len) {
    uint64_t paddr, plen;
    size_t n = len - done;
    if (proc_getpaddr(pid, addr + done, &paddr, &plen) != 0)
      return -1;
    if ((uint64_t)n > plen)
      n = (size_t)plen;
    if (n > PROC_CHUNK)
      n = PROC_CHUNK;
    if (!proc_paddr_safe(dmap, paddr))
      return -1;
    if (ti_sdk_copyout((intptr_t)(dmap + paddr),
                       dst + done, n) != 0)
      return -1;
    done += n;
  }
  return 0;
}

/* write into a foreign process through the dmap */
static int
proc_write_dmap(pid_t pid, uintptr_t addr, const void *buf, size_t len) {
  const uint8_t *src = (const uint8_t *)buf;
  uint64_t dmap = proc_dmap_base();
  size_t done = 0;

  if (dmap == 0)
    return -1;
  while (done < len) {
    uint64_t paddr, plen;
    size_t n = len - done;
    if (proc_getpaddr(pid, addr + done, &paddr, &plen) != 0)
      return -1;
    if ((uint64_t)n > plen)
      n = (size_t)plen;
    if (n > PROC_CHUNK)
      n = PROC_CHUNK;
    if (!proc_paddr_safe(dmap, paddr))
      return -1;
    if (ti_sdk_copyin(src + done,
                      (intptr_t)(dmap + paddr), n) != 0)
      return -1;
    done += n;
  }
  return 0;
}

/* chunked read.  NO mdbg on the foreign path anymore - the
 * kernel proxies foreign read memops into a thread of the target
 * process, and a stale pointer (GC moved the object, module unloaded,
 * zombie host) faults there and kills the innocent thread.  The
 * PTE-validated dmap walk fails cleanly (rc=-1) for the same cases.
 * Even resident-page foreign reads are a borrow lottery
 * (the target thread can hold a nonsleeping lock at hijack time), and
 * a not-resident page needs a SLEEP inside the borrowed context -
 * both answer with the proxied SIGSEGV.  mdbg reads remain ONLY for
 * the getpid() self-test below. */
static int
proc_read(pid_t pid, uintptr_t addr, void *buf, size_t len) {
  return proc_read_dmap(pid, addr, buf, len);
}

/* mdbg-only read.  SELF-TEST ONLY (getpid): on a foreign pid the memop
 * is proxied into a thread of the TARGET process - a faulting page or
 * a bad borrow moment kills that innocent thread (the
 * proxied-exception verdict).  Never call this with a foreign pid. */
__attribute__((unused)) static int
proc_read_mdbg(pid_t pid, uintptr_t addr, void *buf, size_t len) {
  uint8_t *dst = (uint8_t *)buf;
  size_t done = 0;

  while (done < len) {
    size_t n = len - done;
    if (n > PROC_CHUNK)
      n = PROC_CHUNK;
    if (mdbg_copyout(pid, (intptr_t)(addr + done), dst + done, n) != 0)
      return -1;
    done += n;
  }
  return 0;
}

/* chunked write: dmap walk only (mdbg write is EPERM on FW 11.20) */
static int
proc_write(pid_t pid, uintptr_t addr, const void *buf, size_t len) {
  return proc_write_dmap(pid, addr, buf, len);
}

#endif /* PROCIO_H */

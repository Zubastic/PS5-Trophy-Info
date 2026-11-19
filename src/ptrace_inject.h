/*
 * ptrace_inject.h - ptrace engine for the OnionHEN-style injection scheme.
 *
 * Origin: adapted from onionHEN libonion_elfldr/source/pt.c (John Tornblom,
 * GPLv3) and libNineS/src/injector.c, with the kylin-core fixes kept:
 *   - private RSP window below the interrupted frame (red zone + ABI
 *     alignment) so a hijacked ShellUI frame is never reused,
 *   - waitpid-sync on the stager's terminal int3 before register restore,
 *   - fail-closed when the observed stop is not the expected SIGTRAP.
 *
 * Scheme (inject_worker in main_mono.c):
 *   1. swap own authid to PTRACE_AUTHID (kernel_set_ucred_authid),
 *   2. PT_ATTACH the target (fails on dead/reaped pids - self-validating,
 *      which replaces the whole zombie-write problem of the dmap scheme),
 *   3. remote mmap (RW) via the target's own syscall stub,
 *   4. copy the worker blob in with PT_IO (target is stopped),
 *   5. mprotect the mapping RWX with the kernel helper,
 *   6. init the ctl block, write a tiny pthread_create stager,
 *   7. pt_call2 the stager: the process RESUMES while the stager runs, the
 *      stager spawns the worker thread on the live mono runtime and ends
 *      in int3 (we sync on SIGTRAP),
 *   8. restore regs, PT_DETACH, restore authid.
 *
 * No remote ELF loader is needed: the worker is our flat worker.bin blob,
 * position-independent, already carrying its own ctl + log ring.
 */

#ifndef PTRACE_INJECT_H
#define PTRACE_INJECT_H

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <ps5/kernel.h>

/* struct reg lives in <machine/reg.h> on FreeBSD; the PS5 payload SDK
 * ships it (OnionHEN includes it the same way), but keep an inline
 * fallback so the build never dies on a missing SDK header.  Field
 * order matters - it must match the kernel's ptrace[PT_GETREGS] layout
 * exactly (amd64: GP regs, trapno, fs/gs, err, rip, cs, rflags, rsp, ss). */
#if defined(__has_include)
#if __has_include(<machine/reg.h>)
#include <machine/reg.h>
#define PT_HAVE_MACHINE_REG_H 1
#endif
#endif
#ifndef PT_HAVE_MACHINE_REG_H
struct reg {
  uint64_t r_r15, r_r14, r_r13, r_r12, r_r11, r_r10, r_r9, r_r8;
  uint64_t r_rdi, r_rsi, r_rbp, r_rbx, r_rdx, r_rcx, r_rax;
  uint32_t r_trapno;
  uint16_t r_fs, r_gs;
  uint64_t r_err, r_rip, r_cs, r_rflags, r_rsp, r_ss;
};
#endif

#ifndef SYS_ptrace
#define SYS_ptrace 462
#endif
#ifndef SYS_mmap
#define SYS_mmap 477
#endif
#ifndef SYS_mprotect
#define SYS_mprotect 74
#endif
#ifndef SYS_munmap
#define SYS_munmap 73
#endif
#ifndef SYS_msync
#define SYS_msync 65 /* FreeBSD msync; OnionHEN pt_msync(MS_SYNC) after copyin */
#endif
#ifndef MAP_ANON
#define MAP_ANON 0x1000
#endif
#ifndef MS_SYNC
#define MS_SYNC 0x0004 /* FreeBSD MS_SYNC (elfldr_load: pt_msync(..., MS_SYNC)) */
#endif

/* the authid that unlocks sys_ptrace on retail FW (ucred+0x58) */
#define PTRACE_AUTHID 0x4800000000010003ULL

static int sys_ptrace(int request, pid_t pid, caddr_t addr, int data) {
  /* Do NOT flip the ucred authid around every ptrace syscall: the caller
   * elevates once (PTRACE_AUTHID) for the whole inject window and restores
   * afterwards. */
  return (int)syscall(SYS_ptrace, request, pid, addr, data);
}

/*
 * Private stack window for PT_SETREGS "calls".
 *
 * Hijacking a live ShellUI thread mid-frame (often SwapBuffers / Mono JIT)
 * must not reuse that frame's RSP:
 *   - x86-64 SysV red zone is [rsp-128, rsp); callee pushes would corrupt it
 *   - ABI requires rsp % 16 == 8 at function entry (as if a CALL just ran)
 * Subtract 0x108 from the 16-byte-aligned interrupted rsp:
 *   0x108 > 128 (clears red zone) and is 8 mod 16 (correct entry alignment).
 */
static uintptr_t pt_private_entry_rsp(uintptr_t interrupted_rsp) {
  return (interrupted_rsp & ~(uintptr_t)0xf) - (uintptr_t)0x108;
}

/* wait for a ptrace stop with a hard cap (blocking waitpid on a system
 * process we must not stall the payload's HTTP thread for ever) */
static int pt_wait_stop(pid_t pid, int *out_status, int timeout_ms) {
  for (int ms = 0; ms < timeout_ms; ms += 20) {
    int status = 0;
    pid_t w = waitpid(pid, &status, WUNTRACED | WNOHANG);
    if (w == pid) {
      if (out_status)
        *out_status = status;
      return WIFSTOPPED(status) ? 0 : -1;
    }
    if (w < 0)
      return -1;
    usleep(20000);
  }
  errno = ETIMEDOUT;
  return -1;
}

static int pt_attach(pid_t pid) {
  int status = 0;
  if (sys_ptrace(PT_ATTACH, pid, 0, 0) == -1)
    return -1;
  /* PT_ATTACH must leave the traced process stopped before callers touch
   * registers or its address space.  A plain waitpid success is not enough:
   * an exit/continued event must never be treated as the attach stop. */
  if (pt_wait_stop(pid, &status, 5000) != 0) {
    sys_ptrace(PT_DETACH, pid, 0, 0); /* best effort unwind */
    errno = ESRCH;
    return -1;
  }
  return 0;
}

static int pt_detach(pid_t pid, int sig) {
  return sys_ptrace(PT_DETACH, pid, 0, sig);
}

static int pt_step(int pid) {
  if (sys_ptrace(PT_STEP, pid, (caddr_t)1, 0) != 0)
    return -1;
  /* BLOCKING wait (OnionHEN pt_step verbatim): after PT_STEP the stop
   * event is delivered immediately; a WNOHANG poll here would add up to
   * 20ms PER STEP and a single-stepped pthread_create is thousands of
   * steps - the freeze window would explode. */
  int status = 0;
  if (waitpid(pid, &status, 0) < 0)
    return -1;
  return 0;
}

static int pt_continue(pid_t pid, int sig) {
  return sys_ptrace(PT_CONTINUE, pid, (caddr_t)1, sig);
}

static int pt_getregs(pid_t pid, struct reg *r) {
  return sys_ptrace(PT_GETREGS, pid, (caddr_t)r, 0);
}

static int pt_setregs(pid_t pid, const struct reg *r) {
  return sys_ptrace(PT_SETREGS, pid, (caddr_t)r, 0);
}

static int pt_copyin(pid_t pid, const void *buf, intptr_t addr, size_t len) {
  const uint8_t *src = (const uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    size_t n = len - done;
    if (n > 0x1000) /* PT_IO chunk: keep the stop window predictable */
      n = 0x1000;
    struct ptrace_io_desc iod = {
        .piod_op = PIOD_WRITE_D,
        .piod_offs = (void *)(addr + (intptr_t)done),
        .piod_addr = (void *)(src + done),
        .piod_len = n,
    };
    if (sys_ptrace(PT_IO, pid, (caddr_t)&iod, 0) != 0)
      return -1;
    done += n;
  }
  return 0;
}

static int pt_copyout(pid_t pid, intptr_t addr, void *buf, size_t len) {
  uint8_t *dst = (uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    size_t n = len - done;
    if (n > 0x1000)
      n = 0x1000;
    struct ptrace_io_desc iod = {
        .piod_op = PIOD_READ_D,
        .piod_offs = (void *)(addr + (intptr_t)done),
        .piod_addr = dst + done,
        .piod_len = n,
    };
    if (sys_ptrace(PT_IO, pid, (caddr_t)&iod, 0) != 0)
      return -1;
    done += n;
  }
  return 0;
}

/*
 * Remote syscall: point the stopped thread at the target's getpid
 * wrapper + 0xa (the generic syscall stub on PS5 - OnionHEN resolves
 * "HoLVWNanBBc" and adds 0xa for the same purpose), put sysno in rax and
 * the six args in the SysV registers (rcx is clobbered by syscall - the
 * 4th arg goes to r10), single-step until the stub's `ret` raises rsp
 * past the entry window, then restore the original register set and
 * return rax.
 */
static intptr_t pt_syscall(pid_t pid, int sysno, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5,
                           uint64_t a6, intptr_t syscall_stub) {
  struct reg jmp_reg;
  struct reg bak_reg;
  uintptr_t entry_rsp;

  if (pt_getregs(pid, &bak_reg))
    return -1;

  memcpy(&jmp_reg, &bak_reg, sizeof(jmp_reg));
  jmp_reg.r_rip = syscall_stub;
  jmp_reg.r_rax = sysno;
  entry_rsp = pt_private_entry_rsp((uintptr_t)bak_reg.r_rsp);
  jmp_reg.r_rsp = entry_rsp;

  jmp_reg.r_rdi = a1;
  jmp_reg.r_rsi = a2;
  jmp_reg.r_rdx = a3;
  jmp_reg.r_r10 = a4;
  jmp_reg.r_r8 = a5;
  jmp_reg.r_r9 = a6;

  if (pt_setregs(pid, &jmp_reg))
    return -1;

  unsigned steps = 0;
  while ((uintptr_t)jmp_reg.r_rsp <= entry_rsp) {
    if (steps++ >= 1000000u) {
      errno = EPROTO;
      pt_setregs(pid, &bak_reg); /* best effort: never leave the traced
                                  * thread on a foreign rip */
      return -1;
    }
    if (pt_step(pid)) {
      pt_setregs(pid, &bak_reg); /* best effort */
      return -1;
    }
    if (pt_getregs(pid, &jmp_reg))
      return -1;
  }

  if (pt_setregs(pid, &bak_reg))
    return -1;

  return (intptr_t)jmp_reg.r_rax;
}

static intptr_t pt_mmap(pid_t pid, intptr_t addr, size_t len, int prot,
                        int flags, int fd, off_t off,
                        intptr_t syscall_stub) {
  return pt_syscall(pid, SYS_mmap, (uint64_t)addr, len, (uint64_t)prot,
                    (uint64_t)flags, (uint64_t)(intptr_t)fd, (uint64_t)off,
                    syscall_stub);
}

__attribute__((unused)) static int pt_munmap(pid_t pid, intptr_t addr,
                                             size_t len,
                                             intptr_t syscall_stub) {
  return (int)pt_syscall(pid, SYS_munmap, (uint64_t)addr, len, 0, 0, 0, 0,
                         syscall_stub);
}

__attribute__((unused)) static int pt_msync(pid_t pid, intptr_t addr,
                                            size_t len, int flags,
                                            intptr_t syscall_stub) {
  return (int)pt_syscall(pid, SYS_msync, (uint64_t)addr, len,
                         (uint64_t)flags, 0, 0, 0, syscall_stub);
}

/*
 * Stager call: set rip to the stager and CONTINUE the whole process (the
 * stager runs at full speed on a live runtime - pthread_create needs that),
 * wait for the stager's terminal int3 (SIGTRAP), then restore registers.
 * Returns -1 on anything that is not the expected stop (fail closed: never
 * restore the old register set while bootstrap code may still execute).
 *
 * v4.6 (live-proven freeze): a SIGTRAP stop is NOT necessarily the stager's
 * int3 - a pthread_create inside the traced process births a new LWP and
 * FreeBSD reports that as a SIGTRAP stop too (LWP born event).  Treating it
 * as the sync point restored registers mid-pthread_create and left stop
 * events orphaned: after the detach the process stayed stopped FOREVER
 * (whole UI frozen, worker thread created (tid != 0) but never executed a
 * single instruction - log_pos stayed 0).  Fix: the caller passes the rip
 * the stager's int3 must produce (address right after the CC byte); any
 * SIGTRAP with a different rip is a foreign event - CONTINUE it and keep
 * waiting for the real one (bounded).
 */
/* legacy v4.5/v4.6 stager sync - replaced by the direct pt_call path */
__attribute__((unused)) static int pt_call2(pid_t pid, intptr_t addr,
                                            uintptr_t expect_rip) {
  struct reg jmp_reg;
  struct reg bak_reg;
  uintptr_t entry_rsp;

  if (pt_getregs(pid, &bak_reg))
    return -1;

  memcpy(&jmp_reg, &bak_reg, sizeof(jmp_reg));
  jmp_reg.r_rip = addr;
  entry_rsp = pt_private_entry_rsp((uintptr_t)bak_reg.r_rsp);
  jmp_reg.r_rsp = entry_rsp;

  if (pt_setregs(pid, &jmp_reg))
    return -1;

  if (pt_continue(pid, 0) != 0)
    return -1;

  for (unsigned event = 0; event < 8; event++) {
    int status = 0;
    if (pt_wait_stop(pid, &status, 10000) != 0)
      return -1;

    /* Only the stager's terminal int3 is a valid sync point.  A foreign
     * SIGTRAP (new-LWP born event, ...) must be continued and waited out -
     * consuming it as the sync point froze the whole target process. */
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
      errno = EPROTO;
      return -1;
    }
    if (expect_rip != 0) {
      struct reg now;
      if (pt_getregs(pid, &now))
        return -1;
      if ((uintptr_t)now.r_rip != expect_rip) {
        if (pt_continue(pid, 0) != 0)
          return -1;
        continue; /* foreign event - keep waiting for the real int3 */
      }
    }

    if (pt_setregs(pid, &bak_reg) != 0)
      return -1;

    return 0;
  }

  errno = EPROTO;
  return -1;
}

/*
 * Remote function call, OnionHEN pt_call verbatim (libonion_elfldr pt.c):
 * point the stopped thread at the function and SINGLE-STEP until the
 * function's final `ret` raises rsp past the entry window, then restore
 * the original register set and return rax.  No int3, no stager, no extra
 * SIGTRAP events - this is how their create_remote_thread calls
 * pthread_create DIRECTLY inside SceShellUI (injector.c:313) without the
 * stop-bookkeeping that froze our stager flow.
 * Runaway guard: 1M steps (their production code has no cap; pthread_create
 * is thousands of instructions - anything past 1M means the loop is lost).
 */
static long pt_call(pid_t pid, intptr_t addr, uint64_t a1, uint64_t a2,
                    uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
  struct reg jmp_reg;
  struct reg bak_reg;
  uintptr_t entry_rsp;

  if (pt_getregs(pid, &bak_reg))
    return -1;

  memcpy(&jmp_reg, &bak_reg, sizeof(jmp_reg));
  jmp_reg.r_rip = addr;
  entry_rsp = pt_private_entry_rsp((uintptr_t)bak_reg.r_rsp);
  jmp_reg.r_rsp = entry_rsp;

  jmp_reg.r_rdi = a1;
  jmp_reg.r_rsi = a2;
  jmp_reg.r_rdx = a3;
  jmp_reg.r_rcx = a4;
  jmp_reg.r_r8 = a5;
  jmp_reg.r_r9 = a6;

  if (pt_setregs(pid, &jmp_reg))
    return -1;

  /* Single-step until the remote function's final `ret` raises rsp past
   * entry (compare against entry_rsp, NOT bak_reg.r_rsp: after `ret` rsp
   * becomes entry_rsp+8, still <= bak_reg.r_rsp - the loop would then
   * step into the garbage return target). */
  for (uint64_t steps = 0; (uintptr_t)jmp_reg.r_rsp <= entry_rsp;
       steps++) {
    if (steps >= 1000000ULL) {
      errno = EPROTO;
      pt_setregs(pid, &bak_reg); /* best effort: a runaway must never be
                                  * detached on a foreign rip */
      return -1;
    }
    if (pt_step(pid)) {
      pt_setregs(pid, &bak_reg); /* best effort */
      return -1;
    }
    if (pt_getregs(pid, &jmp_reg))
      return -1;
  }

  if (pt_setregs(pid, &bak_reg))
    return -1;

  return (long)jmp_reg.r_rax;
}

#endif /* PTRACE_INJECT_H */

/*
 * ptrace_inject.h - the surviving ptrace primitives of the former
 * OnionHEN-style injection engine.
 *
 * Origin: adapted from OnionHEN libonion_elfldr/source/pt.c (John
 * Tornblom, GPLv3) and libNineS/src/injector.c, with the kylin-core
 * fixes kept:
 *   - PT_ATTACH is self-validating: the attach stop is awaited with a
 *     bounded waitpid before anything touches the target (a dead/reaped
 *     pid fails with ESRCH instead of silently writing into a zombie),
 *   - fail-closed: an unexpected stop unwinds with a best-effort
 *     PT_DETACH and never leaves the target traced mid-operation.
 *
 * The FULL remote-inject scheme (remote mmap through the target's
 * syscall stub, PT_IO blob copy + pthread_create stager, the
 * pt_call/pt_call2 single-step remote-call dance) was retired and
 * deleted - the engine has not injected
 * code into a host since the cachefake install (in-image caves,
 * PTE-validated dmap writes; see the CHANGELOG).  Git history keeps
 * the removed primitives if a future ptrace consumer ever needs the
 * dance again.
 *
 * The surviving consumer is the runtime ctl-write path
 * (ctl_write_pt in ti_fake_mono.c):
 *   1. swap own authid to PTRACE_AUTHID (ucred+0x58 unlocks sys_ptrace),
 *   2. PT_ATTACH the target (stops it; fails on dead/reaped pids),
 *   3. PT_IO-copy the payload in (pt_copyin, 4 KiB chunks so the stop
 *      window stays predictable),
 *   4. PT_DETACH (resume) and restore the authid.
 */

#ifndef PTRACE_INJECT_H
#define PTRACE_INJECT_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_ptrace
#define SYS_ptrace 462
#endif

/* the authid that unlocks sys_ptrace on retail FW (ucred+0x58) */
#define PTRACE_AUTHID 0x4800000000010003ULL

static int sys_ptrace(int request, pid_t pid, caddr_t addr, int data) {
  /* Do NOT flip the ucred authid around every ptrace syscall: the caller
   * elevates once (PTRACE_AUTHID) for the whole window and restores
   * afterwards. */
  return (int)syscall(SYS_ptrace, request, pid, addr, data);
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
   * its address space.  A plain waitpid success is not enough: an
   * exit/continued event must never be treated as the attach stop. */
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

#endif /* PTRACE_INJECT_H */

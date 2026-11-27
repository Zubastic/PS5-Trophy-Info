/*
 * sdk_lock.h - process-wide serializer for the ps5-payload-sdk kernel_*
 * primitives.
 *
 * The SDK primitives drive ONE shared kernel pipe per process (the
 * rwpipe/rwpair handed over by the payload loader): a single
 * kernel_copyout is a MULTI-syscall sequence - two setsockopt calls
 * redirect the pipe's kernel buffer at the wanted kernel address, then a
 * blocking SYS_read drains it.  These sequences hold no lock of their
 * own.  Two threads interleaving them corrupt the pipe state: the reader
 * either consumes the other thread's fill (garbage "kernel pointers"
 * land in caller buffers) or finds an empty pipe and blocks in SYS_read
 * FOREVER.
 *
 * Observed live (Bug B): the full
 * app's launcher thread hung inside the kernel_dynlib_handle list walk
 * while the engine threads ran their startup reads; the engine control
 * HTTP thread never reached its bind and the web server on :5911 stopped
 * serving.  Every SDK user in the process is one race away from the same
 * fate, so EVERY kernel_* call in this project goes through the
 * ti_sdk_* wrappers declared here.
 *
 * The mutex is a leaf: SDK code performs raw syscalls only and takes no
 * userspace locks, so the engine lock-order rules (g_hosts_mtx ->
 * g_pt_mtx, never the reverse) are unaffected.
 */

#ifndef SDK_LOCK_H
#define SDK_LOCK_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <ps5/kernel.h>

extern pthread_mutex_t ti_sdk_mtx;

int32_t  ti_sdk_copyout(intptr_t kaddr, void *udaddr, size_t len);
int32_t  ti_sdk_copyin(const void *udaddr, intptr_t kaddr, size_t len);
intptr_t ti_sdk_get_proc(pid_t pid);
uint32_t ti_sdk_get_fw_version(void);
int      ti_sdk_mprotect(pid_t pid, intptr_t addr, size_t size, int prot);
int      ti_sdk_dynlib_handle(pid_t pid, const char *basename,
                              uint32_t *handle);
intptr_t ti_sdk_dynlib_dlsym(pid_t pid, uint32_t handle, const char *sym);
intptr_t ti_sdk_dynlib_resolve(pid_t pid, uint32_t handle, const char *nid);
intptr_t ti_sdk_dynlib_mapbase_addr(pid_t pid, uint32_t handle);
uint64_t ti_sdk_get_ucred_authid(pid_t pid);
int32_t  ti_sdk_set_ucred_authid(pid_t pid, uint64_t authid);
int32_t  ti_sdk_get_ucred_caps(pid_t pid, uint8_t caps[16]);
int32_t  ti_sdk_set_ucred_caps(pid_t pid, const uint8_t caps[16]);

/* Variants for callers that ALREADY hold ti_sdk_mtx (the kstuff gate's
 * atomic cred window in ti_fake_mono.c: authid swap + raw kekcall must
 * not interleave with any other SDK cred operation).  These take no
 * lock of their own - calling them without the mutex defeats the whole
 * serialization. */
uint64_t ti_sdk_get_ucred_authid_locked(pid_t pid);
int32_t  ti_sdk_set_ucred_authid_locked(pid_t pid, uint64_t authid);

#endif /* SDK_LOCK_H */

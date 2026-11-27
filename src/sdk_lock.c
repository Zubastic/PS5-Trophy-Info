/*
 * sdk_lock.c - one mutex around every SDK kernel_* primitive call.
 *
 * See sdk_lock.h for the reasoning: the SDK's copyout/copyin pipe
 * primitive is a multi-syscall sequence on a process-wide kernel pipe
 * and is not thread-safe; the launcher hang (Bug B) was a
 * reader blocked forever in SYS_read after an interleaved pipe redirect.
 * Serializing at the top-level call boundary makes every multi-copyout
 * walk (kernel_get_proc, kernel_dynlib_handle, ...) atomic with respect
 * to every other SDK user in the process.
 */

#include "sdk_lock.h"

pthread_mutex_t ti_sdk_mtx = PTHREAD_MUTEX_INITIALIZER;

int32_t
ti_sdk_copyout(intptr_t kaddr, void *udaddr, size_t len) {
  int32_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_copyout(kaddr, udaddr, len);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

int32_t
ti_sdk_copyin(const void *udaddr, intptr_t kaddr, size_t len) {
  int32_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_copyin(udaddr, kaddr, len);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

intptr_t
ti_sdk_get_proc(pid_t pid) {
  intptr_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_get_proc(pid);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

uint32_t
ti_sdk_get_fw_version(void) {
  uint32_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_get_fw_version();
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

int
ti_sdk_mprotect(pid_t pid, intptr_t addr, size_t size, int prot) {
  int rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_mprotect(pid, addr, size, prot);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

int
ti_sdk_dynlib_handle(pid_t pid, const char *basename, uint32_t *handle) {
  int rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_dynlib_handle(pid, basename, handle);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

intptr_t
ti_sdk_dynlib_dlsym(pid_t pid, uint32_t handle, const char *sym) {
  intptr_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_dynlib_dlsym(pid, handle, sym);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

intptr_t
ti_sdk_dynlib_resolve(pid_t pid, uint32_t handle, const char *nid) {
  intptr_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_dynlib_resolve(pid, handle, nid);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

intptr_t
ti_sdk_dynlib_mapbase_addr(pid_t pid, uint32_t handle) {
  intptr_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_dynlib_mapbase_addr(pid, handle);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

uint64_t
ti_sdk_get_ucred_authid(pid_t pid) {
  uint64_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_get_ucred_authid(pid);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

int32_t
ti_sdk_set_ucred_authid(pid_t pid, uint64_t authid) {
  int32_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_set_ucred_authid(pid, authid);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

int32_t
ti_sdk_get_ucred_caps(pid_t pid, uint8_t caps[16]) {
  int32_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_get_ucred_caps(pid, caps);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

int32_t
ti_sdk_set_ucred_caps(pid_t pid, const uint8_t caps[16]) {
  int32_t rc;
  pthread_mutex_lock(&ti_sdk_mtx);
  rc = kernel_set_ucred_caps(pid, caps);
  pthread_mutex_unlock(&ti_sdk_mtx);
  return rc;
}

uint64_t
ti_sdk_get_ucred_authid_locked(pid_t pid) {
  return kernel_get_ucred_authid(pid);
}

int32_t
ti_sdk_set_ucred_authid_locked(pid_t pid, uint64_t authid) {
  return kernel_set_ucred_authid(pid, authid);
}

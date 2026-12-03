/* Common eBPF helper bindings, map constants, and safe tracepoint readers.
 * Uses stable kernel UAPI helper IDs so probes build without target kernel headers.
 */
#ifndef METROPLEX_PROBE_H
#define METROPLEX_PROBE_H

#include "rpc_tracepoint.h"

#define SEC(name) __attribute__((section(name), used))

typedef long long s64;

/* Linux UAPI enum bpf_map_type values used by legacy "maps" section definitions. */
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERF_EVENT_ARRAY 4
#define BPF_MAP_TYPE_PERCPU_HASH 5
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_STACK_TRACE 7
#define BPF_MAP_TYPE_LRU_HASH 9

/* Linux UAPI map update and helper flags. */
#define BPF_ANY 0
#define BPF_NOEXIST 1
#define BPF_F_CURRENT_CPU 0xffffffffULL
#define BPF_F_USER_STACK 256

struct map_def {
  u32 type;
  u32 key_size;
  u32 value_size;
  u32 max_entries;
  u32 flags;
};

/* Stable BPF helper bindings (Linux 4.19+ compatible; user_str selected at build). */
static void *(*mp_lookup)(void *, const void *) = (void *)1;
static long (*mp_update)(void *, const void *, const void *, u64) = (void *)2;
static long (*mp_delete)(void *, const void *) = (void *)3;
static u64 (*mp_now)(void) = (void *)5;
static u64 (*mp_pid)(void) = (void *)14;
static long (*mp_comm)(void *, u32) = (void *)16;
static long (*mp_output)(void *, void *, u64, void *, u64) = (void *)25;
static long (*mp_stack)(void *, void *, u64) = (void *)27;

#ifdef MP_MODERN_USER_READ
/* bpf_probe_read_user_str (Linux 5.5+). */
static long (*mp_user_string)(void *, u32, const void *) = (void *)114;
#else
/* bpf_probe_read_str fallback for Linux 4.19 kernels. */
static long (*mp_user_string)(void *, u32, const void *) = (void *)45;
#endif

/* Atomically increments a per-CPU counter slot in a BPF_MAP_TYPE_PERCPU_ARRAY. */
INLINE void mp_count(void *map, u32 key) {
  u64 *v = mp_lookup(map, &key);
  if (v)
    __sync_fetch_and_add(v, 1);
}

/* Reads a bounded scalar field from a tracepoint context at offset off (>= 8). */
INLINE int mp_read(void *ctx, u32 off, void *out, u32 size) {
  if (off < 8 || off > 65536 - size)
    return -1;
  return bpf_probe_read(out, size, mp_ctx_ptr(ctx, off));
}

#endif

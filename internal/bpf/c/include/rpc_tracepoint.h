#ifndef METROPLEX_RPC_TRACEPOINT_H
#define METROPLEX_RPC_TRACEPOINT_H
#include "rpc_event.h"

#define INLINE static __inline __attribute__((always_inline))

static long (*bpf_probe_read)(void *, u32, const void *) = (void *)4;
static long (*bpf_probe_read_str)(void *, u32, const void *) = (void *)45;

struct string_field {
  u32 offset, prefix_size, capacity;
};

/* Forces a verifier-visible [0, 65535] bound immediately before ctx pointer
 * arithmetic so Linux 4.19 does not reject spilled scalar offsets. */
INLINE const void *mp_ctx_ptr(void *ctx, u32 off) {
  u64 bounded = off;
  asm volatile("" : "+r"(bounded));
  bounded &= 0xffff;
  return (const char *)ctx + bounded;
}

/* Computes 0 for v == 0, else min(31, floor(log2(v)) + 1) in 5 branch steps,
 * keeping BPF instruction count and verifier state small on Linux 4.19. */
INLINE u32 mp_log2_bucket(u64 v) {
  if (!v)
    return 0;
  if (v >= (1ULL << 31))
    return 31;
  u32 bin = 1;
  if (v >= (1ULL << 16)) {
    v >>= 16;
    bin += 16;
  }
  if (v >= (1ULL << 8)) {
    v >>= 8;
    bin += 8;
  }
  if (v >= (1ULL << 4)) {
    v >>= 4;
    bin += 4;
  }
  if (v >= (1ULL << 2)) {
    v >>= 2;
    bin += 2;
  }
  if (v >= (1ULL << 1))
    bin += 1;
  return bin;
}

INLINE int read_rpc_string(void *ctx, const struct string_field *field,
                           char *dst, u16 *length) {
  u32 loc = 0;
  if (field->offset < 8 || field->offset > 65532 ||
      field->prefix_size > 65536 || field->offset + 4 > field->prefix_size)
    return -1;
  if (bpf_probe_read(&loc, sizeof(loc), mp_ctx_ptr(ctx, field->offset)))
    return -1;
  u32 offset = loc & 0xffff;
  u32 size = loc >> 16;
  if (!size || offset < field->prefix_size)
    return -1;
  u32 limit = size;
  if (limit > field->capacity)
    limit = field->capacity;
  if (!limit || limit > 64)
    return -1;
  long copied = bpf_probe_read_str(dst, limit, mp_ctx_ptr(ctx, offset));
  if (copied <= 0 || copied > limit)
    return -1;
  *length = copied - 1;
  return size > field->capacity;
}

#endif

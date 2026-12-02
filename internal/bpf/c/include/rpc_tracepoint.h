#ifndef METROPLEX_RPC_TRACEPOINT_H
#define METROPLEX_RPC_TRACEPOINT_H
#include "rpc_event.h"
#define INLINE static __inline __attribute__((always_inline))
static long (*bpf_probe_read)(void *, u32, const void *) = (void *)4;
static long (*bpf_probe_read_str)(void *, u32, const void *) = (void *)45;

struct string_field { u32 offset, prefix_size, capacity; };

INLINE int read_rpc_string(void *ctx, const struct string_field *field, char *dst, u16 *length)
{
    u32 loc = 0;
    if (field->offset < 8 || field->offset > 65532 || field->prefix_size > 65536 ||
        field->offset + 4 > field->prefix_size)
        return -1;
    if (bpf_probe_read(&loc, sizeof(loc), (char *)ctx + field->offset))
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
    long copied = bpf_probe_read_str(dst, limit, (char *)ctx + offset);
    if (copied <= 0 || copied > limit)
        return -1;
    *length = copied - 1;
    return size > field->capacity;
}

#endif

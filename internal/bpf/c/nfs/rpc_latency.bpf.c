#include "../include/rpc_tracepoint.h"

#define SEC(name) __attribute__((section(name), used))

/* Stable helper IDs; no target kernel structure definitions are needed. */
static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_perf_event_output)(void *, void *, u64, void *, u64) = (void *)25;

struct map_def { u32 type, key_size, value_size, max_entries, flags; };
struct map_def SEC("maps") config = {2, 4, sizeof(struct rpc_layout), 1, 0};
struct map_def SEC("maps") events = {4, 4, 4, 1, 0};
struct map_def SEC("maps") stats = {6, 4, sizeof(struct rpc_stats), 1, 0};

enum rpc_stat { SEEN, READ_ERRORS, EMITTED, OUTPUT_ERRORS, PROGRAM_TRUNCATED, PROCEDURE_TRUNCATED };

INLINE void count_stat(enum rpc_stat field)
{
    u32 key = 0;
    struct rpc_stats *value = bpf_map_lookup_elem(&stats, &key);
    if (!value)
        return;
    switch (field) {
    case SEEN: __sync_fetch_and_add(&value->seen, 1); break;
    case READ_ERRORS: __sync_fetch_and_add(&value->read_errors, 1); break;
    case EMITTED: __sync_fetch_and_add(&value->emitted, 1); break;
    case OUTPUT_ERRORS: __sync_fetch_and_add(&value->output_errors, 1); break;
    case PROGRAM_TRUNCATED: __sync_fetch_and_add(&value->program_truncated, 1); break;
    case PROCEDURE_TRUNCATED: __sync_fetch_and_add(&value->procedure_truncated, 1); break;
    }
}

#define READ_FIELD(member, offset) do { \
    u32 off = layout->offset; \
    if (off < 8 || off > 65536 - sizeof(event->member) || \
        off + sizeof(event->member) > layout->prefix_size) return -1; \
    if (bpf_probe_read(&event->member, sizeof(event->member), mp_ctx_ptr(ctx, off))) return -1; \
} while (0)

INLINE int read_rpc_fields(void *ctx, const struct rpc_layout *layout, struct rpc_event *event)
{
    if (layout->prefix_size > 65536)
        return -1;
    READ_FIELD(task_id, task_id);
    READ_FIELD(client_id, client_id);
    READ_FIELD(xid, xid);
    READ_FIELD(version, version);
    READ_FIELD(backlog_raw, backlog);
    READ_FIELD(rtt_raw, rtt);
    READ_FIELD(execute_raw, execute);
    return 0;
}

SEC("tracepoint/sunrpc/rpc_stats_latency")
int trace_rpc_latency(void *ctx)
{
    count_stat(SEEN);
    u32 key = 0;
    struct rpc_layout *layout = bpf_map_lookup_elem(&config, &key);
    if (!layout) {
        count_stat(READ_ERRORS);
        return 0;
    }
    struct rpc_event event = {0};
    event.abi_version = 1;
    event.size = sizeof(event);
    event.timestamp_ns = bpf_ktime_get_ns();
    event.executor_tid = (u32)bpf_get_current_pid_tgid();
    if (read_rpc_fields(ctx, layout, &event))
        goto failed;
    struct string_field program = {layout->program, layout->prefix_size, sizeof(event.program)};
    int ret = read_rpc_string(ctx, &program, event.program, &event.program_len);
    if (ret < 0)
        goto failed;
    if (ret) {
        event.flags |= 1;
        count_stat(PROGRAM_TRUNCATED);
    }
    struct string_field procedure = {layout->procedure, layout->prefix_size, sizeof(event.procedure)};
    ret = read_rpc_string(ctx, &procedure, event.procedure, &event.procedure_len);
    if (ret < 0)
        goto failed;
    if (ret) {
        event.flags |= 2;
        count_stat(PROCEDURE_TRUNCATED);
    }
    if (bpf_perf_event_output(ctx, &events, 0xffffffffULL, &event, sizeof(event)))
        count_stat(OUTPUT_ERRORS);
    else
        count_stat(EMITTED);
    return 0;
failed:
    count_stat(READ_ERRORS);
    return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";

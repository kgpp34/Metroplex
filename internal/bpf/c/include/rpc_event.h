#ifndef METROPLEX_RPC_EVENT_H
#define METROPLEX_RPC_EVENT_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef int s32;
typedef unsigned long long u64;

struct rpc_layout {
    u32 task_id, client_id, xid, version;
    u32 program, procedure;
    u32 backlog, rtt, execute, prefix_size;
};

struct rpc_event {
    u16 abi_version;
    u16 size;
    u32 flags;
    u64 timestamp_ns;
    u32 executor_tid, task_id, client_id, xid;
    s32 version;
    u16 program_len, procedure_len;
    u64 backlog_raw, rtt_raw, execute_raw;
    char program[32];
    char procedure[64];
};

struct rpc_stats {
    u64 seen, read_errors, emitted, output_errors;
    u64 program_truncated, procedure_truncated;
};

_Static_assert(sizeof(struct rpc_layout) == 40, "config ABI size");
_Static_assert(sizeof(struct rpc_event) == 160, "event ABI size");
_Static_assert(__builtin_offsetof(struct rpc_event, timestamp_ns) == 8, "timestamp offset");
_Static_assert(__builtin_offsetof(struct rpc_event, backlog_raw) == 40, "latency offset");
_Static_assert(__builtin_offsetof(struct rpc_event, program) == 64, "program offset");
_Static_assert(__builtin_offsetof(struct rpc_event, procedure) == 96, "procedure offset");
_Static_assert(sizeof(struct rpc_stats) == 48, "stats ABI size");
#endif

#ifndef METROPLEX_RPC_METRICS_H
#define METROPLEX_RPC_METRICS_H
#include "rpc_event.h"

struct rpc_operation_key {
    s32 version;
    char procedure[64];
};

struct rpc_identity {
    s32 version;
    char program[32];
    char procedure[64];
};

struct rpc_metric_stats {
    u64 seen, read_errors, filtered, invalid_identity, aggregated, aggregate_errors;
};

_Static_assert(sizeof(struct rpc_operation_key) == 68, "operation key size");
_Static_assert(__builtin_offsetof(struct rpc_operation_key, procedure) == 4, "procedure offset");
_Static_assert(sizeof(struct rpc_metric_stats) == 48, "metric stats size");
#endif

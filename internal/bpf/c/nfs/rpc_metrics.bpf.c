#include "../include/rpc_metrics.h"
#include "../include/rpc_tracepoint.h"

#define SEC(name) __attribute__((section(name), used))
static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static long (*bpf_map_update_elem)(void *, const void *, const void *,
                                   u64) = (void *)2;

struct map_def {
  u32 type, key_size, value_size, max_entries, flags;
};
struct map_def SEC("maps") config = {2, 4, sizeof(struct rpc_layout), 1, 0};
struct map_def SEC("maps") rpc_counts = {5, sizeof(struct rpc_operation_key), 8,
                                         256, 0};
struct map_def SEC("maps") stats = {6, 4, sizeof(struct rpc_metric_stats), 1,
                                    0};
struct latency_key {
  struct rpc_operation_key operation;
  u32 stage, bucket;
};
struct map_def SEC("maps") latency_buckets = {5, sizeof(struct latency_key), 8,
                                              24576, 0};
struct map_def SEC("maps") latency_sums = {5, sizeof(struct latency_key), 8,
                                           768, 0};
struct map_def SEC("maps") latency_errors = {6, 4, 8, 1, 0};

INLINE void add_latency(const struct rpc_operation_key *operation, u32 stage,
                        u64 duration) {
  struct latency_key key = {0};
  key.operation = *operation;
  key.stage = stage;
  key.bucket = mp_log2_bucket(duration);
  u64 zero = 0;
  u64 *count = bpf_map_lookup_elem(&latency_buckets, &key);
  if (!count) {
    bpf_map_update_elem(&latency_buckets, &key, &zero, 1);
    count = bpf_map_lookup_elem(&latency_buckets, &key);
  }
  if (count)
    __sync_fetch_and_add(count, 1);
  else {
    u32 k = 0;
    u64 *e = bpf_map_lookup_elem(&latency_errors, &k);
    if (e)
      __sync_fetch_and_add(e, 1);
  }
  key.bucket = 0;
  u64 *sum = bpf_map_lookup_elem(&latency_sums, &key);
  if (!sum) {
    bpf_map_update_elem(&latency_sums, &key, &zero, 1);
    sum = bpf_map_lookup_elem(&latency_sums, &key);
  }
  if (sum)
    __sync_fetch_and_add(sum, duration);
  else {
    u32 k = 0;
    u64 *e = bpf_map_lookup_elem(&latency_errors, &k);
    if (e)
      __sync_fetch_and_add(e, 1);
  }
}

enum rpc_metric_stat {
  SEEN,
  READ_ERRORS,
  FILTERED,
  INVALID_IDENTITY,
  AGGREGATED,
  AGGREGATE_ERRORS
};

INLINE void count_metric_stat(enum rpc_metric_stat field) {
  u32 key = 0;
  struct rpc_metric_stats *value = bpf_map_lookup_elem(&stats, &key);
  if (!value)
    return;
  switch (field) {
  case SEEN:
    __sync_fetch_and_add(&value->seen, 1);
    break;
  case READ_ERRORS:
    __sync_fetch_and_add(&value->read_errors, 1);
    break;
  case FILTERED:
    __sync_fetch_and_add(&value->filtered, 1);
    break;
  case INVALID_IDENTITY:
    __sync_fetch_and_add(&value->invalid_identity, 1);
    break;
  case AGGREGATED:
    __sync_fetch_and_add(&value->aggregated, 1);
    break;
  case AGGREGATE_ERRORS:
    __sync_fetch_and_add(&value->aggregate_errors, 1);
    break;
  }
}

INLINE int read_rpc_identity(void *ctx, const struct rpc_layout *layout,
                             struct rpc_identity *identity) {
  u32 offset = layout->version;
  if (layout->prefix_size > 65536 || offset < 8 || offset > 65532 ||
      offset + 4 > layout->prefix_size)
    return -1;
  if (bpf_probe_read(&identity->version, 4, mp_ctx_ptr(ctx, offset)))
    return -1;
  u16 program_len = 0, procedure_len = 0;
  struct string_field program = {layout->program, layout->prefix_size,
                                 sizeof(identity->program)};
  int prog_ret =
      read_rpc_string(ctx, &program, identity->program, &program_len);
  if (prog_ret < 0)
    return -1;
  struct string_field procedure = {layout->procedure, layout->prefix_size,
                                   sizeof(identity->procedure)};
  int proc_ret =
      read_rpc_string(ctx, &procedure, identity->procedure, &procedure_len);
  if (proc_ret < 0)
    return -1;
  return prog_ret || proc_ret || !program_len || !procedure_len;
}

INLINE int count_rpc_operation(const struct rpc_operation_key *key) {
  u64 *value = bpf_map_lookup_elem(&rpc_counts, key);
  if (!value) {
    u64 zero = 0;
    /* NOEXIST: another CPU may have inserted this key. Never reset it. */
    bpf_map_update_elem(&rpc_counts, key, &zero, 1);
    value = bpf_map_lookup_elem(&rpc_counts, key);
  }
  if (!value)
    return -1;
  __sync_fetch_and_add(value, 1);
  return 0;
}

SEC("tracepoint/sunrpc/rpc_stats_latency")
int trace_rpc_metrics(void *ctx) {
  count_metric_stat(SEEN);
  u32 index = 0;
  struct rpc_layout *layout = bpf_map_lookup_elem(&config, &index);
  if (!layout) {
    count_metric_stat(READ_ERRORS);
    return 0;
  }
  struct rpc_identity identity = {0};
  int ret = read_rpc_identity(ctx, layout, &identity);
  if (ret < 0) {
    count_metric_stat(READ_ERRORS);
    return 0;
  }
  if (ret) {
    count_metric_stat(INVALID_IDENTITY);
    return 0;
  }
  if (identity.program[0] != 'n' || identity.program[1] != 'f' ||
      identity.program[2] != 's' || identity.program[3] != 0 ||
      (identity.version != 3 && identity.version != 4)) {
    count_metric_stat(FILTERED);
    return 0;
  }
  struct rpc_operation_key key = {0};
  key.version = identity.version;
  __builtin_memcpy(key.procedure, identity.procedure, sizeof(key.procedure));
  if (count_rpc_operation(&key))
    count_metric_stat(AGGREGATE_ERRORS);
  else {
    count_metric_stat(AGGREGATED);
    u64 backlog = 0, rtt = 0, execute = 0;
    if (layout->backlog < 8 || layout->rtt < 8 || layout->execute < 8 ||
        layout->backlog > 65528 || layout->rtt > 65528 ||
        layout->execute > 65528 || layout->backlog + 8 > layout->prefix_size ||
        layout->rtt + 8 > layout->prefix_size ||
        layout->execute + 8 > layout->prefix_size ||
        bpf_probe_read(&backlog, 8, mp_ctx_ptr(ctx, layout->backlog)) ||
        bpf_probe_read(&rtt, 8, mp_ctx_ptr(ctx, layout->rtt)) ||
        bpf_probe_read(&execute, 8, mp_ctx_ptr(ctx, layout->execute))) {
      u32 k = 0;
      u64 *e = bpf_map_lookup_elem(&latency_errors, &k);
      if (e)
        __sync_fetch_and_add(e, 1);
    } else {
      add_latency(&key, 0, backlog);
      add_latency(&key, 1, rtt);
      add_latency(&key, 2, execute);
    }
  }
  return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";

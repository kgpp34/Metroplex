/* NFS asynchronous data-path tracepoint probes (read, write, commit submit/done).
 * Counts events and requested bytes per device/phase/outcome without attempting
 * unsafe inode/offset pairing across concurrent asynchronous requests.
 */
#include "../include/probe.h"

struct phase_config {
  u32 dev, count, status, has_count, has_status, stable, has_stable;
};

struct data_key {
  u32 dev, phase, outcome, metric;
};

enum data_stat {
  DATA_STAT_READ_ERROR = 0,
  DATA_STAT_MAP_ERROR = 1,
  DATA_STAT_OBSERVED = 2,
};

struct map_def SEC("maps") config = {
    BPF_MAP_TYPE_ARRAY, 4, sizeof(struct phase_config), 6, 0};
struct map_def SEC("maps") counters = {
    BPF_MAP_TYPE_PERCPU_HASH, sizeof(struct data_key), 8, 8192, 0};
struct map_def SEC("maps") stats = {BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 4, 0};

INLINE void data_add(struct data_key *key, u64 value) {
  u64 *v = mp_lookup(&counters, key);
  if (!v) {
    u64 zero = 0;
    mp_update(&counters, key, &zero, BPF_NOEXIST);
    v = mp_lookup(&counters, key);
  }
  if (v)
    __sync_fetch_and_add(v, value);
  else
    mp_count(&stats, DATA_STAT_MAP_ERROR);
}

INLINE int data_event(void *ctx, u32 phase) {
  struct phase_config *c = mp_lookup(&config, &phase);
  if (!c)
    return 0;

  struct data_key key = {0};
  key.phase = phase;
  u64 bytes = 0;
  s32 status = 0;
  if (mp_read(ctx, c->dev, &key.dev, 4) ||
      (c->has_count && mp_read(ctx, c->count, &bytes, 8)) ||
      (c->has_status && mp_read(ctx, c->status, &status, 4))) {
    mp_count(&stats, DATA_STAT_READ_ERROR);
    return 0;
  }

  key.outcome = status != 0;
  if (c->has_stable) {
    u32 stable = 0;
    if (!mp_read(ctx, c->stable, &stable, 4) && stable <= 2)
      key.outcome |= (stable + 1) << 8;
    else
      mp_count(&stats, DATA_STAT_READ_ERROR);
  }

  data_add(&key, 1);
  if (c->has_count) {
    key.metric = 1;
    data_add(&key, bytes);
  }
  mp_count(&stats, DATA_STAT_OBSERVED);
  return 0;
}

#define DATA_PROBE(name, phase)                                                \
  SEC("tracepoint/nfs/" #name) int trace_##name(void *ctx) {                   \
    return data_event(ctx, phase);                                             \
  }

DATA_PROBE(nfs_initiate_read, 0)
DATA_PROBE(nfs_readpage_done, 1)
DATA_PROBE(nfs_initiate_write, 2)
DATA_PROBE(nfs_writeback_done, 3)
DATA_PROBE(nfs_initiate_commit, 4)
DATA_PROBE(nfs_commit_done, 5)

char __license[] SEC("license") = "Dual MIT/GPL";

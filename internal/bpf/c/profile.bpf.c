/* On-demand per-PID CPU and off-CPU stack profiling probes.
 * Separates CPU samples (kind=1), blocked sleep time (kind=2), runqueue wait
 * (kind=3), and unclassified off-CPU time (kind=4) so units never mix.
 */
#include "include/probe.h"

struct profile_config {
  u32 pid, prev_pid, prev_state, next_pid, wake_pid, user_stacks, nfs_only,
      preempt_mask;
};

struct sample_key {
  u32 kind;
  s32 kernel, user;
  u32 reserved;
};

struct blocked {
  u64 start, wake, state;
  struct sample_key key;
};

enum profile_kind {
  PROFILE_KIND_CPU = 1,
  PROFILE_KIND_BLOCKED = 2,
  PROFILE_KIND_RUNQUEUE = 3,
  PROFILE_KIND_UNCLASSIFIED = 4,
};

enum profile_stat {
  PROF_STAT_KERNEL_STACK_ERROR = 0,
  PROF_STAT_USER_STACK_ERROR = 1,
  PROF_STAT_SAMPLE_INSERT_ERROR = 2,
  PROF_STAT_MISSING_WAKEUP = 3,
  PROF_STAT_BLOCKED_INSERT_ERROR = 4,
  PROF_STAT_DELETE_ERROR = 5,
  PROF_STAT_ABANDONED_THREAD = 6,
  PROF_STAT_SCOPE_INSERT_ERROR = 7,
};

struct map_def SEC("maps") config = {
    BPF_MAP_TYPE_ARRAY, 4, sizeof(struct profile_config), 1, 0};
struct map_def SEC("maps") stacks = {BPF_MAP_TYPE_STACK_TRACE, 4, 64 * 8, 4096,
                                     0};
struct map_def SEC("maps") samples = {
    BPF_MAP_TYPE_HASH, sizeof(struct sample_key), 8, 16384, 0};
struct map_def SEC("maps") blocked = {
    BPF_MAP_TYPE_HASH, 4, sizeof(struct blocked), 8192, 0};
struct map_def SEC("maps") stats = {BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 8, 0};
struct map_def SEC("maps") active = {BPF_MAP_TYPE_HASH, 4, 4, 8192, 0};

INLINE struct profile_config *pcfg(void) {
  u32 k = 0;
  return mp_lookup(&config, &k);
}

INLINE int selected(struct profile_config *c) {
  u64 id = mp_pid();
  if (id >> 32 != c->pid)
    return 0;
  u32 tid = (u32)id;
  return !c->nfs_only || mp_lookup(&active, &tid) != 0;
}

INLINE int scope_begin(void) {
  struct profile_config *c = pcfg();
  u64 id = mp_pid();
  if (!c || id >> 32 != c->pid)
    return 0;
  u32 tid = (u32)id;
  u32 *depth = mp_lookup(&active, &tid);
  if (depth) {
    (*depth)++;
  } else {
    u32 one = 1;
    if (mp_update(&active, &tid, &one, BPF_NOEXIST))
      mp_count(&stats, PROF_STAT_SCOPE_INSERT_ERROR);
  }
  return 0;
}

INLINE int scope_end(void) {
  u32 tid = (u32)mp_pid();
  u32 *depth = mp_lookup(&active, &tid);
  if (depth) {
    if (*depth > 1)
      (*depth)--;
    else
      mp_delete(&active, &tid);
  }
  return 0;
}

SEC("kprobe") int scope_enter(void *ctx) { return scope_begin(); }
SEC("kretprobe") int scope_return(void *ctx) { return scope_end(); }

SEC("tracepoint/nfs/nfs_fsync_enter")
int scope_trace_enter(void *ctx) { return scope_begin(); }

SEC("tracepoint/nfs/nfs_fsync_exit")
int scope_trace_exit(void *ctx) { return scope_end(); }

INLINE struct sample_key stack_key(void *ctx, struct profile_config *c,
                                   u32 kind) {
  struct sample_key k = {0};
  k.kind = kind;
  k.kernel = mp_stack(ctx, &stacks, 0);
  k.user = -1;
  if (k.kernel < 0)
    mp_count(&stats, PROF_STAT_KERNEL_STACK_ERROR);
  if (c->user_stacks) {
    k.user = mp_stack(ctx, &stacks, BPF_F_USER_STACK);
    if (k.user < 0)
      mp_count(&stats, PROF_STAT_USER_STACK_ERROR);
  }
  return k;
}

INLINE void sample_add(struct sample_key *key, u64 value) {
  u64 *n = mp_lookup(&samples, key);
  if (!n) {
    u64 zero = 0;
    mp_update(&samples, key, &zero, BPF_NOEXIST);
    n = mp_lookup(&samples, key);
  }
  if (n)
    __sync_fetch_and_add(n, value);
  else
    mp_count(&stats, PROF_STAT_SAMPLE_INSERT_ERROR);
}

SEC("perf_event")
int sample_cpu(void *ctx) {
  struct profile_config *c = pcfg();
  if (!c || !selected(c))
    return 0;
  struct sample_key k = stack_key(ctx, c, PROFILE_KIND_CPU);
  sample_add(&k, 1);
  return 0;
}

SEC("tracepoint/sched/sched_switch")
int profile_switch(void *ctx) {
  struct profile_config *c = pcfg();
  if (!c)
    return 0;
  u32 next = 0, prev = 0;
  u64 state = 0;
  if (mp_read(ctx, c->prev_pid, &prev, 4) ||
      mp_read(ctx, c->next_pid, &next, 4) ||
      mp_read(ctx, c->prev_state, &state, 8))
    return 0;
  u64 now = mp_now();

  struct blocked *b = mp_lookup(&blocked, &next);
  if (b) {
    struct sample_key k = b->key;
    if (now >= b->start) {
      if (b->state == 0 || b->state == c->preempt_mask) {
        /* Preempted while runnable: entire interval was runqueue wait. */
        k.kind = PROFILE_KIND_RUNQUEUE;
        sample_add(&k, now - b->start);
      } else if (b->wake >= b->start && b->wake <= now) {
        k.kind = PROFILE_KIND_BLOCKED;
        sample_add(&k, b->wake - b->start);
        k.kind = PROFILE_KIND_RUNQUEUE;
        sample_add(&k, now - b->wake);
      } else {
        k.kind = PROFILE_KIND_UNCLASSIFIED;
        sample_add(&k, now - b->start);
        mp_count(&stats, PROF_STAT_MISSING_WAKEUP);
      }
    }
    if (mp_delete(&blocked, &next))
      mp_count(&stats, PROF_STAT_DELETE_ERROR);
  }

  if (selected(c)) {
    struct blocked entry = {0};
    entry.start = now;
    entry.state = state;
    entry.key = stack_key(ctx, c, PROFILE_KIND_BLOCKED);
    if (mp_update(&blocked, &prev, &entry, BPF_ANY))
      mp_count(&stats, PROF_STAT_BLOCKED_INSERT_ERROR);
  }
  return 0;
}

SEC("tracepoint/sched/sched_wakeup")
int profile_wake(void *ctx) {
  struct profile_config *c = pcfg();
  if (!c)
    return 0;
  u32 pid = 0;
  if (mp_read(ctx, c->wake_pid, &pid, 4))
    return 0;
  struct blocked *b = mp_lookup(&blocked, &pid);
  if (b && !b->wake)
    b->wake = mp_now();
  return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int profile_exit(void *ctx) {
  u32 pid = (u32)mp_pid();
  if (mp_lookup(&blocked, &pid)) {
    if (mp_delete(&blocked, &pid))
      mp_count(&stats, PROF_STAT_DELETE_ERROR);
    mp_count(&stats, PROF_STAT_ABANDONED_THREAD);
  }
  if (mp_lookup(&active, &pid))
    mp_delete(&active, &pid);
  return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";

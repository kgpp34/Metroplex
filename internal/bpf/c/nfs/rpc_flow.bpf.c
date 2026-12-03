/* NFS RPC in-flight lifecycle and approximate SUNRPC transport cache probes.
 * Tracks sunrpc:rpc_request through sunrpc:rpc_task_end (or kprobe/rpc_exit_task
 * when rpc_task_end is absent) and emits slow RPC completions via perf events.
 */
#include "../include/probe.h"

struct flow_key {
  u32 task, client;
};

struct flow {
  u64 start_ns, last_ns, origin;
  u64 sleeps, wakeups, reentries;
  s32 version, status;
  char procedure[64];
};

struct flow_config {
  u32 request_task, request_client, request_version, program, procedure, prefix;
  u32 done_task, done_client, done_status, sleep_task, sleep_client, wake_task,
      wake_client, status_task, status_client, status_value;
  u32 transport_xid, transport_status, transport_addr, transport_port,
      transport_prefix;
  u32 unused;
  u64 slow_ns;
  u32 arg0, task_id, task_client, client_id, task_status, task_id_size;
};

struct flow_event {
  u64 kind, end_ns;
  struct flow_key key;
  struct flow value;
};

struct transport_key {
  u32 xid;
  char peer[64], port[16];
};

struct transport_value {
  u64 first, last, sends, timeouts;
};

enum flow_stat {
  FLOW_STAT_STARTED = 0,
  FLOW_STAT_IDENTITY_ERROR = 1,
  FLOW_STAT_REENTRY = 2,
  FLOW_STAT_START_ERROR = 3,
  FLOW_STAT_UNTRACKED_END = 4,
  FLOW_STAT_COMPLETED = 5,
  FLOW_STAT_NEGATIVE_STATUS = 6,
  FLOW_STAT_OUTPUT_ERROR = 7,
  FLOW_STAT_DELETE_ERROR = 8,
  FLOW_STAT_XPRT_READ_ERROR = 9,
  FLOW_STAT_XPRT_CACHE_ERROR = 10,
  FLOW_STAT_XPRT_TRANSMITS = 11,
  FLOW_STAT_XPRT_TIMERS = 12,
};

struct map_def SEC("maps") config = {
    BPF_MAP_TYPE_ARRAY, 4, sizeof(struct flow_config), 1, 0};
struct map_def SEC("maps") pending = {
    BPF_MAP_TYPE_HASH, 8, sizeof(struct flow), 8192, 0};
/* Diagnostic LRU cache, not a cumulative ledger; eviction is explicitly approximate. */
struct map_def SEC("maps") peers = {
    BPF_MAP_TYPE_LRU_HASH, sizeof(struct transport_key),
    sizeof(struct transport_value), 4096, 0};
struct map_def SEC("maps") events = {BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 1, 0};
struct map_def SEC("maps") stats = {BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 16, 0};

INLINE struct flow_config *cfg(void) {
  u32 k = 0;
  return mp_lookup(&config, &k);
}

INLINE int flow_id(void *ctx, struct flow_key *k, u32 task, u32 client) {
  return mp_read(ctx, task, &k->task, 4) || mp_read(ctx, client, &k->client, 4);
}

SEC("tracepoint/sunrpc/rpc_request")
int trace_rpc_start(void *ctx) {
  struct flow_config *c = cfg();
  if (!c)
    return 0;
  struct flow_key k = {0};
  struct flow v = {0};
  char program[32] = {0};
  u16 len = 0;
  struct string_field p = {c->program, c->prefix, 32},
                      proc = {c->procedure, c->prefix, 64};
  if (flow_id(ctx, &k, c->request_task, c->request_client) ||
      mp_read(ctx, c->request_version, &v.version, 4) ||
      read_rpc_string(ctx, &p, program, &len) || len != 3 ||
      program[0] != 'n' || program[1] != 'f' || program[2] != 's')
    return 0;
  if ((v.version != 3 && v.version != 4) ||
      read_rpc_string(ctx, &proc, v.procedure, &len) || !len) {
    mp_count(&stats, FLOW_STAT_IDENTITY_ERROR);
    return 0;
  }

  struct flow *old = mp_lookup(&pending, &k);
  if (old) {
    /* Reentry can be a retry or a missed-end/ID reuse; do not claim an exact
     * association. */
    old->start_ns = 0;
    old->last_ns = mp_now();
    __sync_fetch_and_add(&old->reentries, 1);
    mp_count(&stats, FLOW_STAT_REENTRY);
    return 0;
  }
  v.start_ns = v.last_ns = mp_now();
  v.origin = mp_pid();
  if (mp_update(&pending, &k, &v, BPF_NOEXIST))
    mp_count(&stats, FLOW_STAT_START_ERROR);
  else
    mp_count(&stats, FLOW_STAT_STARTED);
  return 0;
}

INLINE int flow_done(void *ctx, struct flow_key *key, s32 status, int known) {
  struct flow_config *c = cfg();
  if (!c)
    return 0;
  struct flow *v = mp_lookup(&pending, key);
  if (!v) {
    mp_count(&stats, FLOW_STAT_UNTRACKED_END);
    return 0;
  }
  struct flow_event e = {0};
  e.kind = 1;
  e.end_ns = mp_now();
  e.key = *key;
  e.value = *v;
  e.value.status = status;
  if (known) {
    e.kind |= 2;
    if (status < 0)
      mp_count(&stats, FLOW_STAT_NEGATIVE_STATUS);
  } else {
    mp_count(&stats, FLOW_STAT_IDENTITY_ERROR);
  }
  mp_count(&stats, FLOW_STAT_COMPLETED);
  if (v->start_ns && e.end_ns >= v->start_ns &&
      e.end_ns - v->start_ns >= c->slow_ns) {
    if (mp_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e)))
      mp_count(&stats, FLOW_STAT_OUTPUT_ERROR);
  }
  if (mp_delete(&pending, key))
    mp_count(&stats, FLOW_STAT_DELETE_ERROR);
  return 0;
}

SEC("tracepoint/sunrpc/rpc_task_end")
int trace_rpc_done(void *ctx) {
  struct flow_config *c = cfg();
  if (!c)
    return 0;
  struct flow_key k = {0};
  if (flow_id(ctx, &k, c->done_task, c->done_client))
    return 0;
  s32 status = 0;
  int known = !mp_read(ctx, c->done_status, &status, 4);
  return flow_done(ctx, &k, status, known);
}

INLINE int task_read(u64 ptr, u32 off, void *out, u32 size) {
  if (!ptr || off > 65536 - size)
    return -1;
  return bpf_probe_read(out, size, (void *)(ptr + off));
}

/* Fallback exit probe for kernels (such as Linux 4.19) lacking rpc_task_end. */
SEC("kprobe/rpc_exit_task")
int trace_rpc_done_kprobe(void *ctx) {
  struct flow_config *c = cfg();
  if (!c || c->arg0 > 512)
    return 0;
  u64 task = 0, client = 0;
  struct flow_key k = {0};
  s32 status = 0;
  if (bpf_probe_read(&task, 8, mp_ctx_ptr(ctx, c->arg0)) ||
      task_read(task, c->task_client, &client, 8) ||
      task_read(client, c->client_id, &k.client, 4)) {
    mp_count(&stats, FLOW_STAT_IDENTITY_ERROR);
    return 0;
  }
  if (c->task_id_size == 2) {
    u16 id = 0;
    if (task_read(task, c->task_id, &id, 2)) {
      mp_count(&stats, FLOW_STAT_IDENTITY_ERROR);
      return 0;
    }
    k.task = id;
  } else if (c->task_id_size == 4) {
    if (task_read(task, c->task_id, &k.task, 4)) {
      mp_count(&stats, FLOW_STAT_IDENTITY_ERROR);
      return 0;
    }
  } else {
    return 0;
  }
  int known = !task_read(task, c->task_status, &status, 4);
  return flow_done(ctx, &k, status, known);
}

SEC("tracepoint/sunrpc/rpc_task_sleep")
int trace_rpc_sleep(void *ctx) {
  struct flow_config *c = cfg();
  if (!c)
    return 0;
  struct flow_key k = {0};
  if (flow_id(ctx, &k, c->sleep_task, c->sleep_client))
    return 0;
  struct flow *v = mp_lookup(&pending, &k);
  if (v) {
    __sync_fetch_and_add(&v->sleeps, 1);
    v->last_ns = mp_now();
  }
  return 0;
}

SEC("tracepoint/sunrpc/rpc_task_wakeup")
int trace_rpc_wake(void *ctx) {
  struct flow_config *c = cfg();
  if (!c)
    return 0;
  struct flow_key k = {0};
  if (flow_id(ctx, &k, c->wake_task, c->wake_client))
    return 0;
  struct flow *v = mp_lookup(&pending, &k);
  if (v) {
    __sync_fetch_and_add(&v->wakeups, 1);
    v->last_ns = mp_now();
  }
  return 0;
}

SEC("tracepoint/sunrpc/rpc_call_status")
int trace_rpc_status(void *ctx) {
  struct flow_config *c = cfg();
  if (!c)
    return 0;
  struct flow_key k = {0};
  if (flow_id(ctx, &k, c->status_task, c->status_client))
    return 0;
  struct flow *v = mp_lookup(&pending, &k);
  if (v)
    mp_read(ctx, c->status_value, &v->status, 4);
  return 0;
}

INLINE int transport(void *ctx, int timer) {
  mp_count(&stats, timer ? FLOW_STAT_XPRT_TIMERS : FLOW_STAT_XPRT_TRANSMITS);
  struct flow_config *c = cfg();
  if (!c)
    return 0;
  struct transport_key k = {0};
  u16 len = 0;
  struct string_field a = {c->transport_addr, c->transport_prefix, 64},
                      p = {c->transport_port, c->transport_prefix, 16};
  if (mp_read(ctx, c->transport_xid, &k.xid, 4) ||
      read_rpc_string(ctx, &a, k.peer, &len) ||
      read_rpc_string(ctx, &p, k.port, &len)) {
    mp_count(&stats, FLOW_STAT_XPRT_READ_ERROR);
    return 0;
  }
  struct transport_value *v = mp_lookup(&peers, &k);
  if (!v) {
    struct transport_value zero = {0};
    zero.first = mp_now();
    mp_update(&peers, &k, &zero, BPF_NOEXIST);
    v = mp_lookup(&peers, &k);
  }
  if (!v) {
    mp_count(&stats, FLOW_STAT_XPRT_CACHE_ERROR);
    return 0;
  }
  v->last = mp_now();
  if (timer)
    __sync_fetch_and_add(&v->timeouts, 1);
  else
    __sync_fetch_and_add(&v->sends, 1);
  return 0;
}

SEC("tracepoint/sunrpc/xprt_transmit")
int trace_transport_send(void *ctx) { return transport(ctx, 0); }

SEC("tracepoint/sunrpc/xprt_timer")
int trace_transport_timer(void *ctx) { return transport(ctx, 1); }

char __license[] SEC("license") = "Dual MIT/GPL";

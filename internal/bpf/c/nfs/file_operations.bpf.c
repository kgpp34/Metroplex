/* NFS file operation kprobe/kretprobe and tracepoint probes.
 * Tracks per-device latency and I/O size histograms and emits slow events.
 * Struct field offsets and pt_regs offsets are supplied at load time via config.
 */
#include "../include/probe.h"

/* Linux kernel -EIOCBQUEUED return value indicating deferred async I/O. */
#define EIOCBQUEUED 529

struct io_config {
  u32 ki_file, ki_pos, file_inode, inode_ino, inode_sb, sb_dev, iter_count,
      arg0, arg1, return_reg;
  u64 slow_ns;
};

struct metadata_config {
  u32 dev, inode, result, enabled, result_size, unsigned_error;
};

struct io_key {
  u64 id;
  u32 op, reserved;
};

struct io_event {
  u64 start_ns, end_ns, id, inode, offset, requested;
  s64 result;
  u32 dev, op, flags, reserved;
  char comm[16];
  u64 reserved_tail;
};

_Static_assert(sizeof(struct io_event) == 96, "file operation ABI");

struct histogram_key {
  u32 dev, op, outcome, bucket;
};

enum io_stat {
  IO_STAT_STARTED = 0,
  IO_STAT_META_READ_ERROR = 1,
  IO_STAT_START_CONFLICT = 2,
  IO_STAT_START_ERROR = 3,
  IO_STAT_UNTRACKED_RETURN = 4,
  IO_STAT_COMPLETED = 5,
  IO_STAT_NEGATIVE_RETURN = 6,
  IO_STAT_HISTOGRAM_ERROR = 7,
  IO_STAT_DEFERRED = 8,
  IO_STAT_OUTPUT_ERROR = 9,
  IO_STAT_DELETE_ERROR = 10,
  IO_STAT_ABANDONED = 11,
};

struct map_def SEC("maps") config = {
    BPF_MAP_TYPE_ARRAY, 4, sizeof(struct io_config), 1, 0};
struct map_def SEC("maps") metadata = {
    BPF_MAP_TYPE_ARRAY, 4, sizeof(struct metadata_config), 16, 0};
struct map_def SEC("maps") pending = {
    BPF_MAP_TYPE_HASH, sizeof(struct io_key), sizeof(struct io_event), 8192, 0};
struct map_def SEC("maps") histograms = {
    BPF_MAP_TYPE_PERCPU_HASH, sizeof(struct histogram_key), 8, 16384, 0};
struct map_def SEC("maps") events = {BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 1, 0};
struct map_def SEC("maps") stats = {BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 16, 0};

INLINE struct io_config *iocfg(void) {
  u32 k = 0;
  return mp_lookup(&config, &k);
}

INLINE u64 io_register(void *ctx, u32 offset) {
  u64 value = 0;
  if (offset <= 512)
    bpf_probe_read(&value, 8, mp_ctx_ptr(ctx, offset));
  return value;
}

INLINE s64 io_return(void *ctx) {
  struct io_config *c = iocfg();
  return c ? (s64)io_register(ctx, c->return_reg) : 0;
}

INLINE int object_read(u64 object, u32 offset, void *out, u32 size) {
  if (!object || offset > 65536 - size)
    return -1;
  return bpf_probe_read(out, size, (void *)(object + offset));
}

INLINE void io_save(struct io_event *e) {
  struct io_key key = {e->id, e->op, 0};
  struct io_event *old = mp_lookup(&pending, &key);
  if (old) {
    /* Invalidate overlapping entry so exit does not pair mismatched timestamps. */
    old->start_ns = 0;
    mp_count(&stats, IO_STAT_START_CONFLICT);
    return;
  }
  if (mp_update(&pending, &key, e, BPF_NOEXIST))
    mp_count(&stats, IO_STAT_START_ERROR);
  else
    mp_count(&stats, IO_STAT_STARTED);
}

INLINE int io_start(void *ctx, u32 op) {
  struct io_config *c = iocfg();
  if (!c)
    return 0;
  struct io_event e = {0};
  e.start_ns = mp_now();
  e.id = mp_pid();
  e.op = op;
  mp_comm(e.comm, 16);

  u64 file = 0, inode = 0, sb = 0;
  if (op == 1 || op == 2) {
    u64 ki = io_register(ctx, c->arg0), iter = io_register(ctx, c->arg1);
    if (object_read(ki, c->ki_file, &file, 8) ||
        object_read(ki, c->ki_pos, &e.offset, 8) ||
        object_read(iter, c->iter_count, &e.requested, 8))
      e.flags |= 1;
  } else if (op == 3 || op == 9) {
    file = io_register(ctx, c->arg1);
  } else {
    file = io_register(ctx, c->arg0);
  }

  if (object_read(file, c->file_inode, &inode, 8) ||
      object_read(inode, c->inode_ino, &e.inode, 8) ||
      object_read(inode, c->inode_sb, &sb, 8) ||
      object_read(sb, c->sb_dev, &e.dev, 4)) {
    e.flags |= 1;
    mp_count(&stats, IO_STAT_META_READ_ERROR);
  }
  io_save(&e);
  return 0;
}

INLINE void io_bucket(struct histogram_key *key, u64 value) {
  u64 zero = 0;
  u64 *v = mp_lookup(&histograms, key);
  if (!v) {
    mp_update(&histograms, key, &zero, BPF_NOEXIST);
    v = mp_lookup(&histograms, key);
  }
  if (v)
    __sync_fetch_and_add(v, value);
  else
    mp_count(&stats, IO_STAT_HISTOGRAM_ERROR);
}

INLINE void io_finish(void *ctx, u32 op, s64 result) {
  struct io_key key = {mp_pid(), op, 0};
  struct io_event *start = mp_lookup(&pending, &key);
  if (!start) {
    mp_count(&stats, IO_STAT_UNTRACKED_RETURN);
    return;
  }
  if (start->start_ns) {
    struct io_event e = *start;
    e.end_ns = mp_now();
    e.result = result;
    u64 duration = e.end_ns - e.start_ns;
    mp_count(&stats, IO_STAT_COMPLETED);

    /* Keep deferred async submissions (-EIOCBQUEUED) separate from completed I/O. */
    u32 outcome = ((op == 1 || op == 2) && result == -EIOCBQUEUED)
                      ? 2
                      : (result < 0 ? 1 : 0);
    if (outcome == 2) {
      e.flags |= 2;
      mp_count(&stats, IO_STAT_DEFERRED);
    } else if (outcome == 1) {
      mp_count(&stats, IO_STAT_NEGATIVE_RETURN);
    }

    struct histogram_key h = {e.dev, op, outcome, mp_log2_bucket(duration / 1000)};
    io_bucket(&h, 1);
    h.bucket = 32;
    io_bucket(&h, duration);

    if ((op == 1 || op == 2) && result > 0) {
      h.bucket = 33;
      io_bucket(&h, (u64)result);
    }
    if ((op == 1 || op == 2) && !(e.flags & 1)) {
      h.bucket = 34 + mp_log2_bucket(e.requested);
      io_bucket(&h, 1);
      h.bucket = 98;
      io_bucket(&h, e.requested);

      if (result >= 0) {
        h.bucket = 66 + mp_log2_bucket((u64)result);
        io_bucket(&h, 1);
        h.bucket = 99;
        io_bucket(&h, (u64)result);
      }
    }

    struct io_config *c = iocfg();
    if (c && duration >= c->slow_ns) {
      if (mp_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e)))
        mp_count(&stats, IO_STAT_OUTPUT_ERROR);
    }
  }
  if (mp_delete(&pending, &key))
    mp_count(&stats, IO_STAT_DELETE_ERROR);
}

#define IO_PROBES(name, op)                                                    \
  SEC("kprobe/" #name) int enter_##name(void *ctx) {                           \
    return io_start(ctx, op);                                                  \
  }                                                                            \
  SEC("kretprobe/" #name) int exit_##name(void *ctx) {                         \
    io_finish(ctx, op, io_return(ctx));                                        \
    return 0;                                                                  \
  }

IO_PROBES(nfs_file_read, 1)
IO_PROBES(nfs_file_write, 2)
IO_PROBES(nfs_file_open, 3)
IO_PROBES(nfs4_file_open, 9)
IO_PROBES(nfs_readdir, 7)

INLINE int metadata_start(void *ctx, u32 op) {
  u32 k = op;
  struct metadata_config *c = mp_lookup(&metadata, &k);
  if (!c || !c->enabled)
    return 0;
  struct io_event e = {0};
  e.start_ns = mp_now();
  e.id = mp_pid();
  e.op = op;
  e.flags = 4; /* nfs_fileid */
  if (op == 5 || op == 8)
    e.flags |= 8; /* nfs_directory_fileid */
  mp_comm(e.comm, 16);
  if (mp_read(ctx, c->dev, &e.dev, 4) || mp_read(ctx, c->inode, &e.inode, 8)) {
    mp_count(&stats, IO_STAT_META_READ_ERROR);
    return 0;
  }
  io_save(&e);
  return 0;
}

INLINE int metadata_finish(void *ctx, u32 op) {
  u32 k = op;
  struct metadata_config *c = mp_lookup(&metadata, &k);
  if (!c)
    return 0;
  u64 raw = 0;
  if (c->result_size == 4) {
    u32 value = 0;
    if (mp_read(ctx, c->result, &value, 4)) {
      mp_count(&stats, IO_STAT_META_READ_ERROR);
      return 0;
    }
    raw = c->unsigned_error ? (u64)value : (u64)(s64)(s32)value;
  } else if (c->result_size == 8) {
    if (mp_read(ctx, c->result, &raw, 8)) {
      mp_count(&stats, IO_STAT_META_READ_ERROR);
      return 0;
    }
  } else {
    mp_count(&stats, IO_STAT_META_READ_ERROR);
    return 0;
  }
  s64 result = (s64)raw;
  if (c->unsigned_error && raw > 0 && raw <= 0x7fffffffffffffffULL)
    result = -(s64)raw;
  io_finish(ctx, op, result);
  return 0;
}

#define META_PROBES(name, op)                                                  \
  SEC("tracepoint/nfs/" #name "_enter") int enter_##name(void *ctx) {          \
    return metadata_start(ctx, op);                                            \
  }                                                                            \
  SEC("tracepoint/nfs/" #name "_exit") int exit_##name(void *ctx) {            \
    return metadata_finish(ctx, op);                                           \
  }

META_PROBES(nfs_fsync, 4)
META_PROBES(nfs_lookup, 5)
META_PROBES(nfs_getattr, 6)
META_PROBES(nfs_atomic_open, 8)

/* Clean up in-flight file operations if a thread exits before returning. */
SEC("tracepoint/sched/sched_process_exit")
int io_task_exit(void *ctx) {
  u64 id = mp_pid();
#pragma unroll
  for (int op = 1; op < 10; op++) {
    struct io_key key = {id, op, 0};
    if (mp_lookup(&pending, &key)) {
      if (mp_delete(&pending, &key))
        mp_count(&stats, IO_STAT_DELETE_ERROR);
      mp_count(&stats, IO_STAT_ABANDONED);
    }
  }
  return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";

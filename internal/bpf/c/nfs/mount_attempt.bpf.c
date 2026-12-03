/* NFS mount(2) syscall and mount.nfs/mount.nfs4 helper lifecycle probes.
 * Native 64-bit syscall tracepoint layout is validated by userspace before load.
 */
#include "../include/probe.h"

/* Linux mount(2) flags for non-NFS-mount VFS transitions filtered out early. */
#define MP_MS_REMOUNT 32ULL
#define MP_MS_BIND 4096ULL
#define MP_MS_MOVE 8192ULL
#define MP_MS_PROPAGATION (15ULL << 17)
#define MP_MS_FILTER_MASK                                                      \
  (MP_MS_REMOUNT | MP_MS_BIND | MP_MS_MOVE | MP_MS_PROPAGATION)

struct mount_event {
  u16 abi, size;
  u32 meta;
  u64 start_ns, end_ns, pid_tgid, mount_flags;
  s64 result;
  char fstype[8];
  u64 kind;
  char source[96], target[96];
};

_Static_assert(sizeof(struct mount_event) == 256, "mount event ABI");

struct helper_start {
  u64 start;
  s64 code;
  u64 known;
  char executable[96];
};

struct map_def SEC("maps") pending = {
    BPF_MAP_TYPE_HASH, 8, sizeof(struct mount_event), 1024, 0};
struct map_def SEC("maps") commands = {
    BPF_MAP_TYPE_HASH, 8, sizeof(struct helper_start), 1024, 0};
struct map_def SEC("maps") events = {BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 1, 0};
struct map_def SEC("maps") stats = {BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 16, 0};

enum mount_stat {
  ENTERED,
  FILTERED,
  TYPE_ERROR,
  STARTED,
  START_ERROR,
  CONFLICT,
  COMPLETED,
  NEGATIVE,
  ABANDONED,
  UNTRACKED,
  OUTPUT_ERROR,
  DELETE_ERROR,
  COMMAND_ERROR,
};

SEC("tracepoint/syscalls/sys_enter_mount")
int trace_mount_enter(void *ctx) {
  mp_count(&stats, ENTERED);
  u64 flags = 0, ptr = 0;
  if (mp_read(ctx, 40, &flags, 8)) {
    mp_count(&stats, TYPE_ERROR);
    return 0;
  }
  if (flags & MP_MS_FILTER_MASK) {
    mp_count(&stats, FILTERED);
    return 0;
  }

  struct mount_event e = {0};
  e.abi = 1;
  e.size = sizeof(e);
  e.mount_flags = flags;
  e.kind = 1;
  if (mp_read(ctx, 32, &ptr, 8) ||
      mp_user_string(e.fstype, 8, (void *)ptr) <= 0) {
    mp_count(&stats, TYPE_ERROR);
    return 0;
  }
  if (e.fstype[0] != 'n' || e.fstype[1] != 'f' || e.fstype[2] != 's' ||
      !((e.fstype[3] == 0) || (e.fstype[3] == '4' && e.fstype[4] == 0))) {
    mp_count(&stats, FILTERED);
    return 0;
  }

  e.pid_tgid = mp_pid();
  e.start_ns = mp_now();
  if (!mp_read(ctx, 16, &ptr, 8)) {
    long n = mp_user_string(e.source, 96, (void *)ptr);
    if (n <= 0)
      e.meta |= 1;
    if (n == 96)
      e.meta |= 2;
  } else {
    e.meta |= 1;
  }
  if (!mp_read(ctx, 24, &ptr, 8)) {
    long n = mp_user_string(e.target, 96, (void *)ptr);
    if (n <= 0)
      e.meta |= 4;
    if (n == 96)
      e.meta |= 8;
  } else {
    e.meta |= 4;
  }

  struct mount_event *old = mp_lookup(&pending, &e.pid_tgid);
  if (old) {
    old->start_ns = 0;
    mp_count(&stats, CONFLICT);
    return 0;
  }
  if (mp_update(&pending, &e.pid_tgid, &e, BPF_NOEXIST))
    mp_count(&stats, START_ERROR);
  else
    mp_count(&stats, STARTED);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_mount")
int trace_mount_exit(void *ctx) {
  u64 id = mp_pid();
  struct mount_event *start = mp_lookup(&pending, &id);
  if (!start) {
    mp_count(&stats, UNTRACKED);
    return 0;
  }
  if (start->start_ns) {
    struct mount_event e = *start;
    e.end_ns = mp_now();
    if (mp_read(ctx, 16, &e.result, 8))
      e.meta |= 32;
    else
      e.meta |= 16;
    mp_count(&stats, COMPLETED);
    if ((e.meta & 16) && e.result < 0)
      mp_count(&stats, NEGATIVE);
    if (mp_output(ctx, &events, BPF_F_CURRENT_CPU, &e, sizeof(e)))
      mp_count(&stats, OUTPUT_ERROR);
  }
  if (mp_delete(&pending, &id))
    mp_count(&stats, DELETE_ERROR);
  return 0;
}

/* Capture successful exec of mount.nfs / mount.nfs4, covering helper work
 * before mount(2) through main-thread exit. */
SEC("tracepoint/sched/sched_process_exec")
int trace_mount_exec(void *ctx) {
  u32 loc = 0;
  if (mp_read(ctx, 8, &loc, 4))
    return 0;
  u32 off = loc & 65535, len = loc >> 16;
  if (off < 20 || len < 10 || len > 96)
    return 0;

  struct helper_start h = {0};
  if (bpf_probe_read_str(h.executable, 96, mp_ctx_ptr(ctx, off)) <= 0)
    return 0;

  u32 base = 0;
#pragma unroll
  for (int i = 0; i < 96; i++) {
    if (h.executable[i] == '/')
      base = i + 1;
  }
  if (base > 85)
    return 0;
  char *p = &h.executable[base];
  if (p[0] != 'm' || p[1] != 'o' || p[2] != 'u' || p[3] != 'n' || p[4] != 't' ||
      p[5] != '.' || p[6] != 'n' || p[7] != 'f' || p[8] != 's' ||
      !((p[9] == 0) || (p[9] == '4' && p[10] == 0)))
    return 0;

  u64 id = mp_pid() >> 32;
  h.start = mp_now();
  if (mp_update(&commands, &id, &h, BPF_ANY))
    mp_count(&stats, COMMAND_ERROR);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_exit_group")
int trace_mount_exit_code(void *ctx) {
  u64 id = mp_pid() >> 32;
  struct helper_start *h = mp_lookup(&commands, &id);
  if (h) {
    u64 code = 0;
    if (!mp_read(ctx, 16, &code, 8)) {
      h->code = code & 255;
      h->known = 1;
    }
  }
  return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int trace_mount_task_exit(void *ctx) {
  u64 id = mp_pid();
  struct mount_event *e = mp_lookup(&pending, &id);
  if (e) {
    mp_count(&stats, ABANDONED);
    if (mp_delete(&pending, &id))
      mp_count(&stats, DELETE_ERROR);
  }
  /* Only finalize helper intervals when the process leader (TID == TGID) exits. */
  if ((u32)id != (u32)(id >> 32))
    return 0;

  u64 pid = id >> 32;
  struct helper_start *h = mp_lookup(&commands, &pid);
  if (h) {
    struct mount_event out = {0};
    out.abi = 1;
    out.size = sizeof(out);
    out.start_ns = h->start;
    out.end_ns = mp_now();
    out.pid_tgid = id;
    out.kind = 2;
    out.result = h->code;
    if (h->known)
      out.meta |= 16;
    __builtin_memcpy(out.source, h->executable, 96);
    if (mp_output(ctx, &events, BPF_F_CURRENT_CPU, &out, sizeof(out)))
      mp_count(&stats, OUTPUT_ERROR);
    if (mp_delete(&commands, &pid))
      mp_count(&stats, DELETE_ERROR);
  }
  return 0;
}

char __license[] SEC("license") = "Dual MIT/GPL";

# Metroplex

Metroplex is a Go and eBPF NFS client observability agent for Kubernetes nodes. It targets Linux x86_64 and ARM64 clusters (including Kylin V10 / Linux 4.19 kernels) and supports NFSv3 and NFSv4 workloads.

Metroplex continuously collects counters, latency distributions, and in-flight request state while keeping bounded slow-event history. For deep troubleshooting, it provides on-demand CPU, off-CPU, and runqueue stack profiling for a specific host PID. The codebase keeps `internal/bpf` isolated for probe assets, kernel type resolution, loading, and lifecycle management, while `internal/collector/nfs` owns NFS domain logic so future storage collectors can be added cleanly.

## Observation Scope

| Layer | Collected Data | Timing and Attribution Boundaries |
| --- | --- | --- |
| Mount lifecycle | Counts, duration histograms, return codes, in-flight count/oldest age, process-exit cleanup | Single native 64-bit `mount(2)` syscall plus successful `mount.nfs`/`mount.nfs4` exec-to-exit intervals. Bind, remount, move, and propagation operations are filtered out. |
| File operations | `read`/`write`/`open`/`readdir`, `fsync`/`lookup`/`getattr`/`atomic_open`; latency and size histograms, completed bytes, slow events | NFS client function boundaries; exact coverage adapts to available symbols, BTF, and tracepoint formats. `-EIOCBQUEUED` is tracked separately as deferred submission. |
| RPC | NFSv3/v4 operation counts, `backlog`/`rtt`/`execute` histograms, request-to-exit lifecycle, sleep/wakeup counts, negative statuses, in-flight requests and oldest age | NFS RPC call boundaries; NFSv4 procedure names do not expand individual `COMPOUND` sub-operations. Request reentry marks association as uncertain. |
| Async data path | `read`/`write`/`commit` submit and completion counts, requested bytes, non-zero status, `stable` mode | Aggregated per device; completion worker PIDs are not attributed as application callers, and concurrent requests are not paired by inode/offset. |
| Mount baseline | `mountinfo`/`mountstats`, NAS server/export ID, protocol/options, per-op RPC counts/throughput/retransmissions/cumulative latency and deltas | Deduplicated by kernel superblock device across mount namespaces while retaining aliases; detects counter resets and unmounts. |
| Host context | CPU ticks, memory, load average, network interface bytes, host TCP counters, and agent self-metrics (CPU/RSS/FDs/goroutines) | TCP counters reflect host/netns background activity and cannot be directly attributed to a specific NFS retry. |
| Kubernetes metadata | Node Pods, containers, PVC/PV, NFS/CSI volume config; target Pod candidates for mount paths | PID/cgroup lookups at event-consumption time are marked as candidates (PID reuse is unverified); shared volumes retain all candidate Pods. |
| On-demand profiling | Per-PID CPU sampling, blocked time, runqueue wait, and unclassified off-CPU time; kernel and optional user stacks, folded stacks, SVG flamegraphs | Restricted to observed NFS function windows by default; async completions outside the window are excluded. Per-thread wait totals are not additive into single-request latency. |
| Upper-layer volume timing | Optional import of kubelet and CSI driver/sidecar operation duration metrics | Requires explicit metrics endpoints; preserves source prefixes and never aliases them as kernel mount latency or full Pod startup time. |

Unavailable or degraded capabilities are explicitly reported as `unavailable` or `incomplete` rather than silent zeros. Permission failures, tracepoint format mismatches, missing BTF, map exhaustion, perf buffer drops, decode failures, and unavailable kretprobe miss counters are all surfaced via status and quality metrics.

## Build and Release

Go dependencies are pinned in `go.mod`. Compiling BPF objects requires Clang with the `bpfel` target. Runtime nodes only need the compiled binary and `.bpf.o` files—no source tree, Clang, or kernel headers are required on target hosts.

```bash
make bpf
make build
make release
```

`artifacts/release/metroplex-linux-amd64.tar.gz` and `artifacts/release/metroplex-linux-arm64.tar.gz` bundle static binaries, compiled BPF objects, `README.md`, and Kubernetes manifests under `deploy/`.

Supported targets are native 64-bit little-endian `x86_64` and `aarch64` Linux kernels. Compat 32-bit `mount` syscalls, big-endian ARM, and loading probes under QEMU user-mode emulation are not supported.

### Container Images

```bash
# Build from source
docker build -t metroplex:local .

# Build a minimal scratch image from prebuilt release artifacts
docker build -f Dockerfile.runtime -t metroplex:local artifacts/release

# Multi-architecture build (requires a configured buildx builder)
docker buildx build --platform linux/amd64,linux/arm64 -t REGISTRY/metroplex:VERSION .
```

Building from source requires access to base images, Debian packages, and Go modules. For air-gapped clusters, build and push/import images from a connected build environment.

## Running on a Node

Validate on an approved test node first. Linux 4.19 typically requires root / `CAP_SYS_ADMIN` (plus `CAP_SYS_RESOURCE` or sufficient `RLIMIT_MEMLOCK`). Containerized deployment additionally requires `hostPID`, read-only host `/proc`, and a mounted `tracefs`.

```bash
./metroplex doctor --bpf-dir ./bpf
./metroplex discover
./metroplex agent --bpf-dir ./bpf --listen 127.0.0.1:9436

curl http://127.0.0.1:9436/readyz
curl http://127.0.0.1:9436/metrics
curl http://127.0.0.1:9436/api/v1/status
```

`doctor` checks kernel capabilities, tracepoint formats, BTF availability, and ELF parsing without attaching probes. `agent` loads each collector independently; failures degrade gracefully and retry on a backoff timer.

Defaults:
- Snapshot interval: `5s` (`1s..60s`)
- Slow-event threshold: `100ms`
- Detailed event ring buffer: `512` events
- Readiness requirement (`--require`): `mounts` by default; tighten with `--require=mounts,mount,rpc_metrics,rpc_flow,file_operations,data_path` as needed.
- `--snapshot-timeout` is a cooperative userspace deadline and cannot interrupt uninterruptible kernel procfs reads.
- Bounded limits: up to `256` mount namespaces, `32768` processes, `256` NFS filesystems, `4096` mount aliases, and `50000` Prometheus time series (each histogram bucket, sum, and count counts against the budget). Run `metroplex agent --help` for all flags.

### External Kernel BTF

Imported external BTF files are stored with an accompanying `manifest.json` (for example under `artifacts/kernels/<arch>/<release>/<sha256>/`). Copy the entire directory to the matching target node and pass `--btf`:

```bash
./metroplex agent --bpf-dir ./bpf --btf /opt/metroplex/kernel/vmlinux.btf
```

Metroplex verifies the manifest architecture, exact kernel release, and SHA-256 checksum before reading struct offsets. BTF is used by kprobe-based file operation probes and the `rpc_exit_task` fallback when `sunrpc:rpc_task_end` is absent. Architecture-specific BTF files are never reused across architectures. Without BTF, matching tracepoints and `mountstats` continue to operate while struct-dependent probes degrade explicitly.

### RPC Latency Time Units

The three duration fields in `sunrpc:rpc_stats_latency` are exported as `metroplex_nfs_rpc_latency_raw` by default because target kernel units must be verified per kernel build before converting to seconds. Once verified for a target kernel, pass `--rpc-time-unit=us` or `--rpc-time-unit=ns` to export `metroplex_nfs_rpc_latency_seconds`.

NFSv3 `proto=tcp,mountproto=udp` distinguishes data RPC transport (`proto`) from mount negotiation (`mountproto`); NFSv4 does not use the separate v3 MOUNT protocol.

### Mount Timing Boundaries

Kernel mount metrics cover single `mount(2)` calls entering the probe after agent startup. Pre-existing blocked calls have no observed start timestamp and are not backfilled; existing mounts appear in discovery. Helper metrics cover `mount.nfs`/`mount.nfs4` from successful `exec` to main-thread exit, excluding parent setup, failed `exec`, outer retries, and backgrounded (`bg`) child work. Exit codes are marked `unknown` when terminated by signals such as `SIGKILL`. The newer mount API (`fsopen`/`fsmount`/`move_mount`) is not yet covered.

Syscall and helper scopes are kept separate and should not be summed. For Kubernetes volume preparation latency, configure explicit kubelet/CSI metrics endpoints:

```bash
./metroplex agent --bpf-dir ./bpf \
  --kubelet-metrics-url https://NODE:10250/metrics \
  --csi-metrics-url http://DRIVER:PORT/metrics \
  --source-ca /path/ca.crt --source-token-file /path/token
```

Only supported storage operation timing metrics are imported with source prefixes preserved.

## On-Demand Diagnostics

```bash
./metroplex mount --bpf-dir ./bpf --duration 30s
./metroplex rpc --help
./metroplex profile --bpf-dir ./bpf --pid HOST_PID --mode offcpu --duration 10s --output ./profile-output
./metroplex profile --bpf-dir ./bpf --pid HOST_PID --mode cpu --duration 10s --user-stacks
```

Profiling defaults to observed NFS function windows (`--nfs-only=true`), `49 Hz` sampling (max `199 Hz`), and `1s..60s` duration. Writing `--output` requires an empty directory and produces `profile.json`, separate `.folded` files per unit (`cpu_samples`, `blocked_nanoseconds`, `runqueue_nanoseconds`, `offcpu_unclassified_nanoseconds`), and standalone `.svg` flamegraphs. User-space stack unwinding depends on frame pointers or unwindable layouts; missing stacks and unresolved frames are reported in quality fields.

### HTTP Endpoints

- Monitoring: `GET /metrics`, `GET /healthz`, `GET /readyz`
- Diagnostics (loopback-only by default, or Bearer token when `--diagnostic-token-file` is set):
  - `GET /api/v1/status`
  - `GET /api/v1/events`
  - `POST /api/v1/profile?pid=PID&mode=offcpu&seconds=10` (requires `--enable-profile-api`; single concurrent profile per agent; supports `user_stacks=1` and `nfs_only=0`)

Prometheus labels intentionally exclude high-cardinality fields such as PID, filename, full path, and Pod UID.

## Kubernetes Deployment

Manifests under `deploy/`:
- `deploy/daemonset.yaml`: Namespace, ServiceAccount, read-only metadata RBAC, DaemonSet, and Service.
- `deploy/service-monitor.yaml`: Optional Prometheus Operator `ServiceMonitor`.
- `deploy/alerts.yaml`: Prometheus alerting rules.
- `deploy/grafana-dashboard.json`: Grafana dashboard (select your Prometheus datasource on import).

Replace `metroplex:local` with your registry image before deploying. The DaemonSet uses `hostNetwork`, `hostPID`, and `privileged: true` for Linux 4.19 compatibility. Create optional Secret `metroplex-diagnostic-token` (key `token`) to enable authenticated diagnostic API access.

On older nodes where tracefs is mounted at `/sys/kernel/debug/tracing`, update the `tracing` hostPath volume source accordingly while keeping the container mountPath at `/sys/kernel/tracing`. For external BTF, mount the full directory containing both `vmlinux.btf` and `manifest.json` read-only and pass `--btf`.

On clean `SIGTERM`, the agent stops probes, drains buffered events, and closes BPF file descriptors without affecting NFS mounts.

## Testing and Verification

```bash
make fmt-check
make vet
make test
bash scripts/validate-docker.sh

# Full Linux integration lab (requires Docker, privileged NFS support, and a Debian/Clang image):
METROPLEX_LAB_IMAGE=debian:bookworm-slim bash scripts/test-integration.sh
```

### Verification Matrix and Known Limits

- **Portable unit & race tests**: Covered via `make test` (`go test -race ./...` and Python BTF tool tests under `tests/`).
- **Linux unit & real-NFS integration**: `scripts/test-integration.sh` runs an isolated container with `nfs-ganesha` (MEM FSAL), mounts NFSv3 (`proto=tcp,mountproto=udp`) and NFSv4.1 (`proto=tcp`), compiles BPF objects, and runs Linux unit and `-tags=integration` suites (mount lifecycle, RPC latency ftrace reconciliation, BTF `rpc_exit_task` fallback, file operations, data path, profiling, and full agent HTTP/lifecycle checks), then unmounts cleanly before removing the container.
- **Target kernel acceptance**: Local LinuxKit/generic Linux test results do **not** constitute production acceptance for Kylin 4.19 x86_64, target ARM64 kernels, real NAS backends, or Kubernetes 1.23 clusters. External BTF artifacts can be verified offline via `scripts/check-kernel-artifacts.py`, while runtime verifier, attach, stack unwinding, and overhead budgets must be validated on representative target nodes.
- **Out of scope for v1**: `mmap` page-fault paths, AIO final completion, NFSv4 state recovery/delegations, NLM locks, pNFS/multipath, and NAS server-side profiling.

## Repository Layout

```text
cmd/metroplex/             CLI entrypoint (agent, mount, rpc, profile, discover, doctor, version)
internal/agent/            Daemon lifecycle, collector reconciliation, HTTP server, Prometheus export
internal/bpf/              eBPF loaders, tracepoint/BTF layout validation, perf streams, and C probes under c/
internal/collector/host/   Host CPU, memory, load, network, and TCP procfs snapshots
internal/collector/nfs/    Mount discovery, mountinfo/mountstats parsing, delta/reset tracking, RPC streaming
internal/collector/storage/Optional kubelet/CSI metrics scraping and filtering
internal/metadata/         In-cluster Kubernetes Pod/PVC/PV inventory
internal/metrics/          Bounded Prometheus registry and text exposition
internal/profile/          Kernel/user symbol resolution, folded stacks, and SVG flamegraph generation
deploy/                    Kubernetes manifests, ServiceMonitor, alert rules, and Grafana dashboard
scripts/                   BPF build, release packaging, host evidence collection, BTF import, and lab scripts
tests/                     Unit tests for Python BTF inspection and import tooling
```

Local working directories (`evidence/`, `artifacts/`, and `docs/`) are excluded from version control via `.gitignore`.

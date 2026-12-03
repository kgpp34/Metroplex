//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"metroplex.local/metroplex/internal/bpf"
	"metroplex.local/metroplex/internal/collector/host"
	"metroplex.local/metroplex/internal/collector/nfs"
	"metroplex.local/metroplex/internal/collector/storage"
	"metroplex.local/metroplex/internal/metadata"
	"metroplex.local/metroplex/internal/metrics"
)

// New validates cfg, applies safe defaults, and initializes an Agent without
// starting collectors or binding the HTTP listener.
func New(cfg Config, logger *slog.Logger) (*Agent, error) {
	if logger == nil {
		return nil, fmt.Errorf("logger required")
	}
	if cfg.Interval == 0 {
		cfg.Interval = 5 * time.Second
	}
	if cfg.Interval < time.Second || cfg.Interval > time.Minute {
		return nil, fmt.Errorf("interval must be 1s..60s")
	}
	if cfg.RetryInterval == 0 {
		cfg.RetryInterval = 10 * time.Second
	}
	if cfg.SnapshotTimeout == 0 {
		cfg.SnapshotTimeout = 5 * time.Second
	}
	if cfg.SlowThreshold == 0 {
		cfg.SlowThreshold = 100 * time.Millisecond
	}
	if cfg.SnapshotTimeout < 0 || cfg.SnapshotTimeout > time.Minute || cfg.RetryInterval < time.Second || cfg.SlowThreshold < 0 {
		return nil, fmt.Errorf("invalid snapshot timeout, retry interval or slow threshold")
	}
	if cfg.MaxOperations == 0 {
		cfg.MaxOperations = 128
	}
	if cfg.MaxOperations < 1 || cfg.MaxOperations > 512 {
		return nil, fmt.Errorf("max operations must be 1..512")
	}
	if cfg.MaxPending == 0 {
		cfg.MaxPending = 8192
	}
	if cfg.MaxPending < 1 || cfg.MaxPending > 65536 {
		return nil, fmt.Errorf("max pending must be 1..65536")
	}
	if cfg.BufferPages == 0 {
		cfg.BufferPages = 8
	}
	if cfg.BufferPages < 1 || cfg.BufferPages > 64 || cfg.BufferPages&(cfg.BufferPages-1) != 0 {
		return nil, fmt.Errorf("invalid buffer pages")
	}
	if cfg.EventLimit == 0 {
		cfg.EventLimit = 512
	}
	if cfg.EventLimit < 1 || cfg.EventLimit > 4096 {
		return nil, fmt.Errorf("event limit must be 1..4096")
	}
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = "/proc"
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:9436"
	}
	if cfg.Node == "" {
		cfg.Node, _ = os.Hostname()
	}
	if cfg.RPCUnit == "" {
		cfg.RPCUnit = "raw"
	}
	if cfg.RPCUnit != "raw" && cfg.RPCUnit != "us" && cfg.RPCUnit != "ns" {
		return nil, fmt.Errorf("rpc unit must be raw, us or ns")
	}
	for _, name := range cfg.Required {
		switch name {
		case "mounts", "host", "mount", "rpc_metrics", "rpc_flow", "file_operations", "data_path", "kubernetes", "kubelet_timing", "csi_timing":
		default:
			return nil, fmt.Errorf("unknown required collector %q", name)
		}
	}

	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return nil, err
	}

	a := &Agent{
		cfg:          cfg,
		log:          logger,
		registry:     metrics.New(50000),
		events:       []Event{},
		previous:     map[string]nfs.Baseline{},
		retry:        map[string]time.Time{},
		failures:     make(chan readerFailure, 8),
		external:     map[string]*storage.Scraper{},
		externalText: map[string][]byte{},
		state: State{
			Schema:         1,
			Node:           cfg.Node,
			StartedAt:      time.Now(),
			Kernel:         unix.ByteSliceToString(u.Release[:]),
			Architecture:   unix.ByteSliceToString(u.Machine[:]),
			RPCUnit:        cfg.RPCUnit,
			Components:     map[string]Component{},
			Transport:      []bpf.RPCTransport{},
			FileOperations: map[string]string{},
			Events:         []Event{},
		},
	}

	for kind, endpoint := range map[string]string{"kubelet": cfg.KubeletURL, "csi": cfg.CSIMetricsURL} {
		if endpoint == "" {
			continue
		}
		source, err := storage.New(endpoint, kind, cfg.SourceCAFile, cfg.SourceTokenFile, cfg.SourceInsecure)
		if err != nil {
			return nil, err
		}
		a.external[kind+"_timing"] = source
	}
	return a, nil
}

// Run starts collectors, serves HTTP endpoints, and blocks until ctx is canceled
// or the HTTP server returns a fatal error. All probes and FDs are released on exit.
func (a *Agent) Run(ctx context.Context) (resultErr error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() {
		cancel()
		a.workers.Wait()
		for _, source := range a.external {
			source.Client.CloseIdleConnections()
		}
		if a.kubernetes != nil {
			a.kubernetes.HTTP.CloseIdleConnections()
		}
		errs := []error{resultErr}
		if a.mount != nil {
			errs = append(errs, a.mount.Close())
		}
		if a.rpc != nil {
			errs = append(errs, a.rpc.Close())
		}
		if a.flow != nil {
			errs = append(errs, a.flow.Close())
		}
		if a.files != nil {
			errs = append(errs, a.files.Close())
		}
		if a.dataPath != nil {
			errs = append(errs, a.dataPath.Close())
		}
		resultErr = errors.Join(errs...)
	}()

	if a.cfg.Kubernetes {
		a.startKubernetesPoller(runCtx)
	}
	a.sample(runCtx)
	server, listener, err := a.httpServer(runCtx)
	if err != nil {
		return err
	}
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Serve(listener) }()

	ticker := time.NewTicker(a.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-runCtx.Done():
			shutdown, stop := context.WithTimeout(context.WithoutCancel(runCtx), 3*time.Second)
			err := server.Shutdown(shutdown)
			stop()
			if err != nil {
				_ = server.Close()
			}
			return err
		case err := <-serverErr:
			cancel()
			if errors.Is(err, context.Canceled) || errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case failure := <-a.failures:
			a.status(failure.name, failure.err)
			a.discard(failure.name)
		case <-ticker.C:
			a.sample(runCtx)
		}
	}
}

// discard closes a failed BPF collector session and schedules a retry.
func (a *Agent) discard(name string) {
	switch name {
	case "mount":
		if a.mount != nil {
			_ = a.mount.Close()
			a.mount = nil
		}
	case "rpc_flow":
		if a.flow != nil {
			_ = a.flow.Close()
			a.flow = nil
		}
	case "file_operations":
		if a.files != nil {
			_ = a.files.Close()
			a.files = nil
		}
	case "rpc_metrics":
		if a.rpc != nil {
			_ = a.rpc.Close()
			a.rpc = nil
		}
	case "data_path":
		if a.dataPath != nil {
			_ = a.dataPath.Close()
			a.dataPath = nil
		}
	}
	a.retry[name] = time.Now().Add(a.cfg.RetryInterval)
}

func (a *Agent) object(name string) string {
	return filepath.Join(a.cfg.BPFDir, name+".bpf.o")
}

// reconcile opens any unloaded eBPF collectors whose retry backoff has elapsed.
func (a *Agent) reconcile(ctx context.Context) {
	due := func(name string) bool {
		if ctx.Err() != nil || time.Now().Before(a.retry[name]) {
			return false
		}
		a.retry[name] = time.Now().Add(a.cfg.RetryInterval)
		return true
	}

	root := a.cfg.TraceFSRoot
	if root == "" {
		root, _ = bpf.TraceRoot()
	}

	if a.dataPath == nil && due("data_path") {
		s, err := bpf.OpenDataPath(a.object("data_path"), root)
		a.status("data_path", err)
		if err == nil {
			a.dataPath = s
		}
	}

	if a.mount == nil && due("mount") {
		object := bpf.MountObject(a.cfg.BPFDir)
		s, err := bpf.OpenNFSMount(bpf.NFSMountOptions{
			ObjectPath:  object,
			TraceFSRoot: root,
			MaxPending:  min(a.cfg.MaxPending, 4096),
			BufferPages: a.cfg.BufferPages,
			Helpers:     a.cfg.MountHelpers,
		})
		a.status("mount", err)
		if err == nil {
			a.mount = s
			a.startReader(ctx, "mount", s.Stream, func(data []byte) {
				event, err := bpf.DecodeNFSMountEvent(data)
				if err != nil {
					a.decodeError("mount")
					return
				}
				a.recordMount(event)
			})
		}
	}

	if a.rpc == nil && due("rpc_metrics") {
		s, err := bpf.OpenNFSRPCMetrics(bpf.NFSRPCMetricsOptions{
			ObjectPath:    a.object("rpc_metrics"),
			FormatPath:    filepath.Join(root, "events/sunrpc/rpc_stats_latency/format"),
			MaxOperations: a.cfg.MaxOperations,
		})
		a.status("rpc_metrics", err)
		if err == nil {
			a.rpc = s
		}
	}

	if a.flow == nil && due("rpc_flow") {
		s, err := bpf.OpenRPCFlow(bpf.RPCFlowOptions{
			BTFPath:       a.cfg.BTFPath,
			ObjectPath:    a.object("rpc_flow"),
			TraceFSRoot:   root,
			MaxPending:    a.cfg.MaxPending,
			BufferPages:   a.cfg.BufferPages,
			SlowThreshold: a.cfg.SlowThreshold,
		})
		a.status("rpc_flow", err)
		if err == nil {
			a.flow = s
			a.startReader(ctx, "rpc_flow", s.Stream, func(data []byte) {
				event, err := bpf.DecodeRPCFlowEvent(data)
				if err != nil {
					a.decodeError("rpc_flow")
					return
				}
				a.addEvent("rpc_slow", event, int(event.OriginPID), "", "")
			})
		}
	}

	if a.files == nil && due("file_operations") {
		s, err := bpf.OpenFileOperations(bpf.FileOperationsOptions{
			ObjectPath:    a.object("file_operations"),
			TraceFSRoot:   root,
			BTFPath:       a.cfg.BTFPath,
			MaxPending:    a.cfg.MaxPending,
			BufferPages:   a.cfg.BufferPages,
			SlowThreshold: a.cfg.SlowThreshold,
		})
		a.status("file_operations", err)
		if err == nil {
			a.files = s
			a.mu.Lock()
			a.state.FileOperations = s.Capabilities
			a.mu.Unlock()
			a.startReader(ctx, "file_operations", s.Stream, func(data []byte) {
				event, err := bpf.DecodeFileOperationEvent(data)
				if err != nil {
					a.decodeError("file_operations")
					return
				}
				device := ""
				if !event.MetadataIncomplete {
					device = formatDeviceID(event.Device)
				}
				a.addEvent("file_slow", event, int(event.PID), "", device)
			})
		}
	}
}

// sample runs one collection cycle across all active collectors, giving each
// collector its own cooperative snapshot timeout budget.
func (a *Agent) sample(ctx context.Context) {
	started := time.Now()
	defer a.exportSelf()
	a.reconcile(ctx)

	collectCtx, cancel := context.WithTimeout(ctx, a.cfg.SnapshotTimeout)
	defer func() { cancel() }()
	renew := func() {
		cancel()
		collectCtx, cancel = context.WithTimeout(ctx, a.cfg.SnapshotTimeout)
	}

	discovered, err := nfs.Discover(collectCtx, nfs.DiscoveryOptions{
		ProcRoot:      a.cfg.ProcRoot,
		AllNamespaces: a.cfg.AllNamespaces,
	})
	a.status("mounts", err)
	if err == nil {
		a.mu.RLock()
		inventory := a.state.Kubernetes
		a.mu.RUnlock()
		associateVolumes(discovered.Filesystems, inventory)
		a.previous = nfs.ApplyDeltas(discovered.Filesystems, a.previous, time.Now())
		a.mu.Lock()
		a.state.Discovery = discovered
		a.mu.Unlock()
		a.exportMounts(discovered)
	}

	hostSnapshot, err := host.Read(a.cfg.ProcRoot)
	a.status("host", err)
	if err == nil {
		a.mu.Lock()
		a.state.Host = hostSnapshot
		a.mu.Unlock()
		a.exportHost(hostSnapshot)
	}

	if a.rpc != nil {
		renew()
		snapshot, err := a.rpc.Snapshot(collectCtx)
		a.status("rpc_metrics", err)
		if err == nil {
			a.mu.Lock()
			a.state.RPCMetrics = snapshot
			a.mu.Unlock()
			a.exportRPC(snapshot)
		} else if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			a.discard("rpc_metrics")
		}
	}

	if a.mount != nil {
		renew()
		pending, err := a.mount.Pending(collectCtx)
		a.status("mount", err)
		if err == nil {
			a.mu.Lock()
			a.state.MountPending = pending
			a.mu.Unlock()
			a.exportMountPending(pending)
		}
		if counters, err := a.mount.Stats(); err == nil {
			a.exportCounters("mount", counters)
		}
	}

	if a.flow != nil {
		renew()
		pending, err := a.flow.Pending(collectCtx)
		a.status("rpc_flow", err)
		if err == nil {
			a.mu.Lock()
			a.state.RPCPending = pending
			a.mu.Unlock()
			a.exportRPCPending(pending)
		}
		if a.flow.TransportAvailable {
			transport, incomplete, err := a.flow.Transports(collectCtx)
			if err == nil {
				a.mu.Lock()
				a.state.Transport = transport
				a.state.TransportIncomplete = incomplete
				a.mu.Unlock()
			}
		}
		if counters, err := a.flow.Counters("stats", 16); err == nil {
			a.exportCounters("rpc_flow", counters)
		}
	}

	if a.files != nil {
		renew()
		histograms, err := a.files.Histograms(collectCtx)
		a.status("file_operations", err)
		if err == nil {
			a.exportFileHistograms(histograms)
		}
		if pending, incomplete, err := a.files.Pending(collectCtx); err == nil {
			a.registry.Set("metroplex_nfs_file_inflight_observed", "gauge", nil, float64(len(pending)))
			a.registry.Set("metroplex_nfs_file_inflight_snapshot_incomplete", "gauge", nil, boolFloat(incomplete))
		}
		if counters, err := a.files.Counters("stats", 16); err == nil {
			a.exportCounters("file_operations", counters)
		}
		missed, known := a.files.KretprobeMisses()
		a.registry.Set("metroplex_kretprobe_missed_available", "gauge", nil, boolFloat(known))
		if known {
			a.registry.Set("metroplex_kretprobe_missed_total", "counter", nil, float64(missed))
		}
	}

	if a.dataPath != nil {
		renew()
		counts, err := a.dataPath.Snapshot(collectCtx)
		a.status("data_path", err)
		if err == nil {
			for _, v := range counts {
				metric := "metroplex_nfs_data_path_events_total"
				if v.Metric == 1 {
					metric = "metroplex_nfs_data_path_requested_bytes_total"
				}
				stable := "unknown"
				if idx := int(v.Outcome >> 8); idx < len(dataPathStableMode) {
					stable = dataPathStableMode[idx]
				}
				phase := "unknown"
				if int(v.Phase) < len(bpf.DataPathPhases) {
					phase = bpf.DataPathPhases[v.Phase]
				}
				a.registry.Set(
					metric,
					"counter",
					metrics.Labels{
						"device":         formatDeviceID(v.Device),
						"phase":          phase,
						"nonzero_status": fmt.Sprint(v.Outcome&255 != 0),
						"stable":         stable,
					},
					float64(v.Value),
				)
			}
		} else if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			a.discard("data_path")
		}
		if a.dataPath != nil {
			if counters, err := a.dataPath.Counters("stats", 4); err == nil {
				for i, v := range counters {
					a.registry.Set("metroplex_data_path_quality_total", "counter", metrics.Labels{"index": fmt.Sprint(i)}, float64(v))
				}
			}
		}
	}

	for name, source := range a.external {
		sourceCtx, stop := context.WithTimeout(ctx, 4*time.Second)
		text, err := source.Read(sourceCtx)
		stop()
		a.status(name, err)
		a.mu.Lock()
		if err == nil {
			a.externalText[name] = text
		} else {
			delete(a.externalText, name)
		}
		a.mu.Unlock()
	}

	a.mu.Lock()
	a.state.SampledAt = time.Now()
	a.mu.Unlock()
	a.registry.Set("metroplex_collection_duration_seconds", "gauge", nil, time.Since(started).Seconds())
	a.registry.Set("metroplex_agent_uptime_seconds", "gauge", nil, time.Since(a.state.StartedAt).Seconds())
}

// startKubernetesPoller refreshes node-scoped Pod/PVC/PV metadata asynchronously
// every 30 seconds so API server latency never stalls the main metrics loop.
func (a *Agent) startKubernetesPoller(ctx context.Context) {
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		pollOnce := func() {
			if ctx.Err() != nil {
				return
			}
			started := time.Now()
			if a.kubernetes == nil {
				client, err := metadata.InCluster(a.cfg.Node)
				if err != nil {
					a.status("kubernetes", err)
					return
				}
				a.kubernetes = client
			}
			pollCtx, stop := context.WithTimeout(ctx, 8*time.Second)
			inventory, err := a.kubernetes.Poll(pollCtx)
			stop()
			a.status("kubernetes", err)
			if err == nil {
				a.mu.Lock()
				a.state.Kubernetes = inventory
				a.mu.Unlock()
			}
			a.registry.Set("metroplex_kubernetes_poll_duration_seconds", "gauge", nil, time.Since(started).Seconds())
		}

		pollOnce()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				pollOnce()
			}
		}
	}()
}

// startReader consumes perf records from stream in a background worker, draining
// buffered samples after Stop/Flush on shutdown or failure.
func (a *Agent) startReader(ctx context.Context, name string, stream *bpf.Stream, consume func([]byte)) {
	a.workers.Add(1)
	go func() {
		defer a.workers.Done()
		var failure error
		for {
			record, err := stream.Read(ctx)
			if err != nil {
				if ctx.Err() == nil {
					failure = err
				}
				break
			}
			if record.LostSamples > 0 {
				a.registry.Add("metroplex_perf_lost_samples_total", metrics.Labels{"collector": name}, float64(record.LostSamples))
				continue
			}
			consume(record.RawSample)
		}

		stopErr := stream.Stop()
		if stopErr == nil {
			if err := stream.Flush(); err == nil {
				drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				defer cancel()
				for {
					record, err := stream.Read(drain)
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						a.registry.Add("metroplex_drain_incomplete_total", metrics.Labels{"collector": name}, 1)
						break
					}
					if record.LostSamples > 0 {
						a.registry.Add("metroplex_perf_lost_samples_total", metrics.Labels{"collector": name}, float64(record.LostSamples))
					} else {
						consume(record.RawSample)
					}
				}
			} else {
				stopErr = err
			}
		}

		if failure != nil || stopErr != nil {
			select {
			case a.failures <- readerFailure{name: name, err: errors.Join(failure, stopErr)}:
			case <-ctx.Done():
			}
		}
	}()
}

func (a *Agent) decodeError(name string) {
	a.registry.Add("metroplex_decode_errors_total", metrics.Labels{"collector": name}, 1)
}

// addEvent enriches a diagnostic event with best-effort process/Pod/filesystem
// candidates and appends it to the bounded ring buffer.
func (a *Agent) addEvent(kind string, value any, pid int, targetUID, device string) {
	data, err := json.Marshal(value)
	if err != nil {
		a.decodeError(kind)
		return
	}
	identity := nfs.IdentifyProcess(a.cfg.ProcRoot, pid)
	event := Event{
		Kind:        kind,
		ObservedAt:  time.Now(),
		Data:        data,
		Process:     identity,
		Attribution: "entry_context; pod_candidate_from_unverified_pid_lookup",
	}
	if kind == "rpc_slow" {
		event.Attribution = "rpc_request_execution_context_only; pod_candidate_from_unverified_pid_lookup"
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if p, ok := a.state.Kubernetes.Pods[identity.PodUID]; ok {
		copyPod := p
		event.OriginPod = &copyPod
	}
	if p, ok := a.state.Kubernetes.Pods[targetUID]; ok {
		copyPod := p
		event.TargetPod = &copyPod
	}
	if device != "" {
		for _, fs := range a.state.Discovery.Filesystems {
			if fs.Device == device {
				event.Filesystem = fs.ID
				event.CandidatePodUIDs = append([]string{}, fs.PodUIDs...)
				break
			}
		}
	}
	if len(a.events) < a.cfg.EventLimit {
		a.events = append(a.events, event)
	} else {
		a.events[a.eventNext] = event
		a.eventNext = (a.eventNext + 1) % a.cfg.EventLimit
		a.registry.Add("metroplex_diagnostic_events_overwritten_total", nil, 1)
	}
}

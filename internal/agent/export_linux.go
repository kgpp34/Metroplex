//go:build linux

package agent

import (
	"fmt"
	"math"
	"strconv"

	"metroplex.local/metroplex/internal/bpf"
	"metroplex.local/metroplex/internal/collector/host"
	"metroplex.local/metroplex/internal/collector/nfs"
	"metroplex.local/metroplex/internal/metrics"
)

// Kernel internal syscall restart codes (linux/errno.h) are not user-visible failures.
const (
	errRestartSys    = -512
	errRestartNoIntr = -513
	errRestartNoHand = -514
	errRestartBlock  = -516
)

var (
	durationBounds = []float64{
		.0001, .0005, .001, .005, .01, .05, .1, .5, 1, 2, 5, 10, 30, 60, 120, 300, 600,
	}

	probeCounterNames = map[string][]string{
		"mount": {
			"entered_all_mounts", "filtered_all_mounts", "type_read_errors", "started_nfs",
			"start_errors", "start_conflicts", "completed_nfs", "negative_returns",
			"abandoned", "untracked_all_mount_exits", "output_errors", "delete_errors",
			"helper_tracking_errors",
		},
		"rpc_flow": {
			"started_nfs", "identity_read_errors", "request_reentries", "start_errors",
			"untracked_all_rpc_completions", "completed_nfs", "negative_rpc_status",
			"output_errors", "delete_errors", "transport_read_errors",
			"transport_cache_errors", "all_sunrpc_transmits", "all_sunrpc_timer_firings",
		},
		"file_operations": {
			"started", "metadata_read_errors", "start_conflicts", "start_errors",
			"untracked_returns", "completed", "negative_returns", "histogram_errors",
			"deferred_submissions", "output_errors", "delete_errors", "abandoned",
		},
	}

	rpcLatencyStages   = []string{"backlog", "rtt", "execute"}
	hostLoadWindows    = []string{"1", "5", "15"}
	hostTCPCounters    = []string{"RetransSegs", "OutSegs", "InSegs", "ActiveOpens", "PassiveOpens", "AttemptFails", "EstabResets"}
	dataPathStableMode = []string{"unknown", "unstable", "data_sync", "file_sync"}

	fileDurationBounds = makeLog2Bounds(31, 1000, 1e-9)
	fileSizeBounds     = makeLog2Bounds(31, 1, 1)
)

func makeLog2Bounds(count int, unitScale, outputScale float64) []float64 {
	bounds := make([]float64, count)
	for i := range bounds {
		bounds[i] = (math.Pow(2, float64(i))*unitScale - 1) * outputScale
	}
	return bounds
}

// formatDeviceID formats a Linux kernel dev_t (12-bit major, 20-bit minor).
func formatDeviceID(dev uint32) string {
	return fmt.Sprintf("%d:%d", dev>>20, dev&((1<<20)-1))
}

func boolFloat(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func (a *Agent) recordMount(e bpf.NFSMountEvent) {
	kind := "syscall"
	if e.Kind == 2 {
		kind = "helper_exec_to_exit"
	}
	result := "unknown"
	if e.ResultKnown {
		switch {
		case e.Result == 0:
			result = "success"
		case e.Kind == 1 && (e.Result == errRestartSys || e.Result == errRestartNoIntr || e.Result == errRestartNoHand || e.Result == errRestartBlock):
			result = "kernel_restart"
		default:
			result = "negative_or_nonzero"
		}
	}
	labels := metrics.Labels{"scope": kind, "fstype": e.FSType, "result": result}
	a.registry.Add("metroplex_nfs_mount_observations_total", labels, 1)
	a.registry.Observe("metroplex_nfs_mount_duration_seconds", labels, float64(e.DurationNS)/1e9, durationBounds)
	a.addEvent("mount_"+kind, e, int(e.PID), nfs.PodUIDFromPath(e.Target), "")
}

func (a *Agent) exportMountPending(s bpf.NFSMountPendingSnapshot) {
	for _, kind := range []uint64{1, 2} {
		var oldest uint64
		count := 0
		for _, p := range s.Items {
			if p.Kind == kind {
				count++
				if p.AgeNS > oldest {
					oldest = p.AgeNS
				}
			}
		}
		scope := "syscall"
		if kind == 2 {
			scope = "helper_exec_to_exit"
		}
		labels := metrics.Labels{"scope": scope}
		a.registry.Set("metroplex_nfs_mount_inflight_observed", "gauge", labels, float64(count))
		a.registry.Set("metroplex_nfs_mount_oldest_age_seconds", "gauge", labels, float64(oldest)/1e9)
	}
	a.registry.Set("metroplex_nfs_mount_snapshot_incomplete", "gauge", nil, boolFloat(s.Incomplete))
}

func (a *Agent) exportRPCPending(s bpf.RPCFlowSnapshot) {
	var oldest uint64
	for _, p := range s.Items {
		if p.AgeNS > oldest {
			oldest = p.AgeNS
		}
	}
	a.registry.Set("metroplex_nfs_rpc_inflight_observed", "gauge", nil, float64(len(s.Items)))
	a.registry.Set("metroplex_nfs_rpc_oldest_age_seconds", "gauge", nil, float64(oldest)/1e9)
	a.registry.Set("metroplex_nfs_rpc_snapshot_incomplete", "gauge", nil, boolFloat(s.Incomplete))
}

func (a *Agent) exportCounters(collector string, counters []uint64) {
	for i, name := range probeCounterNames[collector] {
		if i >= len(counters) {
			break
		}
		a.registry.Set(
			"metroplex_probe_observations_total",
			"counter",
			metrics.Labels{"collector": collector, "kind": name},
			float64(counters[i]),
		)
	}
}

func (a *Agent) exportRPC(snapshot bpf.NFSRPCMetricsSnapshot) {
	for _, c := range snapshot.Counts {
		a.registry.Set(
			"metroplex_nfs_rpc_completion_observations_total",
			"counter",
			metrics.Labels{"version": strconv.Itoa(int(c.Version)), "operation": c.Procedure},
			float64(c.Count),
		)
	}
	a.registry.Set("metroplex_nfs_rpc_histogram_errors_total", "counter", nil, float64(snapshot.LatencyErrors))
	a.registry.Set("metroplex_nfs_rpc_histogram_available", "gauge", nil, boolFloat(snapshot.LatencyAvailable))

	stats := snapshot.Stats
	statValues := []struct {
		name  string
		value uint64
	}{
		{"seen", stats.Seen},
		{"read_errors", stats.ReadErrors},
		{"filtered", stats.Filtered},
		{"invalid_identity", stats.InvalidIdentity},
		{"aggregated", stats.Aggregated},
		{"aggregate_errors", stats.AggregateErrors},
	}
	for _, item := range statValues {
		a.registry.Set(
			"metroplex_rpc_metrics_observations_total",
			"counter",
			metrics.Labels{"kind": item.name},
			float64(item.value),
		)
	}

	metric := "metroplex_nfs_rpc_latency_raw"
	factor := 1.0
	switch a.cfg.RPCUnit {
	case "us":
		metric = "metroplex_nfs_rpc_latency_seconds"
		factor = 1e-6
	case "ns":
		metric = "metroplex_nfs_rpc_latency_seconds"
		factor = 1e-9
	}
	bounds := makeLog2Bounds(31, 1, factor)
	for _, h := range snapshot.Latency {
		if int(h.Stage) >= len(rpcLatencyStages) {
			continue
		}
		labels := metrics.Labels{
			"version":   strconv.Itoa(int(h.Version)),
			"operation": h.Procedure,
			"stage":     rpcLatencyStages[h.Stage],
		}
		a.registry.Histogram(metric, labels, bounds, h.Buckets[:], float64(h.Sum)*factor)
	}
}

func (a *Agent) exportMounts(d nfs.Discovery) {
	a.registry.RemovePrefix("metroplex_nfs_mountstats_")
	a.registry.Set("metroplex_mount_namespaces_observed", "gauge", nil, float64(d.Namespaces))
	a.registry.Set("metroplex_mount_discovery_incomplete", "gauge", nil, boolFloat(d.Incomplete))
	a.registry.Set("metroplex_nfs_filesystems_observed", "gauge", nil, float64(len(d.Filesystems)))

	for _, fs := range d.Filesystems {
		base := metrics.Labels{
			"filesystem": fs.ID,
			"server":     fs.Server,
			"export_id":  fs.ExportID,
			"version":    fs.Version,
			"proto":      fs.Protocol,
		}
		a.registry.Set("metroplex_nfs_mountstats_filesystem_info", "gauge", base, 1)
		a.registry.Set("metroplex_nfs_mountstats_aliases", "gauge", base, float64(len(fs.Aliases)))
		a.registry.Set("metroplex_nfs_mountstats_available", "gauge", base, boolFloat(fs.StatsAvailable))
		a.registry.Set("metroplex_nfs_mountstats_counter_reset", "gauge", base, boolFloat(fs.Reset))
		a.registry.Set("metroplex_nfs_mountstats_live_alias_difference", "gauge", base, boolFloat(fs.AliasStatsConflict))
		if fs.Stats == nil {
			continue
		}
		for op, v := range fs.Stats.Operations {
			labels := make(metrics.Labels, len(base)+1)
			for k, x := range base {
				labels[k] = x
			}
			labels["operation"] = op

			values := map[string]float64{
				"operations_total":         float64(v.Operations),
				"transmissions_total":      float64(v.Transmissions),
				"major_timeouts_total":     float64(v.Timeouts),
				"rpc_sent_bytes_total":     float64(v.BytesSent),
				"rpc_received_bytes_total": float64(v.BytesReceived),
				"queue_seconds_total":      float64(v.QueueMS) / 1000,
				"rtt_seconds_total":        float64(v.RTTMS) / 1000,
				"execute_seconds_total":    float64(v.ExecuteMS) / 1000,
			}
			if v.Transmissions >= v.Operations {
				values["retransmissions_total"] = float64(v.Transmissions - v.Operations)
			}
			if v.ErrorsAvailable {
				values["errors_total"] = float64(v.Errors)
			}
			for name, value := range values {
				a.registry.Set("metroplex_nfs_mountstats_"+name, "counter", labels, value)
			}
		}
		if len(fs.Stats.Bytes) >= 6 {
			a.registry.Set("metroplex_nfs_mountstats_server_read_bytes_total", "counter", base, float64(fs.Stats.Bytes[4]))
			a.registry.Set("metroplex_nfs_mountstats_server_write_bytes_total", "counter", base, float64(fs.Stats.Bytes[5]))
			a.registry.Set("metroplex_nfs_mountstats_application_read_bytes_total", "counter", base, float64(fs.Stats.Bytes[0])+float64(fs.Stats.Bytes[2]))
			a.registry.Set("metroplex_nfs_mountstats_application_write_bytes_total", "counter", base, float64(fs.Stats.Bytes[1])+float64(fs.Stats.Bytes[3]))
		}
	}
}

func (a *Agent) exportFileHistograms(histograms []bpf.FileHistogram) {
	for _, h := range histograms {
		kind := "completed"
		switch h.Outcome {
		case 1:
			kind = "negative_return"
		case 2:
			kind = "deferred_submission"
		}
		labels := metrics.Labels{
			"device":      formatDeviceID(h.Device),
			"function":    h.Operation,
			"return_kind": kind,
		}
		a.registry.Histogram("metroplex_nfs_function_duration_seconds", labels, fileDurationBounds, h.Buckets[:], float64(h.SumNS)/1e9)
		a.registry.Set("metroplex_nfs_function_completed_bytes_total", "counter", labels, float64(h.Bytes))
		if h.Operation == "nfs_file_read" || h.Operation == "nfs_file_write" {
			a.registry.Histogram("metroplex_nfs_function_requested_size_bytes", labels, fileSizeBounds, h.RequestedBuckets[:], float64(h.RequestedBytes))
			a.registry.Histogram("metroplex_nfs_function_completed_size_bytes", labels, fileSizeBounds, h.CompletedBuckets[:], float64(h.CompletedSizeBytes))
		}
	}
}

func (a *Agent) exportHost(s host.Snapshot) {
	for name, value := range s.CPUTicks {
		a.registry.Set("metroplex_host_cpu_ticks_total", "counter", metrics.Labels{"mode": name}, float64(value))
	}
	for name, value := range s.MemoryBytes {
		a.registry.Set("metroplex_host_memory_bytes", "gauge", metrics.Labels{"kind": name}, float64(value))
	}
	for i, value := range s.Load {
		if i >= len(hostLoadWindows) {
			break
		}
		a.registry.Set("metroplex_host_load", "gauge", metrics.Labels{"window_minutes": hostLoadWindows[i]}, value)
	}
	for name, value := range s.Network {
		a.registry.Set("metroplex_host_network_received_bytes_total", "counter", metrics.Labels{"interface": name}, float64(value[0]))
		a.registry.Set("metroplex_host_network_transmitted_bytes_total", "counter", metrics.Labels{"interface": name}, float64(value[1]))
	}
	for _, name := range hostTCPCounters {
		if value, ok := s.TCP[name]; ok {
			a.registry.Set("metroplex_host_tcp_events_total", "counter", metrics.Labels{"kind": name}, float64(value))
		}
	}
}

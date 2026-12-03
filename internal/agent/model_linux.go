//go:build linux

// Package agent assembles NFS, host, Kubernetes, and eBPF collectors into a
// continuous observability daemon with bounded memory and HTTP exposition.
package agent

import (
	"encoding/json"
	"log/slog"
	"maps"
	"sync"
	"time"

	"metroplex.local/metroplex/internal/bpf"
	"metroplex.local/metroplex/internal/collector/host"
	"metroplex.local/metroplex/internal/collector/nfs"
	"metroplex.local/metroplex/internal/collector/storage"
	"metroplex.local/metroplex/internal/metadata"
	"metroplex.local/metroplex/internal/metrics"
)

// Config controls collector limits, intervals, endpoints, and authentication.
type Config struct {
	BPFDir           string
	ProcRoot         string
	BTFPath          string
	TraceFSRoot      string
	Listen           string
	Node             string
	TokenFile        string
	RPCUnit          string
	KubeletURL       string
	CSIMetricsURL    string
	SourceCAFile     string
	SourceTokenFile  string
	SourceInsecure   bool
	Interval         time.Duration
	RetryInterval    time.Duration
	SlowThreshold    time.Duration
	SnapshotTimeout  time.Duration
	AllNamespaces    bool
	MountHelpers     bool
	EnableProfileAPI bool
	Kubernetes       bool
	MaxOperations    int
	MaxPending       int
	BufferPages      int
	EventLimit       int
	Required         []string
}

// Component records the health and last attempt/success timestamps of one collector.
type Component struct {
	State       string    `json:"state"`
	Error       string    `json:"error,omitempty"`
	LastAttempt time.Time `json:"last_attempt"`
	LastSuccess time.Time `json:"last_success"`
}

// Event is one bounded diagnostic record retained in the agent ring buffer.
type Event struct {
	Kind             string              `json:"kind"`
	ObservedAt       time.Time           `json:"observed_at"`
	Data             json.RawMessage     `json:"data"`
	Process          nfs.ProcessIdentity `json:"process"`
	Attribution      string              `json:"attribution"`
	OriginPod        *metadata.Pod       `json:"origin_pod_candidate,omitempty"`
	TargetPod        *metadata.Pod       `json:"target_pod,omitempty"`
	Filesystem       string              `json:"filesystem,omitempty"`
	CandidatePodUIDs []string            `json:"candidate_pod_uids,omitempty"`
}

// State is the JSON snapshot exposed by /api/v1/status.
type State struct {
	Schema              int                         `json:"schema"`
	Node                string                      `json:"node"`
	StartedAt           time.Time                   `json:"started_at"`
	SampledAt           time.Time                   `json:"sampled_at"`
	Kernel              string                      `json:"kernel"`
	Architecture        string                      `json:"architecture"`
	RPCUnit             string                      `json:"rpc_raw_unit"`
	Components          map[string]Component        `json:"components"`
	Discovery           nfs.Discovery               `json:"discovery"`
	Host                host.Snapshot               `json:"host"`
	MountPending        bpf.NFSMountPendingSnapshot `json:"mount_pending"`
	RPCPending          bpf.RPCFlowSnapshot         `json:"rpc_pending"`
	Transport           []bpf.RPCTransport          `json:"transport_cache"`
	TransportIncomplete bool                        `json:"transport_cache_incomplete"`
	RPCMetrics          bpf.NFSRPCMetricsSnapshot   `json:"rpc_metrics"`
	FileOperations      map[string]string           `json:"file_operation_coverage"`
	Kubernetes          metadata.Inventory          `json:"kubernetes"`
	Events              []Event                     `json:"events"`
}

type readerFailure struct {
	name string
	err  error
}

// Agent coordinates periodic snapshots, eBPF event readers, and HTTP endpoints.
type Agent struct {
	cfg            Config
	log            *slog.Logger
	registry       *metrics.Registry
	mu             sync.RWMutex
	state          State
	events         []Event
	eventNext      int
	mount          *bpf.NFSMountSession
	rpc            *bpf.NFSRPCMetricsSession
	flow           *bpf.RPCFlowSession
	files          *bpf.FileOperationsSession
	dataPath       *bpf.DataPathSession
	previous       map[string]nfs.Baseline
	retry          map[string]time.Time
	failures       chan readerFailure
	kubernetes     *metadata.Kubernetes
	nextKubernetes time.Time
	workers        sync.WaitGroup
	profileMu      sync.Mutex
	profiling      bool
	external       map[string]*storage.Scraper
	externalText   map[string][]byte
}

// Snapshot returns a point-in-time copy of agent state and ordered ring-buffer events.
func (a *Agent) Snapshot() State {
	a.mu.RLock()
	defer a.mu.RUnlock()

	s := a.state
	s.Components = maps.Clone(a.state.Components)
	if s.Components == nil {
		s.Components = map[string]Component{}
	}
	s.FileOperations = maps.Clone(a.state.FileOperations)
	if s.FileOperations == nil {
		s.FileOperations = map[string]string{}
	}
	s.Events = make([]Event, 0, len(a.events))
	if len(a.events) < a.cfg.EventLimit {
		s.Events = append(s.Events, a.events...)
	} else {
		s.Events = append(s.Events, a.events[a.eventNext:]...)
		s.Events = append(s.Events, a.events[:a.eventNext]...)
	}
	return s
}

// Ready reports whether every required collector is up and has succeeded recently.
func (a *Agent) Ready() bool {
	s := a.Snapshot()
	for _, name := range a.cfg.Required {
		c := s.Components[name]
		cadence := a.cfg.Interval
		if name == "kubernetes" {
			cadence = max(cadence, 30*time.Second)
		}
		if c.State != "up" || time.Since(c.LastSuccess) > 3*cadence+a.cfg.SnapshotTimeout {
			return false
		}
	}
	return true
}

// status updates a collector's health state, logs transitions, and updates metrics.
func (a *Agent) status(name string, err error) {
	now := time.Now()
	a.mu.Lock()
	old := a.state.Components[name]
	next := old
	next.LastAttempt = now
	if err == nil {
		next.State = "up"
		next.Error = ""
		next.LastSuccess = now
	} else {
		next.State = "unavailable"
		text := err.Error()
		if len(text) > 4096 {
			text = text[:4096]
		}
		next.Error = text
	}
	a.state.Components[name] = next
	a.mu.Unlock()

	value := 0.0
	if err == nil {
		value = 1
	}
	a.registry.Set("metroplex_collector_up", "gauge", metrics.Labels{"collector": name}, value)
	if !next.LastSuccess.IsZero() {
		a.registry.Set(
			"metroplex_collector_last_success_timestamp_seconds",
			"gauge",
			metrics.Labels{"collector": name},
			float64(next.LastSuccess.UnixNano())/1e9,
		)
	}
	if err != nil {
		a.registry.Add("metroplex_collector_errors_total", metrics.Labels{"collector": name}, 1)
		if old.Error != next.Error {
			a.log.Warn("collector unavailable", "collector", name, "error", next.Error)
		}
	} else if old.State != "up" {
		a.log.Info("collector enabled", "collector", name)
	}
}

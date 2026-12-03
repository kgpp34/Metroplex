//go:build linux

package bpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// NFSRPCMetricsOptions identifies the probe and bounds its operation groups.
type NFSRPCMetricsOptions struct {
	ObjectPath    string
	FormatPath    string
	MaxOperations int
}

// NFSRPCOperationCount counts observations at rpc_stats_latency, not syscalls.
type NFSRPCOperationCount struct {
	Version   int32
	Procedure string
	Count     uint64
}

// NFSRPCMetricsStats mirrors the six counters of rpc_metric_stats.
type NFSRPCMetricsStats struct {
	Seen            uint64
	ReadErrors      uint64
	Filtered        uint64
	InvalidIdentity uint64
	Aggregated      uint64
	AggregateErrors uint64
}

// NFSRPCMetricsSnapshot is cumulative. A live read is not an atomic freeze.
type NFSRPCMetricsSnapshot struct {
	Counts           []NFSRPCOperationCount
	Stats            NFSRPCMetricsStats
	Latency          []RPCLatencyHistogram
	LatencyErrors    uint64
	LatencyAvailable bool
}

// RPCLatencyHistogram contains non-cumulative log2 raw-value buckets.
type RPCLatencyHistogram struct {
	Version   int32
	Procedure string
	Stage     uint32
	Buckets   [32]uint64
	Sum       uint64
}

// NFSRPCMetricsSession owns a probe; Snapshot, Stop and Close are serialized.
type NFSRPCMetricsSession struct {
	mu            sync.Mutex
	objects       *ebpf.Collection
	link          link.Link
	possibleCPUs  int
	maxOperations int
}

// OpenNFSRPCMetrics configures all maps before attaching the producer.
func OpenNFSRPCMetrics(opts NFSRPCMetricsOptions) (_ *NFSRPCMetricsSession, resultErr error) {
	if opts.ObjectPath == "" || opts.FormatPath == "" {
		return nil, fmt.Errorf("rpc metrics object and format paths are required")
	}
	if opts.MaxOperations == 0 {
		opts.MaxOperations = 256
	}
	if opts.MaxOperations < 1 || opts.MaxOperations > 512 {
		return nil, fmt.Errorf("rpc metrics capacity must be between 1 and 512")
	}
	layout, err := readNFSRPCLayout(opts.FormatPath)
	if err != nil {
		return nil, err
	}
	config, err := encodeNFSRPCConfig(layout)
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpec(opts.ObjectPath)
	if err != nil {
		return nil, fmt.Errorf("read rpc metrics object %q: %w", opts.ObjectPath, err)
	}
	if spec.ByteOrder != binary.LittleEndian {
		return nil, fmt.Errorf("rpc metrics object must be little endian")
	}
	expected := []struct {
		name       string
		kind       ebpf.MapType
		key, value uint32
	}{
		{name: "config", kind: ebpf.Array, key: 4, value: 40},
		{name: "rpc_counts", kind: ebpf.PerCPUHash, key: 68, value: 8},
		{name: "stats", kind: ebpf.PerCPUArray, key: 4, value: 48},
	}
	for _, item := range expected {
		m := spec.Maps[item.name]
		if m == nil || m.Type != item.kind || m.KeySize != item.key || m.ValueSize != item.value {
			return nil, fmt.Errorf("incompatible rpc metrics map %q", item.name)
		}
		if item.name != "rpc_counts" && m.MaxEntries != 1 {
			return nil, fmt.Errorf("rpc metrics map %q must have one entry", item.name)
		}
	}
	program := spec.Programs["trace_rpc_metrics"]
	if program == nil || program.Type != ebpf.TracePoint {
		return nil, fmt.Errorf("rpc metrics object requires trace_rpc_metrics tracepoint")
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("possible cpus: %w", err)
	}
	spec.Maps["rpc_counts"].MaxEntries = uint32(opts.MaxOperations)
	if buckets := spec.Maps["latency_buckets"]; buckets != nil {
		// Bound even the value payload on machines with many possible CPUs.
		if uint64(opts.MaxOperations)*3*32*uint64(cpus)*8 > 128<<20 {
			return nil, fmt.Errorf("latency map value budget exceeds 128 MiB; reduce max operations")
		}
		buckets.MaxEntries = uint32(opts.MaxOperations * 3 * 32)
		if sums := spec.Maps["latency_sums"]; sums != nil {
			sums.MaxEntries = uint32(opts.MaxOperations * 3)
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("prepare BPF memory limit: %w", err)
	}
	objects, err := ebpf.NewCollection(spec)
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			return nil, fmt.Errorf("load rpc metrics: %w\n%+v", err, verifier)
		}
		return nil, fmt.Errorf("load rpc metrics (check privileges and memlock): %w", err)
	}
	s := &NFSRPCMetricsSession{
		objects: objects, possibleCPUs: cpus, maxOperations: opts.MaxOperations,
	}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, s.Close())
		}
	}()
	if err := objects.Maps["config"].Update(uint32(0), config, ebpf.UpdateAny); err != nil {
		return nil, fmt.Errorf("write rpc metrics layout: %w", err)
	}
	s.link, err = link.Tracepoint(
		"sunrpc",
		"rpc_stats_latency",
		objects.Programs["trace_rpc_metrics"],
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("attach rpc metrics: %w", err)
	}
	return s, nil
}

// Snapshot reads cumulative counters without detaching or clearing the maps.
func (s *NFSRPCMetricsSession) Snapshot(ctx context.Context) (NFSRPCMetricsSnapshot, error) {
	if ctx == nil {
		return NFSRPCMetricsSnapshot{}, fmt.Errorf("rpc metrics snapshot requires context")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return NFSRPCMetricsSnapshot{}, err
	}
	if s.objects == nil {
		return NFSRPCMetricsSnapshot{}, os.ErrClosed
	}
	counts, err := readNFSRPCOperationCounts(
		ctx,
		s.objects.Maps["rpc_counts"],
		s.possibleCPUs,
		s.maxOperations,
	)
	if err != nil {
		return NFSRPCMetricsSnapshot{}, err
	}
	stats, err := readNFSRPCMetricsStats(s.objects.Maps["stats"], s.possibleCPUs)
	if err != nil {
		return NFSRPCMetricsSnapshot{}, err
	}
	if err := ctx.Err(); err != nil {
		return NFSRPCMetricsSnapshot{}, err
	}
	result := NFSRPCMetricsSnapshot{Counts: counts, Stats: stats, Latency: []RPCLatencyHistogram{}}
	if s.objects.Maps["latency_buckets"] != nil {
		result.LatencyAvailable = true
		result.Latency, result.LatencyErrors, err = s.readLatency(ctx)
		if err != nil {
			return NFSRPCMetricsSnapshot{}, err
		}
	}
	return result, nil
}

func (s *NFSRPCMetricsSession) readLatency(ctx context.Context) ([]RPCLatencyHistogram, uint64, error) {
	groups := map[string]*RPCLatencyHistogram{}
	for _, name := range []string{"latency_buckets", "latency_sums"} {
		m := s.objects.Maps[name]
		if m == nil {
			return nil, 0, fmt.Errorf("missing latency map %s", name)
		}
		next, err := m.NextKeyBytes(nil)
		steps := 0
		for next != nil || err != nil {
			if err != nil {
				return nil, 0, err
			}
			if e := ctx.Err(); e != nil {
				return nil, 0, e
			}
			steps++
			if steps > s.maxOperations*3*32 {
				return nil, 0, fmt.Errorf("latency iteration capacity exceeded")
			}
			if len(next) != 76 {
				return nil, 0, fmt.Errorf("invalid latency key")
			}
			version, proc, e := decodeNFSRPCOperationKey(next[:68])
			if e != nil {
				return nil, 0, e
			}
			stage, bin := binary.LittleEndian.Uint32(next[68:]), binary.LittleEndian.Uint32(next[72:])
			if stage > 2 || bin > 31 {
				return nil, 0, fmt.Errorf("invalid latency stage/bucket")
			}
			group := string(next[:72])
			h := groups[group]
			if h == nil {
				h = &RPCLatencyHistogram{Version: version, Procedure: proc, Stage: stage}
				groups[group] = h
			}
			values := make([]uint64, s.possibleCPUs)
			if e = m.Lookup(next, &values); e != nil {
				return nil, 0, e
			}
			var total uint64
			for _, v := range values {
				total += v
			}
			if name == "latency_buckets" {
				h.Buckets[bin] = total
			} else {
				h.Sum = total
			}
			next, err = m.NextKeyBytes(next)
		}
	}
	values := make([]uint64, s.possibleCPUs)
	if err := s.objects.Maps["latency_errors"].Lookup(uint32(0), &values); err != nil {
		return nil, 0, err
	}
	var lost uint64
	for _, v := range values {
		lost += v
	}
	out := []RPCLatencyHistogram{}
	for _, h := range groups {
		out = append(out, *h)
	}
	slices.SortFunc(out, func(a, b RPCLatencyHistogram) int {
		if a.Version != b.Version {
			return int(a.Version - b.Version)
		}
		if a.Procedure != b.Procedure {
			return strings.Compare(a.Procedure, b.Procedure)
		}
		return int(a.Stage) - int(b.Stage)
	})
	return out, lost, nil
}

// Stop detaches the producer while preserving maps for a final snapshot.
func (s *NFSRPCMetricsSession) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link == nil {
		return nil
	}
	if err := s.link.Close(); err != nil {
		return fmt.Errorf("detach rpc metrics: %w", err)
	}
	s.link = nil
	return nil
}

// Close attempts every release, even if an earlier close fails.
func (s *NFSRPCMetricsSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	errorsFound := []error{}
	if s.link != nil {
		errorsFound = append(errorsFound, s.link.Close())
		s.link = nil
	}
	if s.objects != nil {
		for _, program := range s.objects.Programs {
			errorsFound = append(errorsFound, program.Close())
		}
		for _, m := range s.objects.Maps {
			errorsFound = append(errorsFound, m.Close())
		}
		s.objects = nil
	}
	return errors.Join(errorsFound...)
}

func readNFSRPCOperationCounts(
	ctx context.Context,
	counts *ebpf.Map,
	possibleCPUs int,
	maxOperations int,
) ([]NFSRPCOperationCount, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	result := []NFSRPCOperationCount{}
	next, err := counts.NextKeyBytes(nil)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err != nil {
			return nil, fmt.Errorf("iterate rpc operation counts: %w", err)
		}
		if next == nil {
			break
		}
		if len(result) >= maxOperations {
			return nil, fmt.Errorf("rpc operation iteration exceeds capacity")
		}
		version, procedure, err := decodeNFSRPCOperationKey(next)
		if err != nil {
			return nil, err
		}
		values := make([]uint64, possibleCPUs)
		if err := counts.Lookup(next, &values); err != nil {
			return nil, fmt.Errorf("read rpc operation count: %w", err)
		}
		var total uint64
		for _, value := range values {
			total += value
		}
		result = append(result, NFSRPCOperationCount{Version: version, Procedure: procedure, Count: total})
		next, err = counts.NextKeyBytes(next)
	}
	slices.SortFunc(result, func(a, b NFSRPCOperationCount) int {
		if a.Version < b.Version {
			return -1
		}
		if a.Version > b.Version {
			return 1
		}
		return strings.Compare(a.Procedure, b.Procedure)
	})
	return result, nil
}

func decodeNFSRPCOperationKey(data []byte) (int32, string, error) {
	if len(data) != 68 {
		return 0, "", fmt.Errorf("rpc operation key length %d, expected 68", len(data))
	}
	version := int32(binary.LittleEndian.Uint32(data[:4]))
	if version != 3 && version != 4 {
		return 0, "", fmt.Errorf("unsupported rpc metrics version %d", version)
	}
	name := data[4:]
	end := bytes.IndexByte(name, 0)
	if end <= 0 {
		return 0, "", fmt.Errorf("rpc operation name missing or unterminated")
	}
	for _, value := range name[end:] {
		if value != 0 {
			return 0, "", fmt.Errorf("rpc operation key has nonzero padding")
		}
	}
	procedure, err := decodeCString(name, uint16(end))
	if err != nil {
		return 0, "", fmt.Errorf("rpc operation key: %w", err)
	}
	return version, procedure, nil
}

func readNFSRPCMetricsStats(stats *ebpf.Map, possibleCPUs int) (NFSRPCMetricsStats, error) {
	values := make([]NFSRPCMetricsStats, possibleCPUs)
	if err := stats.Lookup(uint32(0), &values); err != nil {
		return NFSRPCMetricsStats{}, fmt.Errorf("read rpc metrics stats: %w", err)
	}
	var total NFSRPCMetricsStats
	for _, value := range values {
		total.Seen += value.Seen
		total.ReadErrors += value.ReadErrors
		total.Filtered += value.Filtered
		total.InvalidIdentity += value.InvalidIdentity
		total.Aggregated += value.Aggregated
		total.AggregateErrors += value.AggregateErrors
	}
	return total, nil
}

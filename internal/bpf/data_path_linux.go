//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
)

// DataPathSession owns the asynchronous NFS read/write/commit tracepoint probes.
type DataPathSession struct {
	*Stream
	Capabilities map[string]string
}

// DataPathCount holds one aggregated counter entry from the data-path BPF map.
type DataPathCount struct {
	Device  uint32
	Phase   uint32
	Outcome uint32
	Metric  uint32
	Value   uint64
}

// DataPathPhases maps the BPF phase index to its exported label value.
var DataPathPhases = []string{
	"read_submit",
	"read_completion",
	"write_submit",
	"write_completion",
	"commit_submit",
	"commit_completion",
}

// OpenDataPath attaches all available NFS asynchronous data-path tracepoints
// from object under tracefs root.
func OpenDataPath(object, root string) (*DataPathSession, error) {
	if root == "" {
		var err error
		root, err = TraceRoot()
		if err != nil {
			return nil, err
		}
	}
	names := []string{
		"nfs_initiate_read",
		"nfs_readpage_done",
		"nfs_initiate_write",
		"nfs_writeback_done",
		"nfs_initiate_commit",
		"nfs_commit_done",
	}
	attach := []Attachment{}
	configs := map[string][]byte{}
	caps := map[string]string{}

	for phase, name := range names {
		f, err := EventFormat(root, "nfs", name)
		if err != nil {
			caps[name] = "unavailable: " + err.Error()
			continue
		}
		dev, err := RequireField(f, "dev", 4, false)
		if err != nil {
			caps[name] = "unavailable: " + err.Error()
			continue
		}
		c := []uint32{dev, 0, 0, 0, 0, 0, 0}
		if off, err := RequireField(f, "count", 8, false); err == nil && phase < 4 {
			c[1], c[3] = off, 1
		}
		if off, err := RequireField(f, "status", 4, true); err == nil {
			c[2], c[4] = off, 1
		}
		if off, err := RequireField(f, "stable", 4, true); err == nil {
			c[5], c[6] = off, 1
		}
		if phase%2 == 1 && c[4] == 0 {
			caps[name] = "unavailable: no completion status"
			continue
		}
		data := make([]byte, 28)
		for i, v := range c {
			binary.LittleEndian.PutUint32(data[i*4:], v)
		}
		configs[fmt.Sprintf("config:%d", phase)] = data
		attach = append(attach, Attachment{Program: "trace_" + name, Group: "nfs", Event: name})
		caps[name] = "tracepoint; events are not uniquely paired"
	}
	if len(attach) == 0 {
		return nil, fmt.Errorf("no usable NFS data-path events")
	}
	stream, err := OpenStream(object, 8, nil, configs, attach)
	if err != nil {
		return nil, err
	}
	return &DataPathSession{Stream: stream, Capabilities: caps}, nil
}

// Snapshot reads and sums all per-CPU counters from the data-path BPF hash map.
func (s *DataPathSession) Snapshot(ctx context.Context) ([]DataPathCount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objects == nil {
		return nil, os.ErrClosed
	}
	m := s.objects.Maps["counters"]
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}
	out := []DataPathCount{}
	next, err := m.NextKeyBytes(nil)
	steps := 0
	for next != nil || err != nil {
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		steps++
		if steps > 8192 {
			return nil, fmt.Errorf("data path iteration limit")
		}
		if len(next) != 16 {
			return nil, fmt.Errorf("invalid data path ABI")
		}
		o := binary.LittleEndian
		v := DataPathCount{
			Device:  o.Uint32(next),
			Phase:   o.Uint32(next[4:]),
			Outcome: o.Uint32(next[8:]),
			Metric:  o.Uint32(next[12:]),
		}
		if v.Phase > 5 || v.Outcome&255 > 1 || v.Outcome>>8 > 3 || v.Metric > 1 {
			return nil, fmt.Errorf("invalid data path key")
		}
		values := make([]uint64, cpus)
		if err := m.Lookup(next, &values); err != nil {
			return nil, err
		}
		for _, n := range values {
			v.Value += n
		}
		out = append(out, v)
		next, err = m.NextKeyBytes(next)
	}
	return out, nil
}

//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// Attachment identifies an enabled BPF program and its tracepoint or kprobe target.
type Attachment struct {
	Program string
	Group   string
	Event   string
	Symbol  string
	Return  bool
}

// Stream owns a loaded BPF collection, its links, and optional perf event reader.
// Read has a single consumer; all other methods serialize resource access.
type Stream struct {
	mu        sync.Mutex
	objects   *ebpf.Collection
	links     []link.Link
	retprobes []bool
	reader    *perf.Reader
	stopped   bool
	drained   bool
	stoppedAt uint64
}

// OpenStream loads selected programs from a compiled BPF ELF object, configures
// map capacities and config entries, prepares the perf reader if an events map
// exists, and attaches all requested links.
func OpenStream(object string, pages int, capacities map[string]uint32, configs map[string][]byte, attach []Attachment) (_ *Stream, resultErr error) {
	if pages == 0 {
		pages = 8
	}
	if pages < 1 || pages > 64 || pages&(pages-1) != 0 {
		return nil, fmt.Errorf("buffer pages must be a power of two in 1..64")
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		return nil, fmt.Errorf("read probe %q: %w", object, err)
	}
	if spec.ByteOrder != binary.LittleEndian {
		return nil, fmt.Errorf("probe must be little endian")
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}
	if m := spec.Maps["events"]; m != nil {
		if m.Type != ebpf.PerfEventArray {
			return nil, fmt.Errorf("events must be perf event array")
		}
		m.MaxEntries = uint32(cpus)
	}
	for name, size := range capacities {
		m := spec.Maps[name]
		if m == nil || size == 0 {
			return nil, fmt.Errorf("invalid map capacity %q", name)
		}
		m.MaxEntries = size
	}
	enabled := map[string]bool{}
	for _, a := range attach {
		if spec.Programs[a.Program] == nil {
			return nil, fmt.Errorf("missing probe program %q", a.Program)
		}
		enabled[a.Program] = true
	}
	// Only load selected programs so absent optional helpers/events do not block unrelated features.
	for name := range spec.Programs {
		if !enabled[name] {
			delete(spec.Programs, name)
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("prepare BPF memory limit: %w", err)
	}
	objects, err := ebpf.NewCollection(spec)
	if err != nil {
		var v *ebpf.VerifierError
		if errors.As(err, &v) {
			return nil, fmt.Errorf("load %s: %w\n%+v", object, err, v)
		}
		return nil, fmt.Errorf("load %s: %w", object, err)
	}
	s := &Stream{objects: objects, links: []link.Link{}}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, s.Close())
		}
	}()

	for key, value := range configs {
		name, indexText, hasIndex := strings.Cut(key, ":")
		var index uint64
		if hasIndex {
			index, err = strconv.ParseUint(indexText, 10, 32)
			if err != nil {
				return nil, err
			}
		}
		m := objects.Maps[name]
		if m == nil {
			return nil, fmt.Errorf("missing config map %s", name)
		}
		if err := m.Update(uint32(index), value, ebpf.UpdateAny); err != nil {
			return nil, fmt.Errorf("configure %s: %w", key, err)
		}
	}

	if m := objects.Maps["events"]; m != nil {
		s.reader, err = perf.NewReader(m, pages*os.Getpagesize())
		if err != nil {
			return nil, err
		}
	}

	for _, a := range attach {
		if a.Group == "perf" {
			continue
		}
		var l link.Link
		var attachErr error
		p := objects.Programs[a.Program]
		switch {
		case a.Symbol != "" && a.Return:
			l, attachErr = link.Kretprobe(a.Symbol, p, &link.KprobeOptions{TraceFSPrefix: "metroplex"})
		case a.Symbol != "":
			l, attachErr = link.Kprobe(a.Symbol, p, &link.KprobeOptions{TraceFSPrefix: "metroplex"})
		default:
			l, attachErr = link.Tracepoint(a.Group, a.Event, p, nil)
		}
		if attachErr != nil {
			return nil, fmt.Errorf("attach %s: %w", a.Program, attachErr)
		}
		s.links = append(s.links, l)
		s.retprobes = append(s.retprobes, a.Return)
	}
	return s, nil
}

// Read returns one independently owned perf sample or loss notification.
func (s *Stream) Read(ctx context.Context) (Record, error) {
	if ctx == nil {
		return Record{}, fmt.Errorf("read requires context")
	}
	s.mu.Lock()
	r, drained := s.reader, s.drained
	s.mu.Unlock()
	if r == nil {
		return Record{}, os.ErrClosed
	}
	if drained {
		return Record{}, io.EOF
	}
	record, err := readPerfRecord(ctx, r)
	if errors.Is(err, io.EOF) {
		s.mu.Lock()
		s.drained = true
		s.mu.Unlock()
	}
	return record, err
}

// Stop detaches all links in reverse attachment order while keeping maps and
// the perf buffer open for draining and final snapshots.
func (s *Stream) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	errs := []error{}
	for i := len(s.links) - 1; i >= 0; i-- {
		if s.links[i] != nil {
			if err := s.links[i].Close(); err != nil {
				errs = append(errs, err)
			} else {
				s.links[i] = nil
			}
		}
	}
	s.stopped = len(errs) == 0
	if s.stopped && s.stoppedAt == 0 {
		now, err := MonotonicNS()
		if err != nil {
			errs = append(errs, err)
		} else {
			s.stoppedAt = now
		}
	}
	return errors.Join(errs...)
}

// StoppedAtNS returns the CLOCK_MONOTONIC timestamp captured when Stop succeeded,
// or zero if probes are still attached.
func (s *Stream) StoppedAtNS() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stoppedAt
}

// KretprobeMisses sums missed kretprobe invocations across attached return
// probes. Availability is returned separately because legacy ioctl links do not
// expose miss counts.
func (s *Stream) KretprobeMisses() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var total uint64
	known := true
	for i, ret := range s.retprobes {
		if !ret || s.links[i] == nil {
			continue
		}
		info, err := s.links[i].Info()
		if err != nil {
			known = false
			continue
		}
		perfInfo := info.PerfEvent()
		if perfInfo == nil || perfInfo.Kprobe() == nil {
			known = false
			continue
		}
		n, ok := perfInfo.Kprobe().Missed()
		if !ok {
			known = false
			continue
		}
		total += n
	}
	return total, known
}

// Flush signals the perf reader to drain buffered samples; Stop must be called first.
func (s *Stream) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		return fmt.Errorf("stop producer before flush")
	}
	if s.reader == nil {
		return os.ErrClosed
	}
	return s.reader.Flush()
}

// Close detaches all links, closes the perf reader, and releases all BPF FDs.
func (s *Stream) Close() error {
	stopErr := s.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	errs := []error{stopErr}
	if s.reader != nil {
		errs = append(errs, s.reader.Close())
		s.reader = nil
	}
	if s.objects != nil {
		for _, p := range s.objects.Programs {
			errs = append(errs, p.Close())
		}
		for _, m := range s.objects.Maps {
			errs = append(errs, m.Close())
		}
		s.objects = nil
	}
	return errors.Join(errs...)
}

// Counters sums an indexed per-CPU array map without resetting its contents.
func (s *Stream) Counters(name string, count int) ([]uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objects == nil {
		return nil, os.ErrClosed
	}
	m := s.objects.Maps[name]
	if m == nil {
		return nil, fmt.Errorf("missing map %s", name)
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}
	result := make([]uint64, count)
	for i := range count {
		values := make([]uint64, cpus)
		if err := m.Lookup(uint32(i), &values); err != nil {
			return nil, err
		}
		for _, v := range values {
			result[i] += v
		}
	}
	return result, nil
}

// Entries takes a bounded, approximate snapshot of a concurrently changing hash.
// Duplicate keys are suppressed; exhausted iteration budget is reported explicitly.
func (s *Stream) Entries(ctx context.Context, name string, limit int) (map[string][]byte, bool, error) {
	if ctx == nil || limit < 1 {
		return nil, false, fmt.Errorf("invalid snapshot arguments")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objects == nil {
		return nil, false, os.ErrClosed
	}
	m := s.objects.Maps[name]
	if m == nil {
		return nil, false, fmt.Errorf("missing map %s", name)
	}
	result := map[string][]byte{}
	next, err := m.NextKeyBytes(nil)
	for step := 0; next != nil || err != nil; step++ {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if err != nil {
			return nil, false, err
		}
		if step >= 2*limit {
			return result, true, nil
		}
		value, lookupErr := m.LookupBytes(next)
		if lookupErr != nil && !errors.Is(lookupErr, ebpf.ErrKeyNotExist) {
			return nil, false, lookupErr
		}
		if lookupErr == nil && value != nil {
			result[string(next)] = value
		}
		next, err = m.NextKeyBytes(next)
	}
	return result, false, ctx.Err()
}

// MonotonicNS returns the current CLOCK_MONOTONIC time in nanoseconds, matching
// bpf_ktime_get_ns() in kernel probes.
func MonotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec), nil
}

// TraceRoot locates an accessible tracefs mount containing an events directory.
func TraceRoot() (string, error) {
	for _, p := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if _, err := os.Stat(filepath.Join(p, "events")); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("tracefs events not accessible")
}

// EventFormat opens and parses tracefs events/<group>/<event>/format.
func EventFormat(root, group, event string) (TracepointFormat, error) {
	p := filepath.Join(root, "events", group, event, "format")
	f, err := os.Open(p)
	if err != nil {
		return TracepointFormat{}, err
	}
	format, parseErr := ParseTracepointFormat(f)
	return format, errors.Join(parseErr, f.Close())
}

// RequireField validates a single scalar field consumed by a BPF tracepoint probe.
func RequireField(f TracepointFormat, name string, size uint32, signed bool) (uint32, error) {
	v, ok := f.Fields[name]
	if !ok || v.Size != size || v.Signed != signed || v.Offset < 8 || uint64(v.Offset)+uint64(size) > 65536 {
		return 0, fmt.Errorf("%s: incompatible field %s", f.Name, name)
	}
	return v.Offset, nil
}

// readKallsyms reads available kernel symbol names from /proc/kallsyms (or path).
func readKallsyms(path string) (map[string]bool, error) {
	if path == "" {
		path = "/proc/kallsyms"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read kallsyms %q: %w", path, err)
	}
	symbols := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 {
			symbols[fields[2]] = true
		}
	}
	return symbols, nil
}

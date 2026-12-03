//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
)

// NFSRPCOptions explicitly identifies the object and running event format.
type NFSRPCOptions struct {
	ObjectPath  string
	FormatPath  string
	BufferPages int
}

// NFSRPCStats mirrors the six u64 fields in the C stats map.
type NFSRPCStats struct {
	Seen               uint64
	ReadErrors         uint64
	Emitted            uint64
	OutputErrors       uint64
	ProgramTruncated   uint64
	ProcedureTruncated uint64
}

// NFSRPCSession owns one probe. Read has a single consumer; Close may interrupt it.
type NFSRPCSession struct {
	mu      sync.Mutex
	objects *ebpf.Collection
	reader  *perf.Reader
	link    link.Link
	drained bool
}

// OpenNFSRPC prepares the receiving buffers before attaching the producer.
func OpenNFSRPC(opts NFSRPCOptions) (_ *NFSRPCSession, resultErr error) {
	if opts.ObjectPath == "" || opts.FormatPath == "" {
		return nil, fmt.Errorf("rpc object and format paths are required")
	}
	if opts.BufferPages == 0 {
		opts.BufferPages = 8
	}
	pages := opts.BufferPages
	if pages < 1 || pages > 64 || pages&(pages-1) != 0 {
		return nil, fmt.Errorf("buffer pages must be a power of two between 1 and 64")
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
		return nil, fmt.Errorf("read rpc object %q: %w", opts.ObjectPath, err)
	}
	if spec.ByteOrder != binary.LittleEndian {
		return nil, fmt.Errorf("rpc object must be little endian")
	}
	for _, name := range []string{"config", "events", "stats"} {
		if spec.Maps[name] == nil {
			return nil, fmt.Errorf("rpc object missing map %q", name)
		}
	}
	if spec.Programs["trace_rpc_latency"] == nil {
		return nil, fmt.Errorf("rpc object missing trace_rpc_latency")
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("possible cpus: %w", err)
	}
	spec.Maps["events"].MaxEntries = uint32(cpus)
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("prepare BPF memory limit: %w", err)
	}
	objects, err := ebpf.NewCollection(spec)
	if err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			return nil, fmt.Errorf("load rpc objects: %w\n%+v", err, verifier)
		}
		return nil, fmt.Errorf("load rpc objects (check privileges and memlock): %w", err)
	}
	session := &NFSRPCSession{objects: objects}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, session.Close())
		}
	}()
	if err := objects.Maps["config"].Update(uint32(0), config, ebpf.UpdateAny); err != nil {
		return nil, fmt.Errorf("write rpc layout: %w", err)
	}
	session.reader, err = perf.NewReader(objects.Maps["events"], pages*os.Getpagesize())
	if err != nil {
		return nil, fmt.Errorf("open rpc perf reader: %w", err)
	}
	session.link, err = link.Tracepoint("sunrpc", "rpc_stats_latency", objects.Programs["trace_rpc_latency"], nil)
	if err != nil {
		return nil, fmt.Errorf("attach rpc tracepoint: %w", err)
	}
	return session, nil
}

func readNFSRPCLayout(path string) (NFSRPCLayout, error) {
	file, err := os.Open(path)
	if err != nil {
		return NFSRPCLayout{}, fmt.Errorf("open rpc format %q: %w", path, err)
	}
	format, parseErr := ParseTracepointFormat(file)
	if err := errors.Join(parseErr, file.Close()); err != nil {
		return NFSRPCLayout{}, fmt.Errorf("read rpc format %q: %w", path, err)
	}
	return ValidateNFSRPCLayout(format)
}

func encodeNFSRPCConfig(layout NFSRPCLayout) ([]byte, error) {
	offsets := []uint32{
		layout.TaskIDOffset, layout.ClientIDOffset, layout.XIDOffset, layout.VersionOffset,
		layout.PrognameOffset, layout.ProcnameOffset, layout.BacklogOffset, layout.RTTOffset,
		layout.ExecuteOffset,
	}
	if layout.PrefixSize > 65536 {
		return nil, fmt.Errorf("rpc prefix exceeds 64 kib")
	}
	data := make([]byte, 40)
	for index, offset := range offsets {
		size := uint32(4)
		if index >= 6 {
			size = 8
		}
		if offset < 8 || uint64(offset)+uint64(size) > uint64(layout.PrefixSize) {
			return nil, fmt.Errorf("rpc config slot %d outside fixed event fields", index)
		}
		binary.LittleEndian.PutUint32(data[index*4:], offset)
	}
	binary.LittleEndian.PutUint32(data[36:], layout.PrefixSize)
	return data, nil
}

// Read returns one independently owned sample or loss notification.
func (s *NFSRPCSession) Read(ctx context.Context) (Record, error) {
	if ctx == nil {
		return Record{}, fmt.Errorf("rpc read requires context")
	}
	s.mu.Lock()
	reader, drained := s.reader, s.drained
	s.mu.Unlock()
	if reader == nil {
		return Record{}, os.ErrClosed
	}
	if drained {
		return Record{}, io.EOF
	}
	record, err := readPerfRecord(ctx, reader)
	if errors.Is(err, io.EOF) {
		s.mu.Lock()
		s.drained = true
		s.mu.Unlock()
	}
	return record, err
}

// Stop detaches the producer without closing its receiving buffers.
func (s *NFSRPCSession) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link == nil {
		return nil
	}
	if err := s.link.Close(); err != nil {
		return fmt.Errorf("detach rpc: %w", err)
	}
	s.link = nil
	return nil
}

// Flush may only be called after Stop has successfully detached the producer.
func (s *NFSRPCSession) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != nil {
		return fmt.Errorf("stop rpc producer before flush")
	}
	if s.reader == nil {
		return os.ErrClosed
	}
	return s.reader.Flush()
}

// Stats sums the per-CPU counters after stopping the producer.
func (s *NFSRPCSession) Stats() (NFSRPCStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objects == nil {
		return NFSRPCStats{}, os.ErrClosed
	}
	count, err := ebpf.PossibleCPU()
	if err != nil {
		return NFSRPCStats{}, err
	}
	values := make([]NFSRPCStats, count)
	if err := s.objects.Maps["stats"].Lookup(uint32(0), &values); err != nil {
		return NFSRPCStats{}, fmt.Errorf("read rpc stats: %w", err)
	}
	var total NFSRPCStats
	for _, value := range values {
		total.Seen += value.Seen
		total.ReadErrors += value.ReadErrors
		total.Emitted += value.Emitted
		total.OutputErrors += value.OutputErrors
		total.ProgramTruncated += value.ProgramTruncated
		total.ProcedureTruncated += value.ProcedureTruncated
	}
	return total, nil
}

// Close releases all owned resources, even if an earlier release fails.
func (s *NFSRPCSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	errorsFound := []error{}
	if s.link != nil {
		errorsFound = append(errorsFound, s.link.Close())
		s.link = nil
	}
	if s.reader != nil {
		errorsFound = append(errorsFound, s.reader.Close())
		s.reader = nil
	}
	if s.objects != nil {
		for _, program := range s.objects.Programs {
			errorsFound = append(errorsFound, program.Close())
		}
		for _, objectMap := range s.objects.Maps {
			errorsFound = append(errorsFound, objectMap.Close())
		}
		s.objects = nil
	}
	return errors.Join(errorsFound...)
}

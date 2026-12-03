//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// FileOperationNames maps the BPF operation ID to its NFS kernel function name.
var FileOperationNames = map[uint32]string{
	1: "nfs_file_read",
	2: "nfs_file_write",
	3: "nfs_file_open",
	4: "nfs_fsync",
	5: "nfs_lookup",
	6: "nfs_getattr",
	7: "nfs_readdir",
	8: "nfs_atomic_open",
	9: "nfs4_file_open",
}

// FileOperationsOptions configures the NFS file operation kprobe and tracepoint session.
type FileOperationsOptions struct {
	ObjectPath    string
	TraceFSRoot   string
	BTFPath       string
	KallsymsPath  string
	MaxPending    int
	BufferPages   int
	SlowThreshold time.Duration
}

// FileOperationsSession owns the file operation BPF probes and capability map.
type FileOperationsSession struct {
	*Stream
	limit        int
	Capabilities map[string]string
	BTFSource    string
}

// FileOperationEvent represents one slow NFS file operation emitted via perf events.
type FileOperationEvent struct {
	StartNS            uint64 `json:"start_ns"`
	EndNS              uint64 `json:"end_ns"`
	DurationNS         uint64 `json:"duration_ns"`
	PID                uint32 `json:"pid"`
	TID                uint32 `json:"tid"`
	Inode              uint64 `json:"inode"`
	Offset             int64  `json:"offset"`
	Requested          uint64 `json:"requested"`
	Result             int64  `json:"result"`
	Device             uint32 `json:"device"`
	Operation          string `json:"operation"`
	Comm               string `json:"comm"`
	MetadataIncomplete bool   `json:"metadata_incomplete"`
	Deferred           bool   `json:"deferred"`
	InodeKind          string `json:"inode_kind"`
}

// FileHistogram holds per-device, per-operation latency and I/O size histograms.
type FileHistogram struct {
	Device             uint32
	Operation          string
	Outcome            uint32
	Buckets            [32]uint64
	SumNS              uint64
	Bytes              uint64
	RequestedBuckets   [32]uint64
	CompletedBuckets   [32]uint64
	RequestedBytes     uint64
	CompletedSizeBytes uint64
}

// OpenFileOperations resolves kernel BTF offsets and tracepoint layouts, then
// attaches all available NFS file operation probes.
func OpenFileOperations(opts FileOperationsOptions) (*FileOperationsSession, error) {
	if opts.MaxPending == 0 {
		opts.MaxPending = 8192
	}
	if opts.MaxPending < 1 || opts.MaxPending > 65536 {
		return nil, fmt.Errorf("file operation capacity must be 1..65536")
	}
	if opts.SlowThreshold <= 0 {
		opts.SlowThreshold = 100 * time.Millisecond
	}
	root := opts.TraceFSRoot
	var err error
	if root == "" {
		root, err = TraceRoot()
		if err != nil {
			return nil, err
		}
	}

	config := make([]byte, 48)
	binary.LittleEndian.PutUint64(config[40:], uint64(opts.SlowThreshold))
	var kernel unix.Utsname
	if err := unix.Uname(&kernel); err != nil {
		return nil, err
	}
	// Architecture pt_regs byte offsets for arg0, arg1, and return value register.
	switch unix.ByteSliceToString(kernel.Machine[:]) {
	case "x86_64":
		binary.LittleEndian.PutUint32(config[28:], 112) // di
		binary.LittleEndian.PutUint32(config[32:], 104) // si
		binary.LittleEndian.PutUint32(config[36:], 80)  // ax
	case "aarch64":
		binary.LittleEndian.PutUint32(config[28:], 0) // regs[0]
		binary.LittleEndian.PutUint32(config[32:], 8) // regs[1]
		binary.LittleEndian.PutUint32(config[36:], 0) // regs[0]
	default:
		return nil, fmt.Errorf("unsupported native kprobe architecture")
	}

	configs := map[string][]byte{"config": config}
	capabilities := map[string]string{}
	attach := []Attachment{{Program: "io_task_exit", Group: "sched", Event: "sched_process_exit"}}
	btfSource := ""

	types, typeErr := LoadKernelTypes(opts.BTFPath)
	if typeErr == nil {
		fields := []struct {
			structure, name string
			size            int
		}{
			{"kiocb", "ki_filp", 8},
			{"kiocb", "ki_pos", 8},
			{"file", "f_inode", 8},
			{"inode", "i_ino", 8},
			{"inode", "i_sb", 8},
			{"super_block", "s_dev", 4},
			{"iov_iter", "count", 8},
		}
		for i, f := range fields {
			off, err := types.Offset(f.structure, f.name, f.size)
			if err != nil {
				typeErr = err
				break
			}
			binary.LittleEndian.PutUint32(config[i*4:], off)
		}
		if typeErr == nil {
			btfSource = types.Path
		}
	}

	symbols, symErr := readKallsyms(opts.KallsymsPath)
	for _, name := range []string{"nfs_file_read", "nfs_file_write", "nfs_file_open", "nfs4_file_open", "nfs_readdir"} {
		if typeErr != nil {
			capabilities[name] = "unavailable: " + typeErr.Error()
			continue
		}
		if symErr != nil {
			capabilities[name] = "unavailable: " + symErr.Error()
			continue
		}
		if !symbols[name] {
			capabilities[name] = "unavailable: symbol absent"
			continue
		}
		attach = append(
			attach,
			Attachment{Program: "exit_" + name, Symbol: name, Return: true},
			Attachment{Program: "enter_" + name, Symbol: name},
		)
		capabilities[name] = "kprobe/kretprobe; core offsets from " + types.Path
	}

	metaOps := []struct {
		name string
		op   uint32
	}{
		{"nfs_fsync", 4},
		{"nfs_lookup", 5},
		{"nfs_getattr", 6},
		{"nfs_atomic_open", 8},
	}
	for _, item := range metaOps {
		enterFmt, err := EventFormat(root, "nfs", item.name+"_enter")
		if err != nil {
			capabilities[item.name] = "unavailable: " + err.Error()
			continue
		}
		exitFmt, err := EventFormat(root, "nfs", item.name+"_exit")
		if err != nil {
			capabilities[item.name] = "unavailable: " + err.Error()
			continue
		}
		dev, err := RequireField(enterFmt, "dev", 4, false)
		if err != nil {
			capabilities[item.name] = "unavailable: " + err.Error()
			continue
		}
		inode, err := RequireField(enterFmt, "fileid", 8, false)
		if err != nil {
			inode, err = RequireField(enterFmt, "dir", 8, false)
		}
		if err != nil {
			capabilities[item.name] = "unavailable: " + err.Error()
			continue
		}
		resultField, exists := exitFmt.Fields["error"]
		if !exists || (resultField.Size != 4 && resultField.Size != 8) {
			capabilities[item.name] = "unavailable: unsupported error field"
			continue
		}
		result, err := RequireField(exitFmt, "error", resultField.Size, resultField.Signed)
		if err != nil {
			capabilities[item.name] = "unavailable: " + err.Error()
			continue
		}
		unsigned := uint32(0)
		if !resultField.Signed {
			unsigned = 1
		}
		data := make([]byte, 24)
		for i, v := range []uint32{dev, inode, result, 1, resultField.Size, unsigned} {
			binary.LittleEndian.PutUint32(data[i*4:], v)
		}
		configs[fmt.Sprintf("metadata:%d", item.op)] = data
		attach = append(
			attach,
			Attachment{Program: "exit_" + item.name, Group: "nfs", Event: item.name + "_exit"},
			Attachment{Program: "enter_" + item.name, Group: "nfs", Event: item.name + "_enter"},
		)
		capabilities[item.name] = "tracepoint function boundary"
	}

	if len(attach) == 1 {
		return nil, fmt.Errorf("no usable NFS file operation probes: %v", capabilities)
	}
	stream, err := OpenStream(
		opts.ObjectPath,
		opts.BufferPages,
		map[string]uint32{"pending": uint32(opts.MaxPending)},
		configs,
		attach,
	)
	if err != nil {
		return nil, err
	}
	return &FileOperationsSession{
		Stream:       stream,
		limit:        opts.MaxPending,
		Capabilities: capabilities,
		BTFSource:    btfSource,
	}, nil
}

// DecodeFileOperationEvent decodes one 96-byte slow file operation perf sample.
func DecodeFileOperationEvent(data []byte) (FileOperationEvent, error) {
	if len(data) < 96 || len(data) > 103 {
		return FileOperationEvent{}, fmt.Errorf("invalid file operation event size")
	}
	o := binary.LittleEndian
	start, end, id := o.Uint64(data), o.Uint64(data[8:]), o.Uint64(data[16:])
	op := o.Uint32(data[60:])
	flags := o.Uint32(data[64:])
	if start == 0 || end < start || FileOperationNames[op] == "" {
		return FileOperationEvent{}, fmt.Errorf("invalid file operation fields")
	}
	comm, err := readCString(data[72:88])
	if err != nil {
		return FileOperationEvent{}, err
	}
	inodeKind := "vfs_inode"
	if flags&4 != 0 {
		inodeKind = "nfs_fileid"
	}
	if flags&8 != 0 {
		inodeKind = "nfs_directory_fileid"
	}
	return FileOperationEvent{
		InodeKind:          inodeKind,
		StartNS:            start,
		EndNS:              end,
		DurationNS:         end - start,
		PID:                uint32(id >> 32),
		TID:                uint32(id),
		Inode:              o.Uint64(data[24:]),
		Offset:             int64(o.Uint64(data[32:])),
		Requested:          o.Uint64(data[40:]),
		Result:             int64(o.Uint64(data[48:])),
		Device:             o.Uint32(data[56:]),
		Operation:          FileOperationNames[op],
		Comm:               comm,
		MetadataIncomplete: flags&1 != 0,
		Deferred:           flags&2 != 0,
	}, nil
}

// Histograms reads and sums all per-CPU latency and size buckets from BPF maps.
func (s *FileOperationsSession) Histograms(ctx context.Context) ([]FileHistogram, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objects == nil {
		return nil, os.ErrClosed
	}
	m := s.objects.Maps["histograms"]
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}

	out := map[string]*FileHistogram{}
	next, err := m.NextKeyBytes(nil)
	step := 0
	for next != nil || err != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err != nil {
			return nil, err
		}
		step++
		if step > 16384 {
			return nil, fmt.Errorf("file histogram iteration limit")
		}
		if len(next) != 16 {
			return nil, fmt.Errorf("invalid file histogram key")
		}
		o := binary.LittleEndian
		dev, op, outcome, bin := o.Uint32(next), o.Uint32(next[4:]), o.Uint32(next[8:]), o.Uint32(next[12:])
		if FileOperationNames[op] == "" || outcome > 2 || bin > 99 {
			return nil, fmt.Errorf("invalid file histogram fields")
		}
		key := string(next[:12])
		h := out[key]
		if h == nil {
			h = &FileHistogram{Device: dev, Operation: FileOperationNames[op], Outcome: outcome}
			out[key] = h
		}
		values := make([]uint64, cpus)
		if err := m.Lookup(next, &values); err != nil {
			return nil, err
		}
		var n uint64
		for _, v := range values {
			n += v
		}
		switch {
		case bin < 32:
			h.Buckets[bin] = n
		case bin == 32:
			h.SumNS = n
		case bin == 33:
			h.Bytes = n
		case bin >= 34 && bin < 66:
			h.RequestedBuckets[bin-34] = n
		case bin >= 66 && bin < 98:
			h.CompletedBuckets[bin-66] = n
		case bin == 98:
			h.RequestedBytes = n
		case bin == 99:
			h.CompletedSizeBytes = n
		}
		next, err = m.NextKeyBytes(next)
	}

	result := make([]FileHistogram, 0, len(out))
	for _, v := range out {
		result = append(result, *v)
	}
	return result, nil
}

// Pending returns a bounded snapshot of currently in-flight file operations.
func (s *FileOperationsSession) Pending(ctx context.Context) (map[string][]byte, bool, error) {
	return s.Entries(ctx, "pending", s.limit)
}

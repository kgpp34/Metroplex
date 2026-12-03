//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// ProfileOptions configures an on-demand CPU or off-CPU eBPF profile session.
type ProfileOptions struct {
	ObjectPath  string
	TraceFSRoot string
	Mode        string
	PID         int
	Frequency   int
	UserStacks  bool
	NFSOnly     bool
}

// ProfileSession owns perf event FDs and BPF probes for a single profile run.
type ProfileSession struct {
	stream *Stream
	mu     sync.Mutex
	fds    []int
	Mode   string
}

// StackSample holds one aggregated kernel/user stack trace and its sample count
// or accumulated off-CPU nanoseconds.
type StackSample struct {
	Kind        uint32   `json:"kind"`
	Kernel      []uint64 `json:"kernel"`
	User        []uint64 `json:"user"`
	Value       uint64   `json:"value"`
	KernelError int32    `json:"kernel_error"`
	UserError   int32    `json:"user_error"`
}

// OpenProfile loads and attaches the CPU perf sampler or off-CPU scheduler
// tracepoints, optionally scoped to observed NFS function execution windows.
func OpenProfile(opts ProfileOptions) (_ *ProfileSession, resultErr error) {
	if opts.PID < 1 {
		return nil, fmt.Errorf("profile requires a positive host PID")
	}
	if opts.Frequency == 0 {
		opts.Frequency = 49
	}
	if opts.Frequency < 1 || opts.Frequency > 199 {
		return nil, fmt.Errorf("profile frequency must be 1..199")
	}
	if opts.Mode != "cpu" && opts.Mode != "offcpu" {
		return nil, fmt.Errorf("profile mode must be cpu or offcpu")
	}

	config := make([]byte, 32)
	binary.LittleEndian.PutUint32(config, uint32(opts.PID))
	if opts.UserStacks {
		binary.LittleEndian.PutUint32(config[20:], 1)
	}

	attach := []Attachment{}
	if opts.Mode == "cpu" {
		attach = append(attach, Attachment{Program: "sample_cpu", Group: "perf"})
	} else {
		root := opts.TraceFSRoot
		var err error
		if root == "" {
			root, err = TraceRoot()
			if err != nil {
				return nil, err
			}
		}
		sw, err := EventFormat(root, "sched", "sched_switch")
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(filepath.Join(root, "events/sched/sched_switch/format"))
		if err != nil {
			return nil, err
		}
		mask, err := schedPreemptMask(string(raw))
		if err != nil {
			return nil, err
		}
		binary.LittleEndian.PutUint32(config[28:], mask)
		wake, err := EventFormat(root, "sched", "sched_wakeup")
		if err != nil {
			return nil, err
		}
		fields := []struct {
			format TracepointFormat
			name   string
			size   uint32
		}{
			{sw, "prev_pid", 4},
			{sw, "prev_state", 8},
			{sw, "next_pid", 4},
			{wake, "pid", 4},
		}
		for i, f := range fields {
			off, err := RequireField(f.format, f.name, f.size, true)
			if err != nil {
				return nil, err
			}
			binary.LittleEndian.PutUint32(config[(i+1)*4:], off)
		}
		attach = append(
			attach,
			Attachment{Program: "profile_exit", Group: "sched", Event: "sched_process_exit"},
			Attachment{Program: "profile_wake", Group: "sched", Event: "sched_wakeup"},
			Attachment{Program: "profile_switch", Group: "sched", Event: "sched_switch"},
		)
	}

	if opts.NFSOnly {
		binary.LittleEndian.PutUint32(config[24:], 1)
		symbols, _ := readKallsyms("/proc/kallsyms")
		scopes := 0
		for _, name := range []string{"nfs_file_read", "nfs_file_write", "nfs_file_open", "nfs4_file_open", "nfs_readdir"} {
			if symbols[name] {
				attach = append(
					attach,
					Attachment{Program: "scope_return", Symbol: name, Return: true},
					Attachment{Program: "scope_enter", Symbol: name},
				)
				scopes++
			}
		}
		root := opts.TraceFSRoot
		if root == "" {
			root, _ = TraceRoot()
		}
		for _, name := range []string{"nfs_fsync", "nfs_getattr", "nfs_lookup"} {
			if _, err := EventFormat(root, "nfs", name+"_enter"); err == nil {
				if _, err = EventFormat(root, "nfs", name+"_exit"); err == nil {
					attach = append(
						attach,
						Attachment{Program: "scope_trace_exit", Group: "nfs", Event: name + "_exit"},
						Attachment{Program: "scope_trace_enter", Group: "nfs", Event: name + "_enter"},
					)
					scopes++
				}
			}
		}
		if scopes == 0 {
			return nil, fmt.Errorf("NFS-only profile has no attachable NFS scope probes")
		}
		if opts.Mode == "cpu" {
			attach = append(attach, Attachment{Program: "profile_exit", Group: "sched", Event: "sched_process_exit"})
		}
	}

	stream, err := OpenStream(opts.ObjectPath, 8, nil, map[string][]byte{"config": config}, attach)
	if err != nil {
		return nil, err
	}
	s := &ProfileSession{stream: stream, fds: []int{}, Mode: opts.Mode}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, s.Close())
		}
	}()

	if opts.Mode == "cpu" {
		data, err := os.ReadFile("/sys/devices/system/cpu/online")
		if err != nil {
			return nil, err
		}
		cpus, err := parseCPUList(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, err
		}
		for _, cpu := range cpus {
			attr := unix.PerfEventAttr{
				Type:   unix.PERF_TYPE_SOFTWARE,
				Size:   uint32(128),
				Config: unix.PERF_COUNT_SW_CPU_CLOCK,
				Sample: uint64(opts.Frequency),
				Bits:   1 | (1 << 10), // disabled | freq
				Wakeup: 1,
			}
			fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
			if err != nil {
				return nil, fmt.Errorf("open profile perf event on CPU %d: %w", cpu, err)
			}
			s.fds = append(s.fds, fd)
			if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, stream.objects.Programs["sample_cpu"].FD()); err != nil {
				return nil, err
			}
			if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func parseCPUList(text string) ([]int, error) {
	out := []int{}
	seen := map[int]bool{}
	for _, part := range strings.Split(text, ",") {
		a, b, rangeOK := strings.Cut(part, "-")
		start, err := strconv.Atoi(a)
		if err != nil || start < 0 {
			return nil, fmt.Errorf("invalid online CPU list")
		}
		end := start
		if rangeOK {
			end, err = strconv.Atoi(b)
			if err != nil || end < start || end > 1048576 {
				return nil, fmt.Errorf("invalid CPU range")
			}
		}
		for i := start; i <= end; i++ {
			if !seen[i] {
				out = append(out, i)
				seen[i] = true
			}
		}
	}
	return out, nil
}

// Stop detaches perf event FDs and BPF links while preserving maps for Snapshot.
func (s *ProfileSession) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	errs := []error{}
	for _, fd := range s.fds {
		errs = append(errs, unix.Close(fd))
	}
	s.fds = []int{}
	errs = append(errs, s.stream.Stop())
	return errors.Join(errs...)
}

// Close stops all probes and releases BPF maps, programs, and perf FDs.
func (s *ProfileSession) Close() error {
	return errors.Join(s.Stop(), s.stream.Close())
}

// Snapshot reads aggregated stack samples and pending-blocked counts from BPF maps.
func (s *ProfileSession) Snapshot(ctx context.Context) ([]StackSample, []uint64, error) {
	entries, incomplete, err := s.stream.Entries(ctx, "samples", 16384)
	if err != nil {
		return nil, nil, err
	}
	if incomplete {
		return nil, nil, fmt.Errorf("profile snapshot iteration incomplete")
	}
	pending, partial, err := s.stream.Entries(ctx, "blocked", 8192)
	if err != nil {
		return nil, nil, err
	}
	pendingQuality := []uint64{uint64(len(pending)), 0}
	if partial {
		pendingQuality[1] = 1
	}

	out := []StackSample{}
	o := binary.LittleEndian
	s.stream.mu.Lock()
	defer s.stream.mu.Unlock()
	if s.stream.objects == nil {
		return nil, nil, os.ErrClosed
	}
	stacks := s.stream.objects.Maps["stacks"]
	readStack := func(id int32) ([]uint64, error) {
		result := []uint64{}
		if id < 0 {
			return result, nil
		}
		data, err := stacks.LookupBytes(uint32(id))
		if err != nil {
			return nil, err
		}
		for i := 0; i+8 <= len(data); i += 8 {
			pc := o.Uint64(data[i:])
			if pc == 0 {
				break
			}
			result = append(result, pc)
		}
		return result, nil
	}
	for key, data := range entries {
		if len(key) != 16 || len(data) != 8 {
			return nil, nil, fmt.Errorf("invalid stack sample ABI")
		}
		k := []byte(key)
		kid, uid := int32(o.Uint32(k[4:])), int32(o.Uint32(k[8:]))
		kernel, err := readStack(kid)
		if err != nil {
			return nil, nil, err
		}
		user, err := readStack(uid)
		if err != nil {
			return nil, nil, err
		}
		sample := StackSample{
			Kind:   o.Uint32(k),
			Kernel: kernel,
			User:   user,
			Value:  o.Uint64(data),
		}
		if kid < 0 {
			sample.KernelError = kid
		}
		if uid < 0 {
			sample.UserError = uid
		}
		out = append(out, sample)
	}
	return out, pendingQuality, nil
}

// Stats returns the summed per-CPU profile quality counters.
func (s *ProfileSession) Stats() ([]uint64, error) {
	return s.stream.Counters("stats", 8)
}

// KretprobeMisses reports missed kretprobe invocations for NFS scope probes.
func (s *ProfileSession) KretprobeMisses() (uint64, bool) {
	return s.stream.KretprobeMisses()
}

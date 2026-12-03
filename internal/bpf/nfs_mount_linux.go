//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"golang.org/x/sys/unix"
)

// NFSMountOptions configures the NFS mount syscall and helper probe session.
type NFSMountOptions struct {
	ObjectPath  string
	TraceFSRoot string
	MaxPending  int
	BufferPages int
	Helpers     bool
}

// NFSMountSession owns the active mount tracepoint probes and perf stream.
type NFSMountSession struct {
	*Stream
	limit          int
	stoppedNS      atomic.Uint64
	HelperCoverage bool
}

// NFSMountPending describes one in-flight mount syscall or helper process.
type NFSMountPending struct {
	PID     uint32 `json:"pid"`
	TID     uint32 `json:"tid"`
	StartNS uint64 `json:"start_ns"`
	AgeNS   uint64 `json:"age_ns"`
	FSType  string `json:"fstype"`
	Source  string `json:"requested_source"`
	Target  string `json:"requested_target"`
	Flags   uint64 `json:"mount_flags"`
	Kind    uint64 `json:"kind"`
}

// NFSMountPendingSnapshot captures in-flight mounts and the monotonic clock
// reference used to compute their ages.
type NFSMountPendingSnapshot struct {
	Items           []NFSMountPending `json:"items"`
	Incomplete      bool              `json:"incomplete"`
	ProducerStopped bool              `json:"producer_stopped"`
	AgeAsOfNS       uint64            `json:"age_as_of_ns"`
}

// MountObject selects mount_attempt_user.bpf.o when the kernel supports
// bpf_probe_read_user_str, falling back to mount_attempt.bpf.o on older kernels.
func MountObject(dir string) string {
	modern := filepath.Join(dir, "mount_attempt_user.bpf.o")
	if _, err := os.Stat(modern); err == nil && features.HaveProgramHelper(ebpf.TracePoint, asm.FnProbeReadUserStr) == nil {
		return modern
	}
	return filepath.Join(dir, "mount_attempt.bpf.o")
}

// OpenNFSMount validates syscall tracepoint layouts and attaches mount probes.
func OpenNFSMount(opts NFSMountOptions) (*NFSMountSession, error) {
	if opts.MaxPending == 0 {
		opts.MaxPending = 1024
	}
	if opts.MaxPending < 1 || opts.MaxPending > 4096 {
		return nil, fmt.Errorf("mount capacity must be 1..4096")
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return nil, err
	}
	arch := unix.ByteSliceToString(u.Machine[:])
	if arch != "x86_64" && arch != "aarch64" {
		return nil, fmt.Errorf("mount probe requires native x86_64/aarch64")
	}
	root := opts.TraceFSRoot
	var err error
	if root == "" {
		root, err = TraceRoot()
		if err != nil {
			return nil, err
		}
	}
	enter, err := EventFormat(root, "syscalls", "sys_enter_mount")
	if err != nil {
		return nil, err
	}
	exit, err := EventFormat(root, "syscalls", "sys_exit_mount")
	if err != nil {
		return nil, err
	}
	if _, err = ValidateNFSMountLayout(enter, exit); err != nil {
		return nil, err
	}

	// Attach exit and cleanup hooks before sys_enter_mount to avoid orphaned starts.
	attach := []Attachment{
		{Program: "trace_mount_exit", Group: "syscalls", Event: "sys_exit_mount"},
		{Program: "trace_mount_task_exit", Group: "sched", Event: "sched_process_exit"},
	}
	helpers := false
	if opts.Helpers {
		if f, err := EventFormat(root, "sched", "sched_process_exec"); err == nil {
			if field, ok := f.Fields["filename"]; ok && field.Size == 4 && field.Offset == 8 {
				helpers = true
				attach = append(attach, Attachment{Program: "trace_mount_exec", Group: "sched", Event: "sched_process_exec"})
			}
		}
		if helpers {
			if f, err := EventFormat(root, "syscalls", "sys_enter_exit_group"); err == nil {
				if field, ok := f.Fields["error_code"]; ok && field.Size == 8 && field.Offset == 16 {
					attach = append(attach, Attachment{Program: "trace_mount_exit_code", Group: "syscalls", Event: "sys_enter_exit_group"})
				}
			}
		}
	}
	attach = append(attach, Attachment{Program: "trace_mount_enter", Group: "syscalls", Event: "sys_enter_mount"})

	s, err := OpenStream(
		filepath.Clean(opts.ObjectPath),
		opts.BufferPages,
		map[string]uint32{"pending": uint32(opts.MaxPending), "commands": uint32(opts.MaxPending)},
		nil,
		attach,
	)
	if err != nil {
		return nil, err
	}
	return &NFSMountSession{Stream: s, limit: opts.MaxPending, HelperCoverage: helpers}, nil
}

// Stop detaches all mount probes and freezes the age clock for subsequent snapshots.
func (s *NFSMountSession) Stop() error {
	if err := s.Stream.Stop(); err != nil {
		return err
	}
	now, err := MonotonicNS()
	if err != nil {
		return err
	}
	s.stoppedNS.CompareAndSwap(0, now)
	return nil
}

// Pending returns a bounded snapshot of currently in-flight NFS mount syscalls
// and mount.nfs helpers sorted by start timestamp.
func (s *NFSMountSession) Pending(ctx context.Context) (NFSMountPendingSnapshot, error) {
	entries, incomplete, err := s.Entries(ctx, "pending", s.limit)
	if err != nil {
		return NFSMountPendingSnapshot{}, err
	}
	now, err := MonotonicNS()
	if err != nil {
		return NFSMountPendingSnapshot{}, err
	}
	stop := s.stoppedNS.Load()
	if stop == 0 {
		stop = s.StoppedAtNS()
	}
	if stop != 0 {
		now = stop
	}

	out := NFSMountPendingSnapshot{
		Items:           []NFSMountPending{},
		Incomplete:      incomplete,
		ProducerStopped: stop != 0,
		AgeAsOfNS:       now,
	}
	o := binary.LittleEndian
	for key, value := range entries {
		if len(key) != 8 || len(value) != 256 {
			return out, fmt.Errorf("invalid pending mount ABI")
		}
		start := o.Uint64(value[8:])
		if start == 0 || start > now {
			out.Incomplete = true
			continue
		}
		id := o.Uint64([]byte(key))
		fs, err := readCString(value[48:56])
		if err != nil {
			return out, err
		}
		src, err := readCString(value[64:160])
		if err != nil {
			return out, err
		}
		target, err := readCString(value[160:256])
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, NFSMountPending{
			PID:     uint32(id >> 32),
			TID:     uint32(id),
			StartNS: start,
			AgeNS:   now - start,
			FSType:  fs,
			Source:  src,
			Target:  target,
			Flags:   o.Uint64(value[32:]),
			Kind:    1,
		})
	}
	if s.HelperCoverage {
		commands, partial, err := s.Entries(ctx, "commands", s.limit)
		if err != nil {
			return out, err
		}
		out.Incomplete = out.Incomplete || partial
		for key, value := range commands {
			if len(key) != 8 || len(value) != 120 {
				return out, fmt.Errorf("invalid mount helper pending ABI")
			}
			start := o.Uint64(value)
			if start == 0 || start > now {
				out.Incomplete = true
				continue
			}
			name, err := readCString(value[24:120])
			if err != nil {
				return out, err
			}
			pid := uint32(o.Uint64([]byte(key)))
			out.Items = append(out.Items, NFSMountPending{
				PID:     pid,
				TID:     pid,
				StartNS: start,
				AgeNS:   now - start,
				Source:  name,
				FSType:  "mount_helper",
				Kind:    2,
			})
		}
	}
	sort.Slice(out.Items, func(i, j int) bool {
		if out.Items[i].StartNS != out.Items[j].StartNS {
			return out.Items[i].StartNS < out.Items[j].StartNS
		}
		return out.Items[i].TID < out.Items[j].TID
	})
	return out, nil
}

// Stats returns the summed per-CPU mount probe quality counters.
func (s *NFSMountSession) Stats() ([]uint64, error) {
	return s.Counters("stats", 16)
}

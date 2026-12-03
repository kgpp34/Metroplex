//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"golang.org/x/sys/unix"

	"metroplex.local/metroplex/internal/bpf"
	"metroplex.local/metroplex/internal/collector/nfs"
)

// runDiscover prints the discovered NFS filesystems and mountstats snapshot as JSON.
func runDiscover(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("discover", flag.ContinueOnError)
	f.SetOutput(stderr)
	proc := f.String("proc-root", "/proc", "host procfs root")
	all := f.Bool("all-mount-namespaces", true, "read unique mount namespaces")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 {
		return 2
	}

	collect, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	result, err := nfs.Discover(collect, nfs.DiscoveryOptions{
		ProcRoot:      *proc,
		AllNamespaces: *all,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// runDoctor performs non-destructive kernel capability, tracefs, BTF, and ELF checks.
func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("doctor", flag.ContinueOnError)
	f.SetOutput(stderr)
	btfPath := f.String("btf", "", "matching BTF override")
	objectDir := f.String("bpf-dir", defaultBPFDir(), "compiled object directory")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 {
		return 2
	}

	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	checks := map[string]string{}
	report := map[string]any{
		"kernel":               unix.ByteSliceToString(u.Release[:]),
		"architecture":         unix.ByteSliceToString(u.Machine[:]),
		"target_compatibility": "runtime checks only; not a production acceptance",
		"checks":               checks,
	}

	root, traceErr := bpf.TraceRoot()
	if traceErr != nil {
		checks["tracefs"] = traceErr.Error()
	} else {
		checks["tracefs"] = root
		requiredEvents := [][2]string{
			{"syscalls", "sys_enter_mount"},
			{"syscalls", "sys_exit_mount"},
			{"sunrpc", "rpc_stats_latency"},
			{"sunrpc", "rpc_request"},
			{"sunrpc", "rpc_task_complete"},
			{"sched", "sched_switch"},
		}
		for _, pair := range requiredEvents {
			key := pair[0] + ":" + pair[1]
			if _, err := bpf.EventFormat(root, pair[0], pair[1]); err != nil {
				checks[key] = err.Error()
			} else {
				checks[key] = "available"
			}
		}
	}

	mapTypes := map[string]ebpf.MapType{
		"hash":             ebpf.Hash,
		"per_cpu_hash":     ebpf.PerCPUHash,
		"perf_event_array": ebpf.PerfEventArray,
		"stack_trace":      ebpf.StackTrace,
	}
	for name, kind := range mapTypes {
		if err := features.HaveMapType(kind); err != nil {
			checks["map_"+name] = err.Error()
		} else {
			checks["map_"+name] = "supported"
		}
	}

	if err := features.HaveProgramHelper(ebpf.TracePoint, asm.FnProbeReadUserStr); err != nil {
		checks["read_user_string"] = err.Error()
	} else {
		checks["read_user_string"] = "supported"
	}

	if types, err := bpf.LoadKernelTypes(*btfPath); err != nil {
		checks["core_btf"] = err.Error()
	} else {
		checks["core_btf"] = types.Path
	}

	objects := []string{"mount_attempt", "rpc_metrics", "rpc_flow", "file_operations", "data_path", "profile"}
	for _, name := range objects {
		p := filepath.Join(*objectDir, name+".bpf.o")
		if _, err := ebpf.LoadCollectionSpec(p); err != nil {
			checks["object_"+name] = err.Error()
		} else {
			checks["object_"+name] = "ELF parsed (not attached)"
		}
	}

	if ctx.Err() != nil {
		return 130
	}
	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

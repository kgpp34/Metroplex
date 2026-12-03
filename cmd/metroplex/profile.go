//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"metroplex.local/metroplex/internal/agent"
	profiledata "metroplex.local/metroplex/internal/profile"
)

// runProfile captures an on-demand CPU or off-CPU profile for a target host PID.
func runProfile(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("profile", flag.ContinueOnError)
	f.SetOutput(stderr)
	dir := f.String("bpf-dir", defaultBPFDir(), "BPF object directory")
	proc := f.String("proc-root", "/proc", "host procfs root")
	trace := f.String("tracefs", "", "tracefs root")
	pid := f.Int("pid", 0, "target host PID")
	mode := f.String("mode", "offcpu", "cpu or offcpu")
	duration := f.Duration("duration", 10*time.Second, "profile duration, 1s..60s")
	frequency := f.Int("frequency", 49, "CPU sampling frequency, 1..199")
	user := f.Bool("user-stacks", false, "also attempt user stacks")
	nfsOnly := f.Bool("nfs-only", true, "restrict to observed NFS function execution windows")
	output := f.String("output", "", "output directory for JSON and separate folded stack files")

	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	invalid := f.NArg() != 0 ||
		*pid < 1 ||
		*duration < time.Second || *duration > time.Minute ||
		(*mode != "cpu" && *mode != "offcpu") ||
		*frequency < 1 || *frequency > 199
	if invalid {
		fmt.Fprintln(stderr, "profile requires pid, mode cpu/offcpu, duration 1s..60s and frequency 1..199")
		return 2
	}

	result, err := agent.CaptureProfile(ctx, *dir, *proc, *trace, *pid, *mode, *duration, *frequency, *user, *nfsOnly)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *output != "" {
		if err := profiledata.Save(result, *output); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if err := profiledata.WriteJSON(stdout, result); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

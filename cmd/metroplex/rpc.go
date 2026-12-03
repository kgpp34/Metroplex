//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"golang.org/x/sys/unix"

	"metroplex.local/metroplex/internal/bpf"
	"metroplex.local/metroplex/internal/collector/nfs"
)

// runRPC streams raw sunrpc:rpc_stats_latency events for a bounded duration.
func runRPC(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("rpc", flag.ContinueOnError)
	flags.SetOutput(stderr)

	var opts bpf.NFSRPCOptions
	var duration time.Duration
	flags.StringVar(&opts.ObjectPath, "object", "", "compiled RPC BPF ELF")
	flags.StringVar(&opts.FormatPath, "format", "", "running tracefs RPC event format")
	flags.IntVar(&opts.BufferPages, "buffer-pages", 8, "perf data pages per CPU (power of two, 1..64)")
	flags.DurationVar(&duration, "duration", 10*time.Second, "collection duration (1s..60s)")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	invalidDuration := duration < time.Second || duration > time.Minute
	invalidPaths := opts.ObjectPath == "" || opts.FormatPath == ""
	invalidPages := opts.BufferPages < 1 || opts.BufferPages > 64 || opts.BufferPages&(opts.BufferPages-1) != 0
	if flags.NArg() != 0 || invalidDuration || invalidPaths || invalidPages {
		fmt.Fprintln(stderr, "rpc requires object/format paths, duration 1s..60s, and power-of-two buffer pages 1..64")
		return 2
	}

	var identity unix.Utsname
	if err := unix.Uname(&identity); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	metadata := map[string]string{
		"kind":           "session",
		"kernel_release": unix.ByteSliceToString(identity.Release[:]),
		"kernel_machine": unix.ByteSliceToString(identity.Machine[:]),
		"latency_unit":   "unverified",
	}
	if err := json.NewEncoder(stderr).Encode(metadata); err != nil {
		return 1
	}

	encoder := json.NewEncoder(stdout)
	collectionCtx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	stats, collectErr := nfs.CollectRPC(collectionCtx, opts, func(event bpf.NFSRPCEvent) error {
		return encoder.Encode(event)
	})
	summaryErr := json.NewEncoder(stderr).Encode(stats)
	if err := errors.Join(collectErr, summaryErr); err != nil {
		fmt.Fprintf(stderr, "rpc: %v\n", err)
		if ctx.Err() != nil {
			return 130
		}
		return 1
	}
	return 0
}

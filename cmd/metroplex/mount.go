//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"metroplex.local/metroplex/internal/bpf"
)

// runMount passively observes NFS mount syscalls and optional mount.nfs helpers
// for a bounded duration, streaming events and periodic pending snapshots as NDJSON.
func runMount(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	f := flag.NewFlagSet("mount", flag.ContinueOnError)
	f.SetOutput(stderr)
	dir := f.String("bpf-dir", defaultBPFDir(), "BPF object directory")
	object := f.String("object", "", "explicit mount BPF object override")
	root := f.String("tracefs", "", "tracefs root")
	duration := f.Duration("duration", 10*time.Second, "observation duration, 1s..5m")
	helper := f.Bool("helpers", true, "also observe mount.nfs exec-to-exit intervals")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *duration < time.Second || *duration > 5*time.Minute {
		fmt.Fprintln(stderr, "duration must be 1s..5m")
		return 2
	}
	if f.NArg() != 0 {
		fmt.Fprintln(stderr, "mount is a passive observer; run mount commands in another terminal")
		return 2
	}
	if *object == "" {
		*object = bpf.MountObject(*dir)
	}

	session, err := bpf.OpenNFSMount(bpf.NFSMountOptions{
		ObjectPath:  *object,
		TraceFSRoot: *root,
		MaxPending:  1024,
		BufferPages: 8,
		Helpers:     *helper,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer session.Close()

	readCtx, cancel := context.WithTimeout(ctx, *duration)
	defer cancel()

	records := make(chan bpf.Record, 64)
	readErr := make(chan error, 1)
	done := make(chan struct{})
	var dropped atomic.Uint64
	go func() {
		defer close(done)
		for {
			record, err := session.Read(readCtx)
			if err != nil {
				readErr <- err
				return
			}
			select {
			case records <- record:
			default:
				dropped.Add(1)
			}
		}
	}()

	encoder := json.NewEncoder(stdout)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	code := 0
	running := true
	consume := func(record bpf.Record) {
		if record.LostSamples > 0 {
			if err := encoder.Encode(map[string]any{"kind": "perf_lost", "count": record.LostSamples}); err != nil {
				code = 1
				running = false
			}
			return
		}
		event, err := bpf.DecodeNFSMountEvent(record.RawSample)
		if err != nil {
			fmt.Fprintln(stderr, err)
			code = 1
			return
		}
		if err := encoder.Encode(event); err != nil {
			code = 1
			running = false
		}
	}

	for running {
		select {
		case record := <-records:
			consume(record)
		case err := <-readErr:
			if readCtx.Err() == nil {
				fmt.Fprintln(stderr, err)
				code = 1
			}
			running = false
		case <-ticker.C:
			if snapshot, err := session.Pending(readCtx); err == nil {
				if err := encoder.Encode(map[string]any{"kind": "pending", "snapshot": snapshot}); err != nil {
					code = 1
					running = false
				}
			}
		case <-readCtx.Done():
			running = false
		}
	}

	cancel()
	<-done

	if err := session.Stop(); err != nil {
		fmt.Fprintln(stderr, err)
		code = 1
	} else if err := session.Flush(); err != nil {
		fmt.Fprintln(stderr, err)
		code = 1
	} else {
		drain, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		for {
			record, err := session.Read(drain)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				fmt.Fprintln(stderr, err)
				code = 1
				break
			}
			consume(record)
		}
		stop()
	}

	for len(records) > 0 {
		consume(<-records)
	}
	if counters, err := session.Stats(); err == nil {
		_ = json.NewEncoder(stderr).Encode(map[string]any{
			"kind":                    "quality",
			"counters":                counters,
			"userspace_queue_dropped": dropped.Load(),
			"helper_coverage":         session.HelperCoverage,
		})
	}
	if err := session.Close(); err != nil {
		fmt.Fprintln(stderr, err)
		code = 1
	}
	if ctx.Err() != nil {
		return 130
	}
	return code
}

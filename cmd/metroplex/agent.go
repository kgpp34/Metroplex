//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"metroplex.local/metroplex/internal/agent"
)

// defaultBPFDir returns the sibling bpf directory next to the running binary.
func defaultBPFDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "bpf"
	}
	return filepath.Join(filepath.Dir(exe), "bpf")
}

// runAgent parses flags and runs the continuous observability daemon.
func runAgent(ctx context.Context, args []string, stderr io.Writer) int {
	f := flag.NewFlagSet("agent", flag.ContinueOnError)
	f.SetOutput(stderr)

	var cfg agent.Config
	var required string
	f.StringVar(&cfg.BPFDir, "bpf-dir", defaultBPFDir(), "directory containing this architecture's compiled BPF objects")
	f.StringVar(&cfg.ProcRoot, "proc-root", "/proc", "host procfs root")
	f.StringVar(&cfg.BTFPath, "btf", "", "matching core BTF; external BTF requires its import manifest")
	f.StringVar(&cfg.TraceFSRoot, "tracefs", "", "tracefs root (auto detect if empty)")
	f.StringVar(&cfg.Listen, "listen", "127.0.0.1:9436", "HTTP listen address")
	f.StringVar(&cfg.Node, "node", os.Getenv("NODE_NAME"), "node name for metadata")
	f.StringVar(&cfg.TokenFile, "diagnostic-token-file", "", "bearer token for non-loopback diagnostic access")
	f.StringVar(&cfg.RPCUnit, "rpc-time-unit", "raw", "raw (unverified), us or ns; conversion requires operator confirmation")
	f.DurationVar(&cfg.Interval, "interval", 5*time.Second, "snapshot interval, 1s..60s")
	f.DurationVar(&cfg.SlowThreshold, "slow-threshold", 100*time.Millisecond, "function and RPC lifecycle slow-event threshold")
	f.DurationVar(&cfg.SnapshotTimeout, "snapshot-timeout", 5*time.Second, "cooperative snapshot deadline")
	f.IntVar(&cfg.MaxOperations, "max-operations", 128, "maximum RPC operation groups")
	f.IntVar(&cfg.MaxPending, "max-pending", 8192, "maximum pending RPC/function requests (mount limited to 4096)")
	f.IntVar(&cfg.BufferPages, "buffer-pages", 8, "perf data pages per CPU")
	f.IntVar(&cfg.EventLimit, "event-limit", 512, "maximum retained detailed events")
	f.BoolVar(&cfg.AllNamespaces, "all-mount-namespaces", true, "discover unique host mount namespaces")
	f.BoolVar(&cfg.MountHelpers, "mount-helpers", true, "observe successful mount.nfs exec-to-exit intervals")
	f.BoolVar(&cfg.EnableProfileAPI, "enable-profile-api", false, "enable authenticated on-demand profile endpoint")
	f.BoolVar(&cfg.Kubernetes, "kubernetes", os.Getenv("KUBERNETES_SERVICE_HOST") != "", "read in-cluster Pod/PVC/PV metadata")
	f.StringVar(&required, "require", "mounts", "comma-separated collectors required for readiness")
	f.StringVar(&cfg.KubeletURL, "kubelet-metrics-url", "", "optional kubelet metrics URL")
	f.StringVar(&cfg.CSIMetricsURL, "csi-metrics-url", "", "optional CSI driver/sidecar metrics URL")
	f.StringVar(&cfg.SourceCAFile, "source-ca", "", "CA for kubelet/CSI timing endpoints")
	f.StringVar(&cfg.SourceTokenFile, "source-token-file", "", "bearer token for kubelet/CSI timing endpoints")
	f.BoolVar(&cfg.SourceInsecure, "source-insecure", false, "explicitly disable source TLS verification (test environments only)")

	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if f.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected agent arguments")
		return 2
	}
	for _, name := range strings.Split(required, ",") {
		if name = strings.TrimSpace(name); name != "" {
			cfg.Required = append(cfg.Required, name)
		}
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	a, err := agent.New(cfg, logger)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := a.Run(ctx); err != nil {
		logger.Error("agent stopped with error", "error", err)
		return 1
	}
	return 0
}

//go:build linux && integration

package bpf

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestRPCMetricsKernelMaps(t *testing.T) {
	if os.Getenv("METROPLEX_METRICS_OBJECT") == "" {
		t.Skip("requires privileged Linux integration environment")
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	counts, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.PerCPUHash, KeySize: 68, ValueSize: 8, MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { counts.Close() })
	for i, procedure := range []string{"WRITE", "READ"} {
		key := make([]byte, 68)
		binary.LittleEndian.PutUint32(key, 3)
		copy(key[4:], procedure)
		values := make([]uint64, cpus)
		values[0] += uint64(i + 1)
		values[cpus-1] += 100
		if err := counts.Update(key, values, ebpf.UpdateNoExist); err != nil {
			t.Fatal(err)
		}
	}
	got, err := readNFSRPCOperationCounts(context.Background(), counts, cpus, 2)
	want := []NFSRPCOperationCount{
		{Version: 3, Procedure: "READ", Count: 102},
		{Version: 3, Procedure: "WRITE", Count: 101},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("per cpu merge/sort: %#v, %v", got, err)
	}
	if _, err := readNFSRPCOperationCounts(context.Background(), counts, cpus, 1); err == nil {
		t.Fatal("ignored iteration capacity")
	}
	stats, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 48, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stats.Close() })
	values := make([]NFSRPCMetricsStats, cpus)
	values[0] = NFSRPCMetricsStats{Seen: 31, ReadErrors: 1, Filtered: 2, InvalidIdentity: 3, Aggregated: 20, AggregateErrors: 5}
	values[cpus-1].Seen += 7
	values[cpus-1].Aggregated += 7
	if err := stats.Update(uint32(0), values, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	sum, err := readNFSRPCMetricsStats(stats, cpus)
	if err != nil || sum.Seen != 38 || sum.Aggregated != 27 || sum.AggregateErrors != 5 {
		t.Fatalf("stats merge: %+v, %v", sum, err)
	}
}

func TestRPCMetricsLive(t *testing.T) {
	object := os.Getenv("METROPLEX_METRICS_OBJECT")
	if object == "" {
		t.Skip("requires prepared isolated NFS mounts and BPF object")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	traceRoot := "/sys/kernel/tracing"
	instance := filepath.Join(traceRoot, "instances", "metroplex-metrics-test")
	if err := os.Mkdir(instance, 0700); err != nil {
		t.Fatal(err)
	}
	enable := filepath.Join(instance, "events/sunrpc/rpc_stats_latency/enable")
	t.Cleanup(func() {
		os.WriteFile(enable, []byte("0"), 0600)
		if err := os.Remove(instance); err != nil {
			t.Error(err)
		}
	})
	if err := os.WriteFile(enable, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenNFSRPCMetrics(NFSRPCMetricsOptions{
		ObjectPath: object, FormatPath: filepath.Join(traceRoot, "events/sunrpc/rpc_stats_latency/format"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	first, err := s.Snapshot(ctx)
	if err != nil || first.Counts == nil {
		t.Fatalf("initial snapshot: %+v %v", first, err)
	}
	for round := range 2 {
		for _, version := range []int{3, 4} {
			path := fmt.Sprintf("/mnt/metroplex-v%d/metrics-%d", version, round)
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			_, writeErr := f.Write(make([]byte, 4096))
			syncErr := f.Sync()
			closeErr := f.Close()
			if writeErr != nil || syncErr != nil || closeErr != nil {
				t.Fatalf("write/sync/close: %v %v %v", writeErr, syncErr, closeErr)
			}
			cmd := exec.CommandContext(ctx, "dd", "if="+path, "of=/dev/null", "bs=4096", "count=1", "iflag=direct", "status=none")
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("direct read: %v %s", err, output)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		current, err := s.Snapshot(ctx)
		if err != nil || current.Stats.Aggregated <= first.Stats.Aggregated {
			t.Fatalf("counts did not increase: %+v %v", current, err)
		}
		first = current
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	final, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(enable, []byte("0"), 0600); err != nil {
		t.Fatal(err)
	}
	reference, err := os.ReadFile(filepath.Join(instance, "trace"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/out/metrics-lab/reference.txt", reference, 0600); err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`\bnfsv([34]) (\S+) backlog=`)
	referenceCounts := map[string]uint64{}
	for _, match := range pattern.FindAllStringSubmatch(string(reference), -1) {
		referenceCounts[match[1]+"/"+match[2]]++
	}
	actual := map[string]uint64{}
	var total uint64
	for _, count := range final.Counts {
		actual[fmt.Sprintf("%d/%s", count.Version, count.Procedure)] = count.Count
		total += count.Count
	}
	if !reflect.DeepEqual(referenceCounts, actual) {
		t.Fatalf("ftrace mismatch: reference=%v probe=%v", referenceCounts, actual)
	}
	latencyPattern := regexp.MustCompile(`\bnfsv([34]) (\S+) backlog=(\d+) rtt=(\d+) execute=(\d+)`)
	referenceLatency := map[string]RPCLatencyHistogram{}
	for _, match := range latencyPattern.FindAllStringSubmatch(string(reference), -1) {
		for stage := 0; stage < 3; stage++ {
			key := fmt.Sprintf("%s/%s/%d", match[1], match[2], stage)
			h := referenceLatency[key]
			value, e := strconv.ParseUint(match[3+stage], 10, 64)
			if e != nil {
				t.Fatal(e)
			}
			h.Sum += value
			bin := 0
			for n := value; n > 0 && bin < 31; n >>= 1 {
				bin++
			}
			h.Buckets[bin]++
			referenceLatency[key] = h
		}
	}
	if !final.LatencyAvailable || final.LatencyErrors != 0 || len(final.Latency) != len(referenceLatency) {
		t.Fatalf("latency coverage: available=%t errors=%d actual=%d reference=%d", final.LatencyAvailable, final.LatencyErrors, len(final.Latency), len(referenceLatency))
	}
	for _, h := range final.Latency {
		key := fmt.Sprintf("%d/%s/%d", h.Version, h.Procedure, h.Stage)
		ref, ok := referenceLatency[key]
		if !ok || h.Sum != ref.Sum || h.Buckets != ref.Buckets {
			t.Fatalf("raw histogram mismatch %s: actual=%+v reference=%+v", key, h, ref)
		}
	}
	quality := final.Stats
	terminal := quality.ReadErrors + quality.Filtered + quality.InvalidIdentity + quality.Aggregated + quality.AggregateErrors
	if total == 0 || total != quality.Aggregated || terminal != quality.Seen {
		t.Fatalf("stopped invariants: total=%d stats=%+v", total, quality)
	}
	for _, key := range []string{"3/READ", "3/WRITE", "4/READ", "4/WRITE"} {
		if actual[key] < 2 {
			t.Fatalf("missing actual traffic: %s in %v", key, actual)
		}
	}
	again, err := s.Snapshot(ctx)
	if err != nil || !reflect.DeepEqual(final, again) {
		t.Fatalf("snapshot clears or changes stopped counters: %v", err)
	}
	t.Logf("matched ftrace: %v; quality: %+v", actual, quality)
}

func TestRPCMetricsCapacityAndSoak(t *testing.T) {
	object := os.Getenv("METROPLEX_METRICS_OBJECT")
	if object == "" {
		t.Skip("requires prepared isolated NFS mounts and BPF object")
	}
	s, err := OpenNFSRPCMetrics(NFSRPCMetricsOptions{
		ObjectPath: object, FormatPath: "/sys/kernel/tracing/events/sunrpc/rpc_stats_latency/format", MaxOperations: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seconds := 2
	if value := os.Getenv("METROPLEX_SOAK_SECONDS"); value != "" {
		seconds, err = strconv.Atoi(value)
		if err != nil || seconds < 2 || seconds > 180 {
			t.Fatal("invalid soak duration")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds+30)*time.Second)
	defer cancel()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var usageBefore, usageAfter unix.Rusage
	unix.Getrusage(unix.RUSAGE_SELF, &usageBefore)
	var previous uint64
	var procedure string
	for index := range seconds {
		// Several parallel clients also exercise cross-CPU insertion and updates.
		cmd := exec.CommandContext(ctx, "sh", "-c", `
set -eu
for worker in 1 2 3 4; do
  (p=/mnt/metroplex-v3/pressure-$worker
   dd if=/dev/zero of="$p" bs=4096 count=1 conv=fsync status=none
   dd if="$p" of=/dev/null bs=4096 count=1 iflag=direct status=none
   rm "$p") &
done
wait`)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("parallel traffic: %v %s", err, output)
		}
		snapshot, err := s.Snapshot(ctx)
		if err != nil || len(snapshot.Counts) != 1 {
			t.Fatalf("capacity snapshot: %+v %v", snapshot, err)
		}
		count := snapshot.Counts[0]
		if index > 0 && (count.Procedure != procedure || count.Count < previous) {
			t.Fatalf("key evicted/reset: %+v", count)
		}
		procedure, previous = count.Procedure, count.Count
		time.Sleep(time.Second)
	}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	final, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stats := final.Stats
	if stats.AggregateErrors == 0 || stats.Aggregated != final.Counts[0].Count {
		t.Fatalf("capacity loss not accounted: %+v", final)
	}
	if stats.Seen != stats.ReadErrors+stats.Filtered+stats.InvalidIdentity+stats.Aggregated+stats.AggregateErrors {
		t.Fatalf("quality invariant: %+v", stats)
	}
	runtime.ReadMemStats(&after)
	unix.Getrusage(unix.RUSAGE_SELF, &usageAfter)
	t.Logf("duration=%ds key=%s final=%+v heap_alloc_before=%d after=%d heap_sys_before=%d after=%d user_cpu_before=%+v after=%+v system_cpu_before=%+v after=%+v",
		seconds, procedure, final, before.HeapAlloc, after.HeapAlloc, before.HeapSys, after.HeapSys,
		usageBefore.Utime, usageAfter.Utime, usageBefore.Stime, usageAfter.Stime)
	if strings.TrimSpace(procedure) == "" {
		t.Fatal("invalid procedure")
	}
}

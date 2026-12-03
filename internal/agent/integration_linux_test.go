//go:build linux && integration

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"metroplex.local/metroplex/internal/bpf"
)

func liveObjects(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("METROPLEX_BPF_DIR")
	if dir == "" {
		t.Skip("requires isolated privileged Linux/NFS lab")
	}
	return dir
}

func TestAgentLiveNFS(t *testing.T) {
	dir := liveObjects(t)
	a, err := New(Config{BPFDir: dir, Listen: "127.0.0.1:19436", Interval: time.Second, SlowThreshold: time.Nanosecond, MountHelpers: true, AllNamespaces: true, Required: []string{"mounts", "mount", "rpc_metrics", "rpc_flow", "file_operations", "data_path"}}, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(8 * time.Second):
			t.Error("agent did not stop")
		}
	})
	deadline := time.Now().Add(8 * time.Second)
	for !a.Ready() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !a.Ready() {
		t.Fatalf("collectors not ready: %+v", a.Snapshot().Components)
	}
	for _, version := range []int{3, 4} {
		path := fmt.Sprintf("/mnt/metroplex-v%d/agent-data", version)
		f, e := os.Create(path)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(make([]byte, 8192)); e != nil {
			f.Close()
			t.Fatal(e)
		}
		if e = f.Sync(); e != nil {
			f.Close()
			t.Fatal(e)
		}
		f.Close()
		cmd := exec.Command("dd", "if="+path, "of=/dev/null", "iflag=direct", "bs=4096", "count=2", "status=none")
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("read: %s %v", out, e)
		}
		if _, e = os.Stat(path); e != nil {
			t.Fatal(e)
		}
		os.ReadDir(filepath.Dir(path))
		if e = os.Remove(path); e != nil {
			t.Fatal(e)
		}
	}
	time.Sleep(2100 * time.Millisecond)
	s := a.Snapshot()
	if len(s.Discovery.Filesystems) < 2 || s.RPCMetrics.Stats.Aggregated == 0 || len(s.RPCMetrics.Latency) == 0 {
		t.Fatalf("missing live data: filesystems=%d rpc=%+v", len(s.Discovery.Filesystems), s.RPCMetrics)
	}
	for _, version := range []int32{3, 4} {
		found := false
		for _, c := range s.RPCMetrics.Counts {
			if c.Version == version {
				found = true
			}
		}
		if !found {
			t.Errorf("missing v%d RPC", version)
		}
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, e := client.Get("http://127.0.0.1:19436/metrics")
	if e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"metroplex_nfs_function_duration_seconds_count", "metroplex_nfs_rpc_latency_raw_count", "metroplex_nfs_mountstats_operations_total", "metroplex_nfs_data_path_events_total", "metroplex_host_memory_bytes"} {
		if !strings.Contains(string(data), name) {
			t.Errorf("missing %s", name)
		}
	}
	counts := map[string]int{}
	for _, event := range s.Events {
		counts[event.Kind]++
	}
	if counts["file_slow"] == 0 || counts["rpc_slow"] == 0 {
		t.Errorf("missing slow events: %v", counts)
	}
	os.WriteFile("/out/full-lab/metrics.txt", data, 0600)
	report, _ := json.MarshalIndent(s, "", "  ")
	os.WriteFile("/out/full-lab/status.json", report, 0600)
	t.Logf("filesystems=%d RPC=%d histograms=%d slow_events=%v", len(s.Discovery.Filesystems), s.RPCMetrics.Stats.Aggregated, len(s.RPCMetrics.Latency), counts)
}

func TestMountLiveSuccessFailureAndPending(t *testing.T) {
	dir := liveObjects(t)
	s, err := bpf.OpenNFSMount(bpf.NFSMountOptions{ObjectPath: filepath.Join(dir, "mount_attempt_user.bpf.o"), Helpers: true, MaxPending: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan bpf.NFSMountEvent, 128)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			r, e := s.Read(ctx)
			if e != nil {
				return
			}
			if r.LostSamples != 0 {
				continue
			}
			v, e := bpf.DecodeNFSMountEvent(r.RawSample)
			if e == nil {
				select {
				case events <- v:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-done }()
	target := "/mnt/metroplex-mount-test"
	os.MkdirAll(target, 0700)
	opts := "vers=3,proto=tcp,mountproto=udp,port=2049,mountport=20048,nolock,soft,timeo=10,retrans=1"
	if out, e := exec.Command("mount", "-t", "nfs", "-o", opts, "127.0.0.1:/metroplex", target).CombinedOutput(); e != nil {
		t.Fatalf("mount: %s %v", out, e)
	}
	defer unix.Unmount(target, 0)
	// A real kernel mount failure, without contacting another endpoint.
	if e := unix.Mount("invalid", target, "nfs", 0, "invalid-option"); e == nil {
		t.Fatal("expected invalid mount failure")
	}
	// Deliberately slow helper proves pending and exec-to-exit coverage independently.
	helper := exec.Command("/out/full-lab/mount.nfs")
	if e := helper.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { helper.Process.Kill(); helper.Wait() }()
	found := false
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		p, e := s.Pending(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		for _, v := range p.Items {
			if int(v.PID) == helper.Process.Pid && v.Kind == 2 && v.AgeNS > 0 {
				found = true
			}
		}
		if found {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !found {
		t.Error("helper pending not observed")
	}
	helper.Wait()
	success, failure, helperExit := false, false, false
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for !success || !failure || !helperExit {
		select {
		case e := <-events:
			if e.Kind == 1 && e.Target == target && e.ResultKnown {
				if e.Result == 0 {
					success = true
				} else {
					failure = true
				}
			}
			if e.Kind == 2 && int(e.PID) == helper.Process.Pid && e.ResultKnown && e.Result == 3 && e.DurationNS >= uint64(time.Second) {
				helperExit = true
			}
		case <-timeout.C:
			t.Fatalf("mount observations success=%t failure=%t helper=%t", success, failure, helperExit)
		}
	}
	if e := s.Stop(); e != nil {
		t.Fatal(e)
	}
	p, e := s.Pending(context.Background())
	if e != nil || !p.ProducerStopped || len(p.Items) != 0 {
		t.Fatalf("pending after completion: %+v %v", p, e)
	}
	again, e := s.Pending(context.Background())
	if e != nil || again.AgeAsOfNS != p.AgeAsOfNS {
		t.Fatal("stopped snapshot clock changed")
	}
	t.Log("real v3 mount success, kernel failure, helper pending and exit code verified")
}

func TestProfilesLive(t *testing.T) {
	dir := liveObjects(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stop := make(chan struct{})
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		var v uint64
		for {
			select {
			case <-stop:
				return
			default:
				v++
				if v%100000 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}
	}()
	defer func() { close(stop); workers.Wait() }()
	for _, mode := range []string{"cpu", "offcpu"} {
		result, e := CaptureProfile(ctx, dir, "/proc", "", os.Getpid(), mode, 2*time.Second, 49, true, false)
		if e != nil {
			t.Fatalf("%s: %v", mode, e)
		}
		var value uint64
		for _, s := range result.Samples {
			value += s.Value
		}
		if value == 0 || len(result.Folded) == 0 {
			t.Errorf("empty %s profile", mode)
		}
		data, _ := json.MarshalIndent(result, "", "  ")
		os.WriteFile("/out/full-lab/profile-"+mode+".json", data, 0600)
		t.Logf("%s stacks=%d value=%d known=%d unknown=%d quality=%v", mode, len(result.Samples), value, result.KnownFrames, result.UnknownFrames, result.Quality)
	}
	// NFS-only scopes must attach independently of the all-process profile mode.
	nfsStop := make(chan struct{})
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			select {
			case <-nfsStop:
				return
			default:
			}
			file, e := os.Create("/mnt/metroplex-v3/profile-data")
			if e != nil {
				return
			}
			file.Write(make([]byte, 4096))
			file.Sync()
			file.Close()
			os.Remove("/mnt/metroplex-v3/profile-data")
		}
	}()
	result, e := CaptureProfile(ctx, dir, "/proc", "", os.Getpid(), "offcpu", time.Second, 49, false, true)
	close(nfsStop)
	if e != nil {
		t.Fatalf("NFS-only scope attach: %v", e)
	}
	if !strings.Contains(result.Scope, "nfs_function") {
		t.Fatal(result.Scope)
	}
	if len(result.Samples) == 0 {
		t.Fatal("NFS workload produced no scoped waiting stacks")
	}
	t.Logf("NFS-only profile stacks=%d incomplete=%t", len(result.Samples), result.Incomplete)
}

func TestRPCFallbackAndPausedServer(t *testing.T) {
	dir := liveObjects(t)
	s, e := bpf.OpenRPCFlow(bpf.RPCFlowOptions{ObjectPath: filepath.Join(dir, "rpc_flow.bpf.o"), ForceKprobe: true, SlowThreshold: time.Minute})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	path := "/mnt/metroplex-v3/pause-test"
	f, e := os.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write(make([]byte, 4096)); e != nil {
		f.Close()
		t.Fatal(e)
	}
	f.Sync()
	f.Close()
	defer os.Remove(path)
	counters, e := s.Counters("stats", 16)
	if e != nil || counters[0] == 0 || counters[5] == 0 {
		t.Fatalf("kprobe RPC completion not observed: %v %v", counters, e)
	}
	raw, e := os.ReadFile("/var/run/ganesha/ganesha.pid")
	if e != nil {
		t.Fatal(e)
	}
	server, e := strconv.Atoi(strings.TrimSpace(string(raw)))
	if e != nil || server < 2 {
		t.Fatal("invalid isolated server PID")
	}
	if e = unix.Kill(server, unix.SIGSTOP); e != nil {
		t.Fatal(e)
	}
	resumed := false
	defer func() {
		if !resumed {
			unix.Kill(server, unix.SIGCONT)
		}
	}()
	commandCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reader := exec.CommandContext(commandCtx, "dd", "if="+path, "of=/dev/null", "iflag=direct", "bs=4096", "count=1", "status=none")
	if e = reader.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- reader.Wait() }()
	var pending bpf.RPCFlowSnapshot
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		pending, e = s.Pending(commandCtx)
		if e != nil {
			t.Fatal(e)
		}
		if len(pending.Items) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending.Items) == 0 {
		t.Error("paused RPC not observed")
	}
	time.Sleep(1100 * time.Millisecond)
	older, e := s.Pending(commandCtx)
	if e != nil {
		t.Fatal(e)
	}
	var maxAge uint64
	for _, v := range older.Items {
		if v.AgeNS > maxAge {
			maxAge = v.AgeNS
		}
	}
	if maxAge < uint64(time.Second) {
		t.Errorf("inflight age not growing: %+v", older)
	}
	unix.Kill(server, unix.SIGCONT)
	resumed = true
	if e = <-done; e != nil {
		t.Fatalf("NFS did not recover: %v", e)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		remaining, e := s.Pending(commandCtx)
		if e != nil {
			t.Fatal(e)
		}
		if len(remaining.Items) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	remaining, e := s.Pending(commandCtx)
	if e != nil || len(remaining.Items) != 0 {
		t.Fatalf("completed RPC left pending: %+v %v", remaining, e)
	}
	counters, _ = s.Counters("stats", 16)
	t.Logf("kprobe exit fallback: started=%d ended=%d timers=%d; paused RPC age_ns=%d", counters[0], counters[5], counters[12], maxAge)
}

func TestMountSyscallPendingWithPausedServer(t *testing.T) {
	dir := liveObjects(t)
	s, e := bpf.OpenNFSMount(bpf.NFSMountOptions{ObjectPath: bpf.MountObject(dir), MaxPending: 16})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	target := "/mnt/metroplex-mount-test"
	os.MkdirAll(target, 0700)
	defer unix.Unmount(target, 0)
	raw, e := os.ReadFile("/var/run/ganesha/ganesha.pid")
	if e != nil {
		t.Fatal(e)
	}
	server, e := strconv.Atoi(strings.TrimSpace(string(raw)))
	if e != nil || server < 2 {
		t.Fatal("invalid server PID")
	}
	if e = unix.Kill(server, unix.SIGSTOP); e != nil {
		t.Fatal(e)
	}
	defer unix.Kill(server, unix.SIGCONT)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "mount", "-t", "nfs", "-o", "vers=4.1,proto=tcp,port=2049,nosharecache,soft,timeo=10,retrans=1", "127.0.0.1:/metroplex", target)
	if e = command.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	var observed bpf.NFSMountPending
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		pending, e := s.Pending(ctx)
		if e != nil {
			t.Fatal(e)
		}
		for _, v := range pending.Items {
			if v.Kind == 1 && v.Target == target && v.AgeNS > uint64(100*time.Millisecond) {
				observed = v
			}
		}
		if observed.StartNS != 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	unix.Kill(server, unix.SIGCONT)
	if e = <-done; e != nil {
		t.Fatalf("mount recovery: %v", e)
	}
	if observed.StartNS == 0 {
		t.Fatal("kernel mount pending age not observed")
	}
	pending, e := s.Pending(ctx)
	if e != nil || len(pending.Items) != 0 {
		t.Fatalf("completed mount left pending: %+v %v", pending, e)
	}
	t.Logf("v4 kernel mount inflight age_ns=%d; cleared after server recovery", observed.AgeNS)
}

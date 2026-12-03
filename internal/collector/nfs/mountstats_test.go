package nfs

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleMountStats = `device nas.example:/share mounted on /mnt/a with fstype nfs statvers=1.1
 opts: rw,vers=3,proto=tcp,mountproto=udp,sec=sys
 age: 100
 bytes: 1 2 3 4 5 6 7 8
 RPC iostats version: 1.1 p/v: 100003/3 (nfs)
 per-op statistics
 READ: 10 12 1 100 200 3 10 15 1
 WRITE: 2 2 0 200 50 1 4 7 0
`

func TestParseMountStatsAndDedupe(t *testing.T) {
	info := `40 1 0:42 / /mnt/a rw - nfs nas.example:/share rw,vers=3,proto=tcp
41 1 0:42 / /mnt/with\040space rw - nfs nas.example:/share rw,vers=3,proto=tcp
42 1 0:43 / /other rw - ext4 /dev/test rw
`
	mounts, err := ParseMountInfo(strings.NewReader(info))
	if err != nil || len(mounts) != 2 || mounts[1].Target != "/mnt/with space" {
		t.Fatalf("%+v %v", mounts, err)
	}
	stats, err := ParseMountStats(strings.NewReader(sampleMountStats))
	if err != nil || len(stats) != 1 {
		t.Fatal(err)
	}
	if stats[0].Operations["READ"].Transmissions != 12 || !stats[0].Operations["READ"].ErrorsAvailable {
		t.Fatal(stats)
	}
	for i := range mounts {
		mounts[i].Namespace = "ns"
	}
	fs := GroupFilesystems(mounts, map[string]MountStats{"ns\x00/mnt/a": stats[0]})
	if len(fs) != 1 || len(fs[0].Aliases) != 2 || fs[0].Stats.Operations["READ"].Operations != 10 {
		t.Fatal(fs)
	}
	if fs[0].Server != "nas.example" || fs[0].ExportID == "" {
		t.Fatal(fs)
	}
}
func TestMountCounterReset(t *testing.T) {
	now := time.Now()
	one := MountStats{Age: 100, AgeAvailable: true, Operations: map[string]RPCOperationStats{"READ": {Operations: 10, Transmissions: 12, ExecuteMS: 20}}}
	fs := []Filesystem{{ID: "0:1", Source: "nas:/share", Stats: &one}}
	first := ApplyDeltas(fs, map[string]Baseline{}, now)
	two := one
	two.Age = 105
	two.Operations = map[string]RPCOperationStats{"READ": {Operations: 15, Transmissions: 18, ExecuteMS: 30}}
	fs[0].Stats = &two
	next := ApplyDeltas(fs, first, now.Add(5*time.Second))
	if fs[0].Delta["READ"].Operations != 5 || fs[0].IntervalSeconds != 5 {
		t.Fatal(fs)
	}
	two.Age = 1
	two.Operations = map[string]RPCOperationStats{"READ": {Operations: 1, Transmissions: 1}}
	fs = []Filesystem{{ID: "0:1", Source: "nas:/share", Stats: &two}}
	ApplyDeltas(fs, next, now.Add(10*time.Second))
	if !fs[0].Reset || fs[0].Delta != nil {
		t.Fatal(fs)
	}
}
func TestSourceAndPodIdentity(t *testing.T) {
	server, export := SplitNFSSource("[2001:db8::1]:/share")
	if server != "2001:db8::1" || export != "/share" {
		t.Fatal(server, export)
	}
	uid := "12345678-1234-1234-1234-123456789abc"
	for _, p := range []string{"/var/lib/kubelet/pods/" + uid + "/volumes/x", "/kubepods.slice/kubepods-burstable-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice/container"} {
		if PodUIDFromPath(p) != uid {
			t.Fatal(p)
		}
	}
}
func TestBadMountInput(t *testing.T) {
	if _, err := ParseMountInfo(strings.NewReader("broken")); err == nil {
		t.Fatal("accepted malformed mountinfo")
	}
	if _, err := ParseMountStats(strings.NewReader(strings.Replace(sampleMountStats, "10 12 1", "no 12 1", 1))); err == nil {
		t.Fatal("accepted malformed counter")
	}
	if _, err := DecodeMountPath(`bad\999`); err == nil {
		t.Fatal("accepted invalid escape")
	}
}

func TestDiscoverSkipsMountStatsForNonNFSNamespaces(t *testing.T) {
	proc := t.TempDir()
	pid1 := filepath.Join(proc, "1")
	if err := os.MkdirAll(filepath.Join(pid1, "ns"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("mnt:[4026531840]", filepath.Join(pid1, "ns/mnt")); err != nil {
		t.Fatal(err)
	}
	// Non-NFS mountinfo only; intentionally omit mountstats to verify it is skipped.
	if err := os.WriteFile(filepath.Join(pid1, "mountinfo"), []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := Discover(context.Background(), DiscoveryOptions{ProcRoot: proc, AllNamespaces: true})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if got.Namespaces != 1 || len(got.Filesystems) != 0 || got.Incomplete || len(got.Failures) != 0 {
		t.Fatalf("unexpected discovery result: %+v", got)
	}
}

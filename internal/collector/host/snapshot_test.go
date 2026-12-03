package host

import (
	"os"
	"path/filepath"
	"testing"
)

func writeProcFixture(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadValidProcSnapshot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProcFixture(t, dir, map[string]string{
		"stat":    "cpu  100 20 30 400 5 1 2 0 0 0\ncpu0 50 10 15 200 2 1 1 0 0 0\n",
		"meminfo": "MemTotal:       16384 kB\nMemFree:         4096 kB\nMemAvailable:    8192 kB\nDirty:             64 kB\nWriteback:         16 kB\nCached:          2048 kB\n",
		"loadavg": "0.25 0.50 0.75 1/128 42\n",
		"net/dev": "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n",
		"net/snmp": "Ip: Forwarding DefaultTTL\nIp: 1 64\n" +
			"Tcp: RtoAlgorithm ActiveOpens PassiveOpens AttemptFails EstabResets InSegs OutSegs RetransSegs\n" +
			"Tcp: 1 11 22 3 4 500 600 7\n",
	})

	snap, err := Read(dir)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if snap.CPUTicks["user"] != 100 || snap.CPUTicks["iowait"] != 5 {
		t.Fatalf("unexpected CPU ticks: %+v", snap.CPUTicks)
	}
	if snap.MemoryBytes["MemTotal"] != 16384*1024 || snap.MemoryBytes["Dirty"] != 64*1024 {
		t.Fatalf("unexpected memory bytes: %+v", snap.MemoryBytes)
	}
	if len(snap.Load) != 3 || snap.Load[0] != 0.25 || snap.Load[2] != 0.75 {
		t.Fatalf("unexpected load: %+v", snap.Load)
	}
	if snap.Network["eth0"] != [2]uint64{1000, 2000} {
		t.Fatalf("unexpected network: %+v", snap.Network)
	}
	if snap.TCP["RetransSegs"] != 7 || snap.TCP["OutSegs"] != 600 {
		t.Fatalf("unexpected TCP counters: %+v", snap.TCP)
	}
}

func TestReadMalformedInputs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeProcFixture(t, dir, map[string]string{
		"stat": "broken\n",
	})
	if _, err := Read(dir); err == nil {
		t.Fatal("expected error for malformed /proc/stat")
	}

	dir2 := t.TempDir()
	writeProcFixture(t, dir2, map[string]string{
		"stat":     "cpu 1 2 3 4\n",
		"meminfo":  "MemTotal: 1024 kB\n",
		"loadavg":  "0.1 0.2 0.3\n",
		"net/dev":  "",
		"net/snmp": "Tcp: A B\nTcp: 1\n",
	})
	if _, err := Read(dir2); err == nil {
		t.Fatal("expected error for mismatched Tcp header/value columns")
	}
}

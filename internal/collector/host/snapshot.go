// Package host reads node-level CPU, memory, load, network, and TCP context
// from procfs. These counters provide global host background and must not be
// attributed directly to a single NFS mount or RPC.
package host

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var cpuTickNames = []string{
	"user", "nice", "system", "idle", "iowait",
	"irq", "softirq", "steal", "guest", "guest_nice",
}

// Snapshot holds one point-in-time read of host-level procfs counters.
type Snapshot struct {
	CPUTicks    map[string]uint64    `json:"cpu_ticks"`
	MemoryBytes map[string]uint64    `json:"memory_bytes"`
	Load        []float64            `json:"load"`
	Network     map[string][2]uint64 `json:"network_bytes"`
	TCP         map[string]uint64    `json:"tcp"`
}

// Read parses /stat, /meminfo, /loadavg, /net/dev, and /net/snmp under proc.
func Read(proc string) (Snapshot, error) {
	out := Snapshot{
		CPUTicks:    map[string]uint64{},
		MemoryBytes: map[string]uint64{},
		Load:        []float64{},
		Network:     map[string][2]uint64{},
		TCP:         map[string]uint64{},
	}

	if err := readCPUStat(proc, out.CPUTicks); err != nil {
		return out, err
	}
	if err := readMemInfo(proc, out.MemoryBytes); err != nil {
		return out, err
	}
	load, err := readLoadAvg(proc)
	if err != nil {
		return out, err
	}
	out.Load = load
	if err := readNetDev(proc, out.Network); err != nil {
		return out, err
	}
	if err := readTCPSNMP(proc, out.TCP); err != nil {
		return out, err
	}
	return out, nil
}

func readCPUStat(proc string, dst map[string]uint64) error {
	data, err := os.ReadFile(filepath.Join(proc, "stat"))
	if err != nil {
		return err
	}
	line := strings.SplitN(string(data), "\n", 2)[0]
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "cpu" {
		return fmt.Errorf("invalid aggregate CPU stats")
	}
	for i, raw := range fields[1:] {
		if i >= len(cpuTickNames) {
			break
		}
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return err
		}
		dst[cpuTickNames[i]] = n
	}
	return nil
}

func readMemInfo(proc string, dst map[string]uint64) error {
	data, err := os.ReadFile(filepath.Join(proc, "meminfo"))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		switch key {
		case "MemTotal", "MemAvailable", "MemFree", "Dirty", "Writeback", "Cached":
			n, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return err
			}
			dst[key] = n * 1024
		}
	}
	return nil
}

func readLoadAvg(proc string) ([]float64, error) {
	data, err := os.ReadFile(filepath.Join(proc, "loadavg"))
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return nil, fmt.Errorf("invalid loadavg")
	}
	out := make([]float64, 0, 3)
	for _, raw := range fields[:3] {
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func readNetDev(proc string, dst map[string][2]uint64) error {
	data, err := os.ReadFile(filepath.Join(proc, "net/dev"))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 16 {
			continue
		}
		rx, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return err
		}
		tx, err := strconv.ParseUint(fields[8], 10, 64)
		if err != nil {
			return err
		}
		if len(dst) < 256 {
			dst[strings.TrimSpace(name)] = [2]uint64{rx, tx}
		}
	}
	return nil
}

func readTCPSNMP(proc string, dst map[string]uint64) error {
	data, err := os.ReadFile(filepath.Join(proc, "net/snmp"))
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		header := strings.Fields(scanner.Text())
		if len(header) < 2 || header[0] != "Tcp:" {
			continue
		}
		if !scanner.Scan() {
			break
		}
		values := strings.Fields(scanner.Text())
		if len(values) != len(header) {
			return fmt.Errorf("invalid TCP stats")
		}
		for i := 1; i < len(header); i++ {
			n, err := strconv.ParseUint(values[i], 10, 64)
			if err == nil {
				dst[header[i]] = n
			}
		}
	}
	return scanner.Err()
}

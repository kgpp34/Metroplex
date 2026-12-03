//go:build linux

package agent

import (
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// exportSelf records the agent's own CPU time, resident memory, goroutines, and open FDs.
func (a *Agent) exportSelf() {
	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) == nil {
		seconds := float64(usage.Utime.Sec+usage.Stime.Sec) + float64(usage.Utime.Usec+usage.Stime.Usec)/1e6
		a.registry.Set("metroplex_process_cpu_seconds_total", "counter", nil, seconds)
	}
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 3 && fields[0] == "VmRSS:" {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					a.registry.Set("metroplex_process_resident_memory_bytes", "gauge", nil, float64(kb)*1024)
				}
			}
		}
	}
	a.registry.Set("metroplex_process_goroutines", "gauge", nil, float64(runtime.NumGoroutine()))
	if files, err := os.ReadDir("/proc/self/fd"); err == nil {
		a.registry.Set("metroplex_process_open_fds", "gauge", nil, float64(len(files)))
	}
}

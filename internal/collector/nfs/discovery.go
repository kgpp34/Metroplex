package nfs

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var podPathPattern = regexp.MustCompile(`(?:pod|pods/)([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})(?:[/.\-]|$)`)

// PodUIDFromPath extracts a normalized Kubernetes Pod UID from a kubelet volume
// mount path or systemd/cgroupfs cgroup path, returning "" if none is present.
func PodUIDFromPath(path string) string {
	m := podPathPattern.FindStringSubmatch(path)
	if len(m) != 2 {
		return ""
	}
	return strings.ReplaceAll(m[1], "_", "-")
}

// Discovery holds deduplicated NFS filesystems discovered across mount namespaces.
type Discovery struct {
	Filesystems []Filesystem `json:"filesystems"`
	Namespaces  int          `json:"namespaces"`
	Incomplete  bool         `json:"incomplete"`
	Failures    []string     `json:"failures"`
}

// DiscoveryOptions bounds procfs traversal across processes, mount namespaces,
// mount aliases, and distinct NFS superblocks.
type DiscoveryOptions struct {
	ProcRoot       string
	AllNamespaces  bool
	MaxProcesses   int
	MaxNamespaces  int
	MaxMounts      int
	MaxFilesystems int
}

// Discover scans unique host mount namespaces under ProcRoot, parses mountinfo
// and mountstats, and deduplicates NFS mounts by kernel superblock device.
func Discover(ctx context.Context, opts DiscoveryOptions) (Discovery, error) {
	if opts.ProcRoot == "" {
		opts.ProcRoot = "/proc"
	}
	if opts.MaxProcesses == 0 {
		opts.MaxProcesses = 32768
	}
	if opts.MaxNamespaces == 0 {
		opts.MaxNamespaces = 256
	}
	if opts.MaxMounts == 0 {
		opts.MaxMounts = 4096
	}
	if opts.MaxFilesystems == 0 {
		opts.MaxFilesystems = 256
	}
	if opts.MaxProcesses < 1 || opts.MaxNamespaces < 1 || opts.MaxMounts < 1 || opts.MaxFilesystems < 1 {
		return Discovery{}, fmt.Errorf("discovery limits must be positive")
	}

	out := Discovery{Filesystems: []Filesystem{}, Failures: []string{}}
	entries, err := os.ReadDir(opts.ProcRoot)
	if err != nil {
		return out, err
	}

	pids := []int{1}
	if opts.AllNamespaces {
		pids = []int{}
		for _, entry := range entries {
			pid, err := strconv.Atoi(entry.Name())
			if err == nil && pid > 0 {
				pids = append(pids, pid)
			}
		}
		sort.Ints(pids)
	}
	if len(pids) > opts.MaxProcesses {
		pids = pids[:opts.MaxProcesses]
		out.Incomplete = true
	}

	seen := map[string]bool{}
	mounts := []Mount{}
	stats := map[string]MountStats{}
	devices := map[string]bool{}

	for _, pid := range pids {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		base := filepath.Join(opts.ProcRoot, strconv.Itoa(pid))
		ns, err := os.Readlink(filepath.Join(base, "ns/mnt"))
		if err != nil {
			if !os.IsNotExist(err) {
				out.Incomplete = true
			}
			continue
		}
		if seen[ns] {
			continue
		}
		if len(seen) >= opts.MaxNamespaces {
			out.Incomplete = true
			break
		}

		f, err := os.Open(filepath.Join(base, "mountinfo"))
		if err != nil {
			out.Incomplete = true
			continue
		}
		parsed, parseErr := ParseMountInfo(f)
		closeErr := f.Close()
		if parseErr != nil || closeErr != nil {
			out.Incomplete = true
			out.Failures = append(out.Failures, fmt.Sprintf("namespace %s: mountinfo parse/read failed", ns))
			continue
		}
		seen[ns] = true
		if len(parsed) == 0 {
			continue
		}

		selected := parsed[:0]
		for _, m := range parsed {
			if len(mounts)+len(selected) >= opts.MaxMounts {
				out.Incomplete = true
				break
			}
			if !devices[m.Device] && len(devices) >= opts.MaxFilesystems {
				out.Incomplete = true
				continue
			}
			devices[m.Device] = true
			selected = append(selected, m)
		}
		parsed = selected
		if len(parsed) == 0 {
			continue
		}

		wanted := map[string]bool{}
		identity := IdentifyProcess(opts.ProcRoot, pid)
		for i := range parsed {
			parsed[i].Namespace = ns
			parsed[i].PID = pid
			parsed[i].PodUID = PodUIDFromPath(parsed[i].Target)
			if parsed[i].PodUID == "" {
				parsed[i].PodUID = identity.PodUID
			}
			wanted[parsed[i].Target] = true
		}
		mounts = append(mounts, parsed...)

		f, err = os.Open(filepath.Join(base, "mountstats"))
		if err != nil {
			out.Incomplete = true
			out.Failures = append(out.Failures, fmt.Sprintf("namespace %s: mountstats unavailable", ns))
			continue
		}
		values, parseErr := ParseMountStats(f)
		closeErr = f.Close()
		if parseErr != nil || closeErr != nil {
			out.Incomplete = true
			out.Failures = append(out.Failures, fmt.Sprintf("namespace %s: mountstats parse/read failed", ns))
			continue
		}
		for _, v := range values {
			if wanted[v.Target] {
				stats[ns+"\x00"+v.Target] = v
			}
		}
	}

	out.Namespaces = len(seen)
	out.Filesystems = GroupFilesystems(mounts, stats)
	if out.Namespaces == 0 {
		return out, fmt.Errorf("no readable mount namespaces")
	}
	return out, nil
}

// ProcessIdentity captures best-effort procfs metadata for a PID at lookup time.
// Because lookup happens asynchronously after kernel events, PID reuse is not
// ruled out and any extracted PodUID is marked as a candidate.
type ProcessIdentity struct {
	PID            int    `json:"pid"`
	Comm           string `json:"comm"`
	PodUID         string `json:"pod_uid,omitempty"`
	Cgroup         string `json:"cgroup,omitempty"`
	MountNamespace string `json:"mount_namespace,omitempty"`
	Coverage       string `json:"coverage"`
}

// IdentifyProcess reads comm, cgroup, and mount namespace for pid under procRoot.
func IdentifyProcess(procRoot string, pid int) ProcessIdentity {
	if procRoot == "" {
		procRoot = "/proc"
	}
	out := ProcessIdentity{PID: pid, Coverage: "unknown"}
	if pid < 1 {
		return out
	}
	base := filepath.Join(procRoot, strconv.Itoa(pid))
	if data, err := os.ReadFile(filepath.Join(base, "comm")); err == nil {
		out.Comm = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile(filepath.Join(base, "cgroup")); err == nil && len(data) <= 65536 {
		out.Cgroup = string(data)
		out.PodUID = PodUIDFromPath(string(data))
		out.Coverage = "host_or_unclassified"
		if out.PodUID != "" {
			out.Coverage = "pod_uid_candidate_from_current_cgroup; pid_reuse_unverified"
		}
	}
	out.MountNamespace, _ = os.Readlink(filepath.Join(base, "ns/mnt"))
	return out
}

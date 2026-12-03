package nfs

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

var allowedMountOptions = map[string]bool{
	"vers":       true,
	"proto":      true,
	"mountproto": true,
	"rsize":      true,
	"wsize":      true,
	"timeo":      true,
	"retrans":    true,
	"hard":       true,
	"soft":       true,
	"sec":        true,
}

// Mount represents a single NFS entry parsed from /proc/<pid>/mountinfo.
type Mount struct {
	ID        string            `json:"id"`
	Device    string            `json:"device"`
	Root      string            `json:"root"`
	Target    string            `json:"target"`
	FSType    string            `json:"fstype"`
	Source    string            `json:"source"`
	Options   map[string]string `json:"options"`
	Namespace string            `json:"namespace"`
	PID       int               `json:"representative_pid"`
	PodUID    string            `json:"pod_uid,omitempty"`
}

// RPCOperationStats holds cumulative or delta per-operation counters from mountstats.
type RPCOperationStats struct {
	Operations      uint64
	Transmissions   uint64
	Timeouts        uint64
	BytesSent       uint64
	BytesReceived   uint64
	QueueMS         uint64
	RTTMS           uint64
	ExecuteMS       uint64
	Errors          uint64
	ErrorsAvailable bool
}

// MountStats holds parsed NFS statistics for one mount entry in /proc/<pid>/mountstats.
type MountStats struct {
	Source         string
	Target         string
	FSType         string
	StatVersion    string
	RPCStatVersion string
	Age            uint64
	AgeAvailable   bool
	Options        map[string]string
	Bytes          []uint64
	Operations     map[string]RPCOperationStats
}

// Filesystem groups all mount aliases sharing one kernel NFS superblock device.
type Filesystem struct {
	ID                 string                       `json:"id"`
	Device             string                       `json:"device"`
	Server             string                       `json:"server"`
	ExportID           string                       `json:"export_id"`
	Source             string                       `json:"source"`
	FSType             string                       `json:"fstype"`
	Version            string                       `json:"version"`
	Protocol           string                       `json:"protocol"`
	Aliases            []Mount                      `json:"aliases"`
	Stats              *MountStats                  `json:"stats,omitempty"`
	StatsAvailable     bool                         `json:"stats_available"`
	AliasStatsConflict bool                         `json:"alias_stats_conflict"`
	Delta              map[string]RPCOperationStats `json:"delta,omitempty"`
	IntervalSeconds    float64                      `json:"interval_seconds"`
	Reset              bool                         `json:"counter_reset"`
	PodUIDs            []string                     `json:"pod_uids"`
	Workloads          []VolumeReference            `json:"workload_candidates,omitempty"`
}

// VolumeReference links a discovered NFS filesystem to a candidate Kubernetes Pod volume.
type VolumeReference struct {
	PodUID      string `json:"pod_uid"`
	Namespace   string `json:"namespace"`
	PodName     string `json:"pod_name"`
	VolumeName  string `json:"volume_name"`
	PVC         string `json:"pvc,omitempty"`
	PV          string `json:"pv,omitempty"`
	Driver      string `json:"driver,omitempty"`
	Association string `json:"association"`
}

// DecodeMountPath unescapes octal sequences (such as \040 for space) used in procfs mount paths.
func DecodeMountPath(value string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			out.WriteByte(value[i])
			continue
		}
		if i+3 >= len(value) {
			return "", fmt.Errorf("incomplete mount escape")
		}
		v, err := strconv.ParseUint(value[i+1:i+4], 8, 8)
		if err != nil {
			return "", fmt.Errorf("invalid mount escape")
		}
		out.WriteByte(byte(v))
		i += 3
	}
	return out.String(), nil
}

// ParseMountInfo parses NFS and NFSv4 entries from a /proc/<pid>/mountinfo stream,
// enforcing a 16 MiB input limit.
func ParseMountInfo(r io.Reader) ([]Mount, error) {
	out := []Mount{}
	limited := &io.LimitedReader{R: r, N: (16 << 20) + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		dash := -1
		for i, v := range fields {
			if v == "-" {
				dash = i
				break
			}
		}
		if dash < 6 || len(fields) < dash+4 {
			return nil, fmt.Errorf("malformed mountinfo record")
		}
		if fields[dash+1] != "nfs" && fields[dash+1] != "nfs4" {
			continue
		}
		root, err := DecodeMountPath(fields[3])
		if err != nil {
			return nil, err
		}
		target, err := DecodeMountPath(fields[4])
		if err != nil {
			return nil, err
		}
		source, err := DecodeMountPath(fields[dash+2])
		if err != nil {
			return nil, err
		}
		if _, err := strconv.ParseUint(fields[0], 10, 64); err != nil {
			return nil, err
		}
		out = append(out, Mount{
			ID:      fields[0],
			Device:  fields[2],
			Root:    root,
			Target:  target,
			FSType:  fields[dash+1],
			Source:  source,
			Options: parseMountOptions(fields[5] + "," + fields[dash+3]),
		})
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("mountinfo size limit exceeded")
	}
	return out, scanner.Err()
}

func parseMountOptions(text string) map[string]string {
	out := map[string]string{}
	for _, item := range strings.Split(text, ",") {
		key, value, ok := strings.Cut(item, "=")
		if allowedMountOptions[key] {
			if !ok {
				value = "true"
			}
			out[key] = value
		}
	}
	return out
}

// ParseMountStats parses NFS and NFSv4 device sections from a /proc/<pid>/mountstats
// stream, enforcing a 32 MiB input limit.
func ParseMountStats(r io.Reader) ([]MountStats, error) {
	out := []MountStats{}
	var current *MountStats
	limited := &io.LimitedReader{R: r, N: (32 << 20) + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	perOp := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "device ") {
			current = nil
			perOp = false
			source, rest, ok := strings.Cut(strings.TrimPrefix(line, "device "), " mounted on ")
			if !ok {
				return nil, fmt.Errorf("malformed mountstats header")
			}
			target, tail, ok := strings.Cut(rest, " with fstype ")
			if !ok {
				return nil, fmt.Errorf("malformed mountstats fstype")
			}
			fields := strings.Fields(tail)
			if len(fields) < 1 {
				return nil, fmt.Errorf("missing mountstats fstype")
			}
			if fields[0] != "nfs" && fields[0] != "nfs4" {
				continue
			}
			src, err := DecodeMountPath(source)
			if err != nil {
				return nil, err
			}
			dst, err := DecodeMountPath(target)
			if err != nil {
				return nil, err
			}
			entry := MountStats{
				Source:     src,
				Target:     dst,
				FSType:     fields[0],
				Options:    map[string]string{},
				Operations: map[string]RPCOperationStats{},
				Bytes:      []uint64{},
			}
			for _, field := range fields[1:] {
				if strings.HasPrefix(field, "statvers=") {
					entry.StatVersion = strings.TrimPrefix(field, "statvers=")
				}
			}
			out = append(out, entry)
			current = &out[len(out)-1]
			continue
		}
		if current == nil {
			continue
		}
		switch {
		case strings.HasPrefix(line, "opts:"):
			current.Options = parseMountOptions(strings.TrimSpace(strings.TrimPrefix(line, "opts:")))
		case strings.HasPrefix(line, "age:"):
			v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "age:")), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid mount age")
			}
			current.Age = v
			current.AgeAvailable = true
		case strings.HasPrefix(line, "bytes:"):
			for _, field := range strings.Fields(strings.TrimPrefix(line, "bytes:")) {
				v, err := strconv.ParseUint(field, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("invalid mount byte counter")
				}
				current.Bytes = append(current.Bytes, v)
			}
		case strings.HasPrefix(line, "RPC iostats version:"):
			fields := strings.Fields(strings.TrimPrefix(line, "RPC iostats version:"))
			if len(fields) > 0 {
				current.RPCStatVersion = fields[0]
			}
		case line == "per-op statistics":
			perOp = true
		case perOp && strings.Contains(line, ":"):
			name, data, _ := strings.Cut(line, ":")
			fields := strings.Fields(data)
			if len(fields) < 8 {
				return nil, fmt.Errorf("short per-operation counters for %s", name)
			}
			values := make([]uint64, len(fields))
			for i, s := range fields {
				v, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("invalid per-operation counter for %s", name)
				}
				values[i] = v
			}
			op := RPCOperationStats{
				Operations:    values[0],
				Transmissions: values[1],
				Timeouts:      values[2],
				BytesSent:     values[3],
				BytesReceived: values[4],
				QueueMS:       values[5],
				RTTMS:         values[6],
				ExecuteMS:     values[7],
			}
			if len(values) >= 9 {
				op.ErrorsAvailable = true
				op.Errors = values[8]
			}
			current.Operations[name] = op
		}
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("mountstats size limit exceeded")
	}
	return out, scanner.Err()
}

// SplitNFSSource splits an NFS source string ("server:/export" or "[ipv6]:/export")
// into its host and export path components.
func SplitNFSSource(source string) (string, string) {
	if i := strings.LastIndex(source, ":/"); i >= 0 {
		return strings.Trim(source[:i], "[]"), source[i+1:]
	}
	return "unknown", source
}

// ExportIdentity returns a short, low-cardinality SHA-256 prefix for an export path.
func ExportIdentity(export string) string {
	h := sha256.Sum256([]byte(export))
	return hex.EncodeToString(h[:8])
}

// GroupFilesystems deduplicates mounts sharing the same kernel superblock device,
// even across mount namespaces, without mutating the caller's mounts slice.
func GroupFilesystems(mounts []Mount, statistics map[string]MountStats) []Filesystem {
	sorted := slices.Clone(mounts)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Device != sorted[j].Device {
			return sorted[i].Device < sorted[j].Device
		}
		return sorted[i].Source < sorted[j].Source
	})

	groups := map[string]*Filesystem{}
	for _, m := range sorted {
		id := m.Device
		fs := groups[id]
		if fs == nil {
			server, export := SplitNFSSource(m.Source)
			fs = &Filesystem{
				ID:       id,
				Device:   m.Device,
				Server:   server,
				ExportID: ExportIdentity(export),
				Source:   m.Source,
				FSType:   m.FSType,
				Version:  m.Options["vers"],
				Protocol: m.Options["proto"],
				Aliases:  []Mount{},
				PodUIDs:  []string{},
			}
			groups[id] = fs
		}
		fs.Aliases = append(fs.Aliases, m)
		if m.PodUID != "" && !slices.Contains(fs.PodUIDs, m.PodUID) {
			fs.PodUIDs = append(fs.PodUIDs, m.PodUID)
		}
		if st, ok := statistics[m.Namespace+"\x00"+m.Target]; ok {
			if fs.Stats == nil {
				statsCopy := st
				fs.Stats = &statsCopy
				fs.StatsAvailable = true
				if fs.Version == "" {
					fs.Version = st.Options["vers"]
				}
				if fs.Protocol == "" {
					fs.Protocol = st.Options["proto"]
				}
			} else {
				for name, v := range st.Operations {
					a, ok := fs.Stats.Operations[name]
					if !ok || a.Operations != v.Operations || a.Transmissions != v.Transmissions || a.ExecuteMS != v.ExecuteMS {
						fs.AliasStatsConflict = true
					}
				}
			}
		}
	}

	out := make([]Filesystem, 0, len(groups))
	for _, v := range groups {
		sort.Strings(v.PodUIDs)
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Baseline retains the previous mountstats sample for delta and reset detection.
type Baseline struct {
	At     time.Time
	Stats  MountStats
	Source string
}

// ApplyDeltas computes per-interval deltas against previous baselines, flagging
// counter resets when source changes, mount age decreases, or any counter regresses.
func ApplyDeltas(filesystems []Filesystem, previous map[string]Baseline, now time.Time) map[string]Baseline {
	next := map[string]Baseline{}
	for i := range filesystems {
		fs := &filesystems[i]
		if fs.Stats == nil {
			continue
		}
		current := *fs.Stats
		next[fs.ID] = Baseline{At: now, Stats: current, Source: fs.Source}

		old, ok := previous[fs.ID]
		if !ok {
			continue
		}
		elapsed := now.Sub(old.At).Seconds()
		if elapsed <= 0 {
			continue
		}

		reset := old.Source != fs.Source ||
			(current.AgeAvailable && old.Stats.AgeAvailable && current.Age < old.Stats.Age)
		for name, v := range current.Operations {
			if before, ok := old.Stats.Operations[name]; ok &&
				(v.Operations < before.Operations ||
					v.Transmissions < before.Transmissions ||
					v.ExecuteMS < before.ExecuteMS ||
					v.BytesSent < before.BytesSent) {
				reset = true
			}
		}
		if reset {
			fs.Reset = true
			continue
		}

		fs.IntervalSeconds = elapsed
		fs.Delta = map[string]RPCOperationStats{}
		for name, v := range current.Operations {
			before, ok := old.Stats.Operations[name]
			if !ok {
				continue
			}
			if v.Timeouts < before.Timeouts ||
				v.BytesReceived < before.BytesReceived ||
				v.QueueMS < before.QueueMS ||
				v.RTTMS < before.RTTMS ||
				(v.ErrorsAvailable && before.ErrorsAvailable && v.Errors < before.Errors) {
				fs.Reset = true
				fs.Delta = nil
				break
			}
			delta := RPCOperationStats{
				Operations:    v.Operations - before.Operations,
				Transmissions: v.Transmissions - before.Transmissions,
				Timeouts:      v.Timeouts - before.Timeouts,
				BytesSent:     v.BytesSent - before.BytesSent,
				BytesReceived: v.BytesReceived - before.BytesReceived,
				QueueMS:       v.QueueMS - before.QueueMS,
				RTTMS:         v.RTTMS - before.RTTMS,
				ExecuteMS:     v.ExecuteMS - before.ExecuteMS,
			}
			if v.ErrorsAvailable && before.ErrorsAvailable {
				delta.ErrorsAvailable = true
				delta.Errors = v.Errors - before.Errors
			}
			fs.Delta[name] = delta
		}
	}
	return next
}

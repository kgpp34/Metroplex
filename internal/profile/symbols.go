package profile

import (
	"bufio"
	"debug/elf"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Symbol associates a sorted start address with a symbol name.
type Symbol struct {
	Address uint64
	Name    string
}

// UserMapping describes one executable ELF mapping from /proc/<pid>/maps.
type UserMapping struct {
	Start   uint64
	End     uint64
	Offset  uint64
	Path    string
	Symbols []Symbol
	Dynamic bool
}

// Resolver maps kernel and optional user-space instruction pointers to symbol names.
type Resolver struct {
	Kernel  []Symbol
	User    []UserMapping
	known   uint64
	unknown uint64
}

var stackKindNames = map[uint32]string{
	1: "cpu_samples",
	2: "blocked_nanoseconds",
	3: "runqueue_nanoseconds",
	4: "offcpu_unclassified_nanoseconds",
}

// NewResolver loads kernel symbols from kallsyms and best-effort user ELF
// function symbols for executable mappings of pid under procRoot.
func NewResolver(kallsyms, procRoot string, pid int) (*Resolver, error) {
	r := &Resolver{Kernel: []Symbol{}, User: []UserMapping{}}
	file, err := os.Open(kallsyms)
	if err != nil {
		return r, err
	}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err == nil && addr != 0 {
			r.Kernel = append(r.Kernel, Symbol{Address: addr, Name: fields[2]})
		}
	}
	scanErr := scanner.Err()
	closeErr := file.Close()
	if scanErr != nil {
		return r, scanErr
	}
	if closeErr != nil {
		return r, closeErr
	}
	sort.Slice(r.Kernel, func(i, j int) bool { return r.Kernel[i].Address < r.Kernel[j].Address })

	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "maps"))
	if err != nil {
		return r, nil
	}
	cache := map[string]UserMapping{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || !strings.Contains(fields[1], "x") || !strings.HasPrefix(fields[5], "/") {
			continue
		}
		a, b, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		start, err := strconv.ParseUint(a, 16, 64)
		if err != nil {
			continue
		}
		end, err := strconv.ParseUint(b, 16, 64)
		if err != nil {
			continue
		}
		off, err := strconv.ParseUint(fields[2], 16, 64)
		if err != nil {
			continue
		}
		path := strings.Join(fields[5:], " ")
		if strings.HasSuffix(path, " (deleted)") {
			continue
		}
		m, ok := cache[path]
		if !ok {
			if len(cache) >= 256 {
				continue
			}
			m = UserMapping{Path: path, Symbols: []Symbol{}}
			name := filepath.Join(procRoot, strconv.Itoa(pid), "root", strings.TrimPrefix(path, "/"))
			ef, err := elf.Open(name)
			if err != nil {
				continue
			}
			m.Dynamic = ef.Type == elf.ET_DYN
			symbols, _ := ef.Symbols()
			dynamic, _ := ef.DynamicSymbols()
			symbols = append(symbols, dynamic...)
			for _, s := range symbols {
				if elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Value != 0 {
					m.Symbols = append(m.Symbols, Symbol{Address: s.Value, Name: s.Name})
				}
			}
			_ = ef.Close()
			sort.Slice(m.Symbols, func(i, j int) bool { return m.Symbols[i].Address < m.Symbols[j].Address })
			cache[path] = m
		}
		m.Start, m.End, m.Offset = start, end, off
		r.User = append(r.User, m)
	}
	return r, nil
}

func lookup(symbols []Symbol, pc uint64) string {
	index := sort.Search(len(symbols), func(i int) bool { return symbols[i].Address > pc }) - 1
	if index < 0 {
		return ""
	}
	return symbols[index].Name
}

// Resolve converts a raw instruction pointer into a sanitized symbol name or
// hexadecimal fallback while tracking symbol resolution coverage.
func (r *Resolver) Resolve(pc uint64, user bool) string {
	var name string
	if !user {
		name = lookup(r.Kernel, pc)
	} else {
		for _, m := range r.User {
			if pc >= m.Start && pc < m.End {
				// Assumes p_vaddr == p_offset for ET_DYN text segments; binaries with
				// divergent segment offsets fall back to unresolved addresses.
				offset := pc
				if m.Dynamic {
					offset = pc - m.Start + m.Offset
				}
				if s := lookup(m.Symbols, offset); s != "" {
					name = filepath.Base(m.Path) + ":" + s
				}
				break
			}
		}
	}
	if name == "" {
		r.unknown++
		return fmt.Sprintf("0x%x", pc)
	}
	r.known++
	return strings.NewReplacer(";", ":", "\n", "_", "\r", "_").Replace(name)
}

// Coverage returns the counts of resolved and unresolved stack frames.
func (r *Resolver) Coverage() (uint64, uint64) { return r.known, r.unknown }

// FrameSample holds one raw aggregated stack sample from the BPF profile maps.
type FrameSample struct {
	Kind        uint32   `json:"kind"`
	Kernel      []uint64 `json:"kernel"`
	User        []uint64 `json:"user"`
	Value       uint64   `json:"value"`
	KernelError int32    `json:"kernel_error"`
	UserError   int32    `json:"user_error"`
}

// Result is the complete JSON representation of an on-demand profile capture.
type Result struct {
	PID                      int               `json:"pid"`
	Mode                     string            `json:"mode"`
	Scope                    string            `json:"scope"`
	UserStacks               bool              `json:"user_stacks"`
	DurationSeconds          float64           `json:"duration_seconds"`
	Samples                  []FrameSample     `json:"samples"`
	Folded                   map[string]string `json:"folded"`
	KnownFrames              uint64            `json:"known_frames"`
	UnknownFrames            uint64            `json:"unknown_frames"`
	Quality                  []uint64          `json:"quality"`
	QualityNames             []string          `json:"quality_names"`
	KretprobeMisses          uint64            `json:"kretprobe_misses"`
	KretprobeMissesAvailable bool              `json:"kretprobe_misses_available"`
	SymbolError              string            `json:"symbol_error,omitempty"`
	Incomplete               bool              `json:"incomplete"`
}

// Build symbolizes result.Samples using resolver and populates result.Folded
// grouped by measurement unit. A nil resolver falls back to raw addresses.
func Build(result *Result, resolver *Resolver) {
	if resolver == nil {
		resolver = &Resolver{}
	}
	groups := map[string]map[string]uint64{}
	for _, s := range result.Samples {
		name := stackKindNames[s.Kind]
		if name == "" {
			continue
		}
		frames := make([]string, 0, len(s.User)+len(s.Kernel))
		for i := len(s.User) - 1; i >= 0; i-- {
			frames = append(frames, "user:"+resolver.Resolve(s.User[i], true))
		}
		for i := len(s.Kernel) - 1; i >= 0; i-- {
			frames = append(frames, "kernel:"+resolver.Resolve(s.Kernel[i], false))
		}
		if len(frames) == 0 {
			frames = append(frames, "[stack_unavailable]")
		}
		if groups[name] == nil {
			groups[name] = map[string]uint64{}
		}
		groups[name][strings.Join(frames, ";")] += s.Value
	}

	result.Folded = map[string]string{}
	for name, stacks := range groups {
		keys := make([]string, 0, len(stacks))
		for stack := range stacks {
			keys = append(keys, stack)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, key := range keys {
			fmt.Fprintf(&b, "%s %d\n", key, stacks[key])
		}
		result.Folded[name] = b.String()
	}
	result.KnownFrames, result.UnknownFrames = resolver.Coverage()
}

// Save writes profile.json, per-unit .folded files, and .svg flamegraphs into
// an empty directory dir, refusing to overwrite existing output.
func Save(result Result, dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("profile output directory must be empty")
	}
	for name, data := range result.Folded {
		if err := os.WriteFile(filepath.Join(dir, name+".folded"), []byte(data), 0600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".svg"), FlameSVG(name, data), 0600); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(filepath.Join(dir, "profile.json"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	encodeErr := json.NewEncoder(file).Encode(result)
	closeErr := file.Close()
	if encodeErr != nil {
		return encodeErr
	}
	return closeErr
}

// WriteJSON encodes result as JSON to w.
func WriteJSON(w io.Writer, result Result) error {
	return json.NewEncoder(w).Encode(result)
}

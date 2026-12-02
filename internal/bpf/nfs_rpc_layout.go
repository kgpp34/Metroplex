package bpf

import (
	"fmt"
	"sort"
	"strings"
)

// NFSRPCLayout describes the input slots needed by the NFS RPC probe.
// PrefixSize excludes the string payloads referenced by __data_loc slots.
// This is a user-space layout, not the future BPF config wire encoding.
type NFSRPCLayout struct {
	CommonPIDOffset uint32
	TaskIDOffset    uint32
	ClientIDOffset  uint32
	XIDOffset       uint32
	VersionOffset   uint32
	PrognameOffset  uint32
	ProcnameOffset  uint32
	BacklogOffset   uint32
	RTTOffset       uint32
	ExecuteOffset   uint32
	PrefixSize      uint32
}

// ValidateNFSRPCLayout validates a 64-bit target's rpc_stats_latency layout.
// It makes no assumptions about time units or the current execution's origin.
func ValidateNFSRPCLayout(format TracepointFormat) (NFSRPCLayout, error) {
	if format.Name != "rpc_stats_latency" {
		return NFSRPCLayout{}, fmt.Errorf("expected event rpc_stats_latency, got %q", format.Name)
	}
	names := make([]string, 0, len(format.Fields))
	for name, field := range format.Fields {
		end := uint64(field.Offset) + uint64(field.Size)
		if field.Size == 0 || end > maxTracepointFormatSize {
			return NFSRPCLayout{}, fmt.Errorf("field %q has zero size or ends beyond 64 kib", name)
		}
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		left, right := format.Fields[names[i]], format.Fields[names[j]]
		if left.Offset == right.Offset {
			return names[i] < names[j]
		}
		return left.Offset < right.Offset
	})
	var layout NFSRPCLayout
	for index, name := range names {
		field := format.Fields[name]
		if field.Offset < layout.PrefixSize {
			return NFSRPCLayout{}, fmt.Errorf("field %q overlaps field %q", name, names[index-1])
		}
		layout.PrefixSize = field.Offset + field.Size
	}
	requirements := []struct {
		name    string
		size    uint32
		signed  bool
		dynamic bool
		offset  *uint32
	}{
		{name: "common_pid", size: 4, signed: true, offset: &layout.CommonPIDOffset},
		{name: "task_id", size: 4, offset: &layout.TaskIDOffset},
		{name: "client_id", size: 4, offset: &layout.ClientIDOffset},
		{name: "xid", size: 4, offset: &layout.XIDOffset},
		{name: "version", size: 4, signed: true, offset: &layout.VersionOffset},
		{name: "progname", size: 4, dynamic: true, offset: &layout.PrognameOffset},
		{name: "procname", size: 4, dynamic: true, offset: &layout.ProcnameOffset},
		{name: "backlog", size: 8, offset: &layout.BacklogOffset},
		{name: "rtt", size: 8, offset: &layout.RTTOffset},
		{name: "execute", size: 8, offset: &layout.ExecuteOffset},
	}
	for _, required := range requirements {
		field, exists := format.Fields[required.name]
		if !exists {
			return NFSRPCLayout{}, fmt.Errorf("missing required field %q", required.name)
		}
		if field.Size != required.size {
			return NFSRPCLayout{}, fmt.Errorf("field %q size is %d, expected %d", required.name, field.Size, required.size)
		}
		tokens := strings.Fields(field.Declaration)
		if len(tokens) < 2 || tokens[len(tokens)-1] != required.name {
			return NFSRPCLayout{}, fmt.Errorf("field %q has incompatible declaration %q", required.name, field.Declaration)
		}
		fieldType := strings.Join(tokens[:len(tokens)-1], "")
		if required.dynamic {
			if fieldType != "__data_locchar[]" {
				return NFSRPCLayout{}, fmt.Errorf("field %q must be a __data_loc char[] slot", required.name)
			}
		} else {
			isIndirect := strings.ContainsAny(fieldType, "*[]()") || strings.Contains(fieldType, "__data_loc") ||
				strings.Contains(fieldType, "__rel_loc")
			var isNonInteger bool
			for _, token := range tokens[:len(tokens)-1] {
				switch token {
				case "float", "double", "void", "struct", "union":
					isNonInteger = true
				}
			}
			if isIndirect || isNonInteger || field.Signed != required.signed {
				return NFSRPCLayout{}, fmt.Errorf("field %q must be a %d-byte integer scalar with signed=%t",
					required.name, required.size, required.signed)
			}
		}
		*required.offset = field.Offset
	}
	return layout, nil
}

package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// NFSMountEvent measures a single mount(2) syscall attempt (Kind=1) or a
// mount.nfs/mount.nfs4 exec-to-exit helper interval (Kind=2). Helper duration
// excludes time before exec, and backgrounded helpers do not span a full mount.
type NFSMountEvent struct {
	StartNS       uint64 `json:"start_ns"`
	EndNS         uint64 `json:"end_ns"`
	DurationNS    uint64 `json:"duration_ns"`
	PID           uint32 `json:"pid"`
	TID           uint32 `json:"tid"`
	MountFlags    uint64 `json:"mount_flags"`
	Result        int64  `json:"result"`
	ResultKnown   bool   `json:"result_known"`
	FSType        string `json:"fstype"`
	Kind          uint64 `json:"kind"`
	Source        string `json:"requested_source"`
	Target        string `json:"requested_target"`
	MetadataFlags uint32 `json:"metadata_flags"`
}

// NFSMountLayout records the validated tracefs offsets for sys_enter_mount and sys_exit_mount.
type NFSMountLayout struct {
	TypeOffset   uint32
	FlagsOffset  uint32
	ReturnOffset uint32
}

// ValidateNFSMountLayout verifies that tracefs exposes the native 64-bit
// sys_enter_mount and sys_exit_mount field offsets expected by mount_attempt.bpf.c.
func ValidateNFSMountLayout(enter, exit TracepointFormat) (NFSMountLayout, error) {
	if enter.Name != "sys_enter_mount" || exit.Name != "sys_exit_mount" {
		return NFSMountLayout{}, fmt.Errorf("expected mount syscall formats")
	}
	for _, x := range []struct {
		name string
		off  uint32
	}{
		{"dev_name", 16},
		{"dir_name", 24},
		{"type", 32},
		{"flags", 40},
	} {
		off, err := RequireMountField(enter, x.name, 8, false)
		if err != nil || off != x.off {
			return NFSMountLayout{}, fmt.Errorf("unsupported native 64-bit mount field %s: %v", x.name, err)
		}
	}
	off, err := RequireMountField(exit, "ret", 8, true)
	if err != nil || off != 16 {
		return NFSMountLayout{}, fmt.Errorf("unsupported mount return layout: %v", err)
	}
	return NFSMountLayout{TypeOffset: 32, FlagsOffset: 40, ReturnOffset: 16}, nil
}

// RequireMountField validates field size, signedness, bounds, and non-overlap.
func RequireMountField(f TracepointFormat, name string, size uint32, signed bool) (uint32, error) {
	v, ok := f.Fields[name]
	if !ok || v.Size != size || v.Signed != signed || v.Offset < 8 || uint64(v.Offset)+uint64(v.Size) > 65536 {
		return 0, fmt.Errorf("incompatible field %s", name)
	}
	for n, other := range f.Fields {
		if n != name && v.Offset < other.Offset+other.Size && other.Offset < v.Offset+v.Size {
			return 0, fmt.Errorf("overlap: %s/%s", name, n)
		}
	}
	return v.Offset, nil
}

// DecodeNFSMountEvent decodes a 256-byte ABI v1 mount perf sample.
func DecodeNFSMountEvent(data []byte) (NFSMountEvent, error) {
	if len(data) < 256 || len(data) > 263 {
		return NFSMountEvent{}, fmt.Errorf("invalid mount event size %d", len(data))
	}
	o := binary.LittleEndian
	if o.Uint16(data) != 1 || o.Uint16(data[2:]) != 256 {
		return NFSMountEvent{}, fmt.Errorf("unsupported mount ABI")
	}
	flags := o.Uint32(data[4:])
	if flags & ^uint32(63) != 0 {
		return NFSMountEvent{}, fmt.Errorf("unknown mount metadata flags")
	}
	start, end, id, kind := o.Uint64(data[8:]), o.Uint64(data[16:]), o.Uint64(data[24:]), o.Uint64(data[56:])
	if start == 0 || end < start || (kind != 1 && kind != 2) {
		return NFSMountEvent{}, fmt.Errorf("invalid mount timestamp or kind")
	}
	fs, err := readCString(data[48:56])
	if err != nil {
		return NFSMountEvent{}, err
	}
	if kind == 1 && fs != "nfs" && fs != "nfs4" {
		return NFSMountEvent{}, fmt.Errorf("non-nfs mount event")
	}
	source, err := readCString(data[64:160])
	if err != nil {
		return NFSMountEvent{}, err
	}
	target, err := readCString(data[160:256])
	if err != nil {
		return NFSMountEvent{}, err
	}
	return NFSMountEvent{
		StartNS:       start,
		EndNS:         end,
		DurationNS:    end - start,
		PID:           uint32(id >> 32),
		TID:           uint32(id),
		MountFlags:    o.Uint64(data[32:]),
		Result:        int64(o.Uint64(data[40:])),
		ResultKnown:   flags&16 != 0,
		FSType:        fs,
		Kind:          kind,
		Source:        source,
		Target:        target,
		MetadataFlags: flags,
	}, nil
}

// readCString extracts a NUL-terminated string from a fixed-size BPF byte buffer.
func readCString(data []byte) (string, error) {
	end := bytes.IndexByte(data, 0)
	if end < 0 {
		return "", fmt.Errorf("unterminated BPF string")
	}
	return string(data[:end]), nil
}

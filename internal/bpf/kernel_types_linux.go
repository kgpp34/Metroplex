//go:build linux

package bpf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// KernelTypes resolves checked kernel struct field offsets from vmlinux BTF.
// External BTF files must include an import manifest matching the running
// kernel architecture, exact release, and SHA-256 digest.
type KernelTypes struct {
	Spec *btf.Spec
	Path string
}

// LoadKernelTypes loads /sys/kernel/btf/vmlinux (when path is empty) or a
// manifest-verified external BTF file.
func LoadKernelTypes(path string) (*KernelTypes, error) {
	if path == "" {
		path = "/sys/kernel/btf/vmlinux"
	}
	if path != "/sys/kernel/btf/vmlinux" {
		var u unix.Utsname
		if err := unix.Uname(&u); err != nil {
			return nil, err
		}
		data, err := os.ReadFile(filepath.Join(filepath.Dir(path), "manifest.json"))
		if err != nil {
			return nil, fmt.Errorf("external BTF requires import manifest: %w", err)
		}
		var m struct {
			Architecture string `json:"architecture"`
			Release      string `json:"kernel_release"`
			Digest       string `json:"sha256"`
		}
		if err = json.Unmarshal(data, &m); err != nil {
			return nil, err
		}
		if m.Architecture != unix.ByteSliceToString(u.Machine[:]) || m.Release != unix.ByteSliceToString(u.Release[:]) {
			return nil, fmt.Errorf("BTF architecture/kernel identity does not match running kernel")
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if hex.EncodeToString(h.Sum(nil)) != m.Digest {
			return nil, fmt.Errorf("BTF digest does not match manifest")
		}
	}
	spec, err := btf.LoadSpec(path)
	if err != nil {
		return nil, fmt.Errorf("load BTF types: %w", err)
	}
	return &KernelTypes{Spec: spec, Path: path}, nil
}

// Offset returns the byte offset of member within structure, verifying its exact
// byte size and consistency across all duplicate compilation-unit definitions.
func (k *KernelTypes) Offset(structure, member string, size int) (uint32, error) {
	candidates, err := k.Spec.AnyTypesByName(structure)
	if err != nil {
		return 0, err
	}
	var found bool
	var offset uint32
	for _, candidate := range candidates {
		t, ok := candidate.(*btf.Struct)
		if !ok {
			continue
		}
		current, err := structFieldOffset(t, member, size)
		if err != nil {
			return 0, err
		}
		if found && current != offset {
			return 0, fmt.Errorf("conflicting BTF layouts for %s.%s", structure, member)
		}
		found = true
		offset = current
	}
	if !found {
		return 0, fmt.Errorf("missing BTF structure %s", structure)
	}
	return offset, nil
}

// structFieldOffset resolves member (including inside anonymous structs/unions)
// and rejects bitfields, unaligned offsets, or mismatched field sizes.
func structFieldOffset(t *btf.Struct, member string, size int) (uint32, error) {
	structure := t.Name
	matches := []btf.Member{}
	var visit func(btf.Type, btf.Bits, int)
	visit = func(typ btf.Type, base btf.Bits, depth int) {
		if depth > 8 {
			return
		}
		var members []btf.Member
		switch v := btf.UnderlyingType(typ).(type) {
		case *btf.Struct:
			members = v.Members
		case *btf.Union:
			members = v.Members
		default:
			return
		}
		for _, m := range members {
			m.Offset += base
			if m.Name == member {
				matches = append(matches, m)
			}
			if m.Name == "" && m.BitfieldSize == 0 {
				visit(m.Type, m.Offset, depth+1)
			}
		}
	}
	visit(t, 0, 0)
	if len(matches) != 1 {
		return 0, fmt.Errorf("missing or ambiguous BTF field %s.%s", structure, member)
	}
	m := matches[0]
	n, err := btf.Sizeof(m.Type)
	if err != nil || n != size || m.BitfieldSize != 0 || m.Offset%8 != 0 || uint64(m.Offset.Bytes())+uint64(size) > uint64(t.Size) {
		return 0, fmt.Errorf("incompatible BTF field %s.%s", structure, member)
	}
	return m.Offset.Bytes(), nil
}

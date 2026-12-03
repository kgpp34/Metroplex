//go:build linux

package bpf

import (
	"github.com/cilium/ebpf/btf"
	"os"
	"testing"
)

func TestSuppliedTargetBTFFields(t *testing.T) {
	path := os.Getenv("METROPLEX_TARGET_BTF")
	if path == "" {
		t.Skip("set METROPLEX_TARGET_BTF for supplied artifact layout validation")
	}
	spec, e := btf.LoadSpec(path)
	if e != nil {
		t.Fatal(e)
	}
	types := &KernelTypes{Spec: spec, Path: path}
	fields := []struct {
		structure, name string
		size            int
	}{{"kiocb", "ki_filp", 8}, {"kiocb", "ki_pos", 8}, {"file", "f_inode", 8}, {"inode", "i_ino", 8}, {"inode", "i_sb", 8}, {"super_block", "s_dev", 4}, {"iov_iter", "count", 8}, {"rpc_task", "tk_client", 8}, {"rpc_task", "tk_status", 4}, {"rpc_clnt", "cl_clid", 4}}
	for _, f := range fields {
		off, e := types.Offset(f.structure, f.name, f.size)
		if e != nil {
			t.Errorf("%s.%s: %v", f.structure, f.name, e)
		} else {
			t.Logf("%s.%s offset=%d size=%d", f.structure, f.name, off, f.size)
		}
	}
	if _, e = types.Offset("rpc_task", "tk_pid", 2); e != nil {
		if _, e = types.Offset("rpc_task", "tk_pid", 4); e != nil {
			t.Error(e)
		}
	}
	if _, e = types.Offset("inode", "i_ino", 4); e == nil {
		t.Error("accepted incorrect field width")
	}
}

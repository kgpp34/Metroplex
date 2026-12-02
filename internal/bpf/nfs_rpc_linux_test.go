//go:build linux

package bpf

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"testing"
)

func TestEncodeNFSRPCConfig(t *testing.T) {
	t.Parallel()
	layout, err := readNFSRPCLayout("testdata/rpc_stats_latency_x86.txt")
	if err != nil {
		t.Fatal(err)
	}
	data, err := encodeNFSRPCConfig(layout)
	if err != nil || len(data) != 40 {
		t.Fatalf("config: %x, %v", data, err)
	}
	if binary.LittleEndian.Uint32(data[:4]) != 8 || binary.LittleEndian.Uint32(data[36:]) != 56 {
		t.Fatalf("unexpected config slots: %x", data)
	}
	layout.TaskIDOffset = 4
	if _, err := encodeNFSRPCConfig(layout); err == nil {
		t.Fatal("common header access accepted")
	}
	layout.PrefixSize = 65537
	if _, err := encodeNFSRPCConfig(layout); err == nil {
		t.Fatal("oversized prefix accepted")
	}
}

func TestNFSRPCSessionClosedState(t *testing.T) {
	t.Parallel()
	session := &NFSRPCSession{}
	if err := session.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Read(context.Background()); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("read after close: %v", err)
	}
	if _, err := session.Read(nil); err == nil {
		t.Fatal("nil context accepted")
	}
	if err := session.Flush(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("flush after close: %v", err)
	}
	if _, err := session.Stats(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("stats after close: %v", err)
	}
}

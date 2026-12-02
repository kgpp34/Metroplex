//go:build linux

package bpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"testing"
)

func TestDecodeNFSRPCOperationKey(t *testing.T) {
	t.Parallel()
	valid := make([]byte, 68)
	binary.LittleEndian.PutUint32(valid, 4)
	copy(valid[4:], "READ")
	version, procedure, err := decodeNFSRPCOperationKey(valid)
	if err != nil || version != 4 || procedure != "READ" {
		t.Fatalf("decode: %d %q %v", version, procedure, err)
	}
	valid[4] = 'X'
	if procedure != "READ" {
		t.Fatal("decoded name aliases input")
	}
	invalid := []struct {
		name   string
		change func([]byte) []byte
	}{
		{name: "short", change: func(b []byte) []byte { return b[:67] }},
		{name: "long", change: func(b []byte) []byte { return append(b, 0) }},
		{name: "version", change: func(b []byte) []byte { b[0] = 2; return b }},
		{name: "empty", change: func(b []byte) []byte { clear(b[4:]); return b }},
		{name: "padding", change: func(b []byte) []byte { b[67] = 1; return b }},
		{name: "utf8", change: func(b []byte) []byte { b[4] = 255; return b }},
		{name: "unterminated", change: func(b []byte) []byte {
			copy(b[4:], bytes.Repeat([]byte{'A'}, 64))
			return b
		}},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := decodeNFSRPCOperationKey(test.change(bytes.Clone(valid))); err == nil {
				t.Fatal("accepted malformed key")
			}
		})
	}
	full := make([]byte, 68)
	binary.LittleEndian.PutUint32(full, 3)
	copy(full[4:], bytes.Repeat([]byte{'A'}, 63))
	if _, name, err := decodeNFSRPCOperationKey(full); err != nil || len(name) != 63 {
		t.Fatalf("maximum name: %q %v", name, err)
	}
}

func TestNFSRPCMetricsClosedState(t *testing.T) {
	t.Parallel()
	s := &NFSRPCMetricsSession{}
	if err := s.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(context.Background()); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed snapshot: %v", err)
	}
	if _, err := s.Snapshot(nil); err == nil {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Snapshot(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled snapshot: %v", err)
	}
}

func TestNFSRPCMetricsOptions(t *testing.T) {
	t.Parallel()
	for _, capacity := range []int{-1, 513} {
		_, err := OpenNFSRPCMetrics(NFSRPCMetricsOptions{
			ObjectPath: "unused", FormatPath: "unused", MaxOperations: capacity,
		})
		if err == nil {
			t.Fatalf("accepted capacity %d", capacity)
		}
	}
	if _, err := OpenNFSRPCMetrics(NFSRPCMetricsOptions{}); err == nil {
		t.Fatal("accepted missing paths")
	}
}

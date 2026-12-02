package bpf

import (
	"encoding/binary"
	"os"
	"reflect"
	"testing"
)

func TestDecodeNFSRPCEventCFixture(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/rpc_event_v1.bin")
	if err != nil {
		t.Fatal(err)
	}
	want := NFSRPCEvent{
		TimestampNS: 123456789, ExecutorTID: 42, TaskID: 7, ClientID: 8, XID: 0x12345678,
		Version: 3, BacklogRaw: 11, RTTRaw: 22, ExecuteRaw: 33, Program: "nfs", Procedure: "READ",
	}
	for padding := 0; padding <= 7; padding++ {
		sample := append([]byte{}, data...)
		for i := 0; i < padding; i++ {
			sample = append(sample, 0xff)
		}
		got, err := DecodeNFSRPCEvent(sample)
		if err != nil || got != want {
			t.Fatalf("padding %d: got (%+v, %v), want %+v", padding, got, err, want)
		}
		sample[64] = 'X'
		if got.Program != "nfs" {
			t.Fatal("decoded string aliases input")
		}
	}
	binary.LittleEndian.PutUint32(data[32:], ^uint32(0))
	binary.LittleEndian.PutUint32(data[4:], 3)
	got, err := DecodeNFSRPCEvent(data)
	if err != nil || got.Version != -1 || !got.ProgramTruncated || !got.ProcedureTruncated {
		t.Fatalf("signed version/flags: %+v, %v", got, err)
	}
}

func TestDecodeNFSRPCEventRejectsMalformedSamples(t *testing.T) {
	t.Parallel()
	fixture, err := os.ReadFile("testdata/rpc_event_v1.bin")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		edit func([]byte) []byte
	}{
		{name: "short", edit: func(b []byte) []byte { return b[:159] }},
		{name: "long", edit: func(b []byte) []byte { return append(b, make([]byte, 8)...) }},
		{name: "version", edit: func(b []byte) []byte { b[0] = 2; return b }},
		{name: "size", edit: func(b []byte) []byte { b[2] = 159; return b }},
		{name: "flags", edit: func(b []byte) []byte { b[4] = 4; return b }},
		{name: "length", edit: func(b []byte) []byte { b[36] = 32; return b }},
		{name: "terminator", edit: func(b []byte) []byte { b[67] = 'x'; return b }},
		{name: "early nul", edit: func(b []byte) []byte { b[65] = 0; return b }},
		{name: "invalid utf8", edit: func(b []byte) []byte { b[96] = 0xff; return b }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := DecodeNFSRPCEvent(tc.edit(append([]byte{}, fixture...)))
			if err == nil || !reflect.DeepEqual(got, NFSRPCEvent{}) {
				t.Fatalf("malformed sample returned (%+v, %v)", got, err)
			}
		})
	}
	if got, err := decodeCString([]byte{0}, 0); err != nil || got != "" {
		t.Fatalf("empty string: %q, %v", got, err)
	}
}

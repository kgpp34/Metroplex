package bpf

import (
	"os"
	"strings"
	"testing"
)

func TestValidateNFSRPCLayout(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/rpc_stats_latency_x86.txt")
	if err != nil {
		t.Fatal(err)
	}
	format, err := ParseTracepointFormat(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ValidateNFSRPCLayout(format)
	want := NFSRPCLayout{
		CommonPIDOffset: 4, TaskIDOffset: 8, ClientIDOffset: 12, XIDOffset: 16,
		VersionOffset: 20, PrognameOffset: 24, ProcnameOffset: 28,
		BacklogOffset: 32, RTTOffset: 40, ExecuteOffset: 48, PrefixSize: 56,
	}
	if err != nil || got != want {
		t.Fatalf("got (%+v, %v), want %+v", got, err, want)
	}
	// Simulate another 64-bit layout without claiming it is actual ARM evidence.
	for name, field := range format.Fields {
		field.Offset += 16
		format.Fields[name] = field
	}
	format.Fields["extra"] = TracepointField{Declaration: "u64 extra", Offset: 72, Size: 8}
	got, err = ValidateNFSRPCLayout(format)
	if err != nil || got.BacklogOffset != 48 || got.CommonPIDOffset != 20 || got.PrefixSize != 80 {
		t.Fatalf("shifted layout with extra field: %+v, %v", got, err)
	}
}

func TestValidateNFSRPCLayoutRejectsIncompatibleFields(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/rpc_stats_latency_x86.txt")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, field, replacement, want string }{
		{name: "missing field", field: "backlog", want: "backlog"},
		{
			name:        "wrong width",
			field:       "backlog",
			replacement: "field:unsigned long backlog;offset:32;size:4;signed:0;",
			want:        "size",
		},
		{name: "wrong sign", field: "rtt", replacement: "field:unsigned long rtt;offset:40;size:8;signed:1;", want: "signed"},
		{
			name:        "integer string slot",
			field:       "progname",
			replacement: "field:u32 progname;offset:24;size:4;signed:0;",
			want:        "__data_loc",
		},
		{
			name:        "relative string slot",
			field:       "procname",
			replacement: "field:__rel_loc char[] procname;offset:28;size:4;signed:1;",
			want:        "__data_loc",
		},
		{
			name:        "pointer scalar",
			field:       "rtt",
			replacement: "field:void * rtt;offset:40;size:8;signed:0;",
			want:        "integer scalar",
		},
		{
			name:        "float scalar",
			field:       "rtt",
			replacement: "field:double rtt;offset:40;size:8;signed:0;",
			want:        "integer scalar",
		},
		{
			name:        "struct scalar",
			field:       "rtt",
			replacement: "field:struct value rtt;offset:40;size:8;signed:0;",
			want:        "integer scalar",
		},
		{
			name:        "overlap",
			field:       "execute",
			replacement: "field:unsigned long execute;offset:40;size:8;signed:0;",
			want:        "overlaps",
		},
		{
			name:        "unsupported boundary",
			field:       "execute",
			replacement: "field:unsigned long execute;offset:65532;size:8;signed:0;",
			want:        "64 kib",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			format, err := ParseTracepointFormat(strings.NewReader(string(data)))
			if err != nil {
				t.Fatal(err)
			}
			delete(format.Fields, tc.field)
			if tc.replacement != "" {
				name, field, err := parseTracepointField(tc.replacement)
				if err != nil {
					t.Fatal(err)
				}
				format.Fields[name] = field
			}
			got, err := ValidateNFSRPCLayout(format)
			if err == nil || !strings.Contains(err.Error(), tc.want) || got != (NFSRPCLayout{}) {
				t.Fatalf("got (%+v, %v), want zero layout and %q error", got, err, tc.want)
			}
		})
	}
}

func TestValidateNFSRPCLayoutValidationBoundaries(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/rpc_stats_latency_x86.txt")
	if err != nil {
		t.Fatal(err)
	}
	// Type aliases, whitespace and signed metadata on a location descriptor
	// must not be mistaken for a change in the binary slot contract.
	format, err := ParseTracepointFormat(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	format.Fields["backlog"] = TracepointField{Declaration: "__u64 backlog", Offset: 32, Size: 8}
	format.Fields["progname"] = TracepointField{Declaration: "__data_loc\tchar [] progname", Offset: 24, Size: 4}
	if _, err := ValidateNFSRPCLayout(format); err != nil {
		t.Fatalf("compatible declaration variation rejected: %v", err)
	}
	format.Fields["extra"] = TracepointField{Declaration: "u64 extra", Offset: 65528, Size: 8}
	got, err := ValidateNFSRPCLayout(format)
	if err != nil || got.PrefixSize != 65536 {
		t.Fatalf("exact layout boundary: %+v, %v", got, err)
	}
	format.Fields["extra"] = TracepointField{Declaration: "u8 extra", Offset: 55, Size: 1}
	if _, err := ValidateNFSRPCLayout(format); err == nil {
		t.Fatal("extra field overlapping a required field accepted")
	}
	format.Name = "other_event"
	if _, err := ValidateNFSRPCLayout(format); err == nil {
		t.Fatal("wrong event accepted")
	}
}

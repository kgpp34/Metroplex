package bpf

import (
	"errors"
	"io"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

func TestParseTracepointFormat(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/rpc_stats_latency_x86.txt")
	if err != nil {
		t.Fatal(err)
	}
	format, err := ParseTracepointFormat(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	if format.Name != "rpc_stats_latency" || len(format.Fields) != 13 {
		t.Fatalf("unexpected event: %+v", format)
	}
	want := TracepointField{Declaration: "unsigned long backlog", Offset: 32, Size: 8}
	if got := format.Fields["backlog"]; got != want {
		t.Errorf("backlog = %+v, want %+v", got, want)
	}
	if !format.Fields["progname"].Signed {
		t.Error("dynamic field metadata was not preserved")
	}
}

func TestParseTracepointFormatInvalidInput(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{name: "missing event", input: "ID: 10\n", want: "missing event name"},
		{name: "empty event", input: "name: \n", want: "invalid event name"},
		{name: "duplicate event", input: "name: first\nname: second", want: "line 2"},
		{
			name:  "duplicate field",
			input: "name: event\nfield:u32 a;offset:0;size:4;signed:0;\nfield:u32 a;offset:4;size:4;signed:0;",
			want:  "duplicate field",
		},
		{name: "incomplete field", input: "name: event\nfield:u32 a;offset:0;size:4;", want: "line 2"},
		{name: "bad prefix", input: "name: event\nfield u32 a;offset:0;size:4;signed:0;", want: "line 2"},
		{name: "oversize", input: strings.Repeat("x", maxTracepointFormatSize+1), want: "exceeds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseTracepointFormat(strings.NewReader(tc.input))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if !reflect.DeepEqual(got, TracepointFormat{}) {
				t.Fatalf("returned partial result: %+v", got)
			}
		})
	}
}

func TestParseTracepointFormatReaderError(t *testing.T) {
	t.Parallel()
	want := errors.New("fixture read failure")
	reader := io.MultiReader(strings.NewReader("name: rpc_stats_latency\n"), iotest.ErrReader(want))
	got, err := ParseTracepointFormat(reader)
	if !errors.Is(err, want) || !reflect.DeepEqual(got, TracepointFormat{}) {
		t.Fatalf("got (%+v, %v), want zero result and wrapped reader error", got, err)
	}
}

func TestParseTracepointFormatBoundaries(t *testing.T) {
	t.Parallel()
	input := "name: event\nprint fmt: "
	input += strings.Repeat("x", maxTracepointFormatSize-len(input))
	got, err := ParseTracepointFormat(strings.NewReader(input))
	if err != nil || got.Name != "event" || got.Fields == nil {
		t.Fatalf("exact input limit: got (%+v, %v)", got, err)
	}
	if _, err := ParseTracepointFormat(nil); err == nil {
		t.Error("nil reader accepted")
	}
}

func TestParseTracepointField(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		line string
		key  string
		want TracepointField
	}{
		{
			name: "scalar",
			line: " field: u32 xid; size: 4; signed: 0; offset: 16; ",
			key:  "xid",
			want: TracepointField{Declaration: "u32 xid", Offset: 16, Size: 4},
		},
		{
			name: "dynamic string",
			line: "field:__data_loc char[] progname;offset:24;size:4;signed:1;",
			key:  "progname",
			want: TracepointField{Declaration: "__data_loc char[] progname", Offset: 24, Size: 4, Signed: true},
		},
		{
			name: "fixed array",
			line: "field:char comm[16];offset:8;size:16;signed:1;",
			key:  "comm",
			want: TracepointField{Declaration: "char comm[16]", Offset: 8, Size: 16, Signed: true},
		},
		{
			name: "pointer",
			line: "field:const void *action;offset:16;size:8;signed:0;",
			key:  "action",
			want: TracepointField{Declaration: "const void *action", Offset: 16, Size: 8},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			name, field, err := parseTracepointField(tc.line)
			if err != nil || name != tc.key || field != tc.want {
				t.Fatalf("got (%q, %+v, %v), want (%q, %+v)", name, field, err, tc.key, tc.want)
			}
		})
	}
}

func TestParseTracepointFieldRejectsInvalidAttributes(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, line string }{
		{name: "negative offset", line: "field:u32 a;offset:-1;size:4;signed:0;"},
		{name: "offset too wide", line: "field:u32 a;offset:4294967296;size:4;signed:0;"},
		{name: "overflowing end", line: "field:u32 a;offset:4294967295;size:4;signed:0;"},
		{name: "zero size", line: "field:u32 a;offset:0;size:0;signed:0;"},
		{name: "invalid size", line: "field:u32 a;offset:0;size:no;signed:0;"},
		{name: "invalid signed", line: "field:u32 a;offset:0;size:4;signed:2;"},
		{name: "missing declaration", line: "field:;offset:0;size:4;signed:0;"},
		{name: "missing name", line: "field:u32;offset:0;size:4;signed:0;"},
		{name: "unnamed integer", line: "field:unsigned int;offset:0;size:4;signed:0;"},
		{name: "invalid name", line: "field:u32 1a;offset:0;size:4;signed:0;"},
		{name: "function pointer", line: "field:void (*fn)(int);offset:0;size:8;signed:0;"},
		{name: "duplicate attribute", line: "field:u32 a;offset:0;size:4;size:4;"},
		{name: "unknown attribute", line: "field:u32 a;offset:0;size:4;sign:0;"},
		{name: "bad array suffix", line: "field:char a[16]suffix;offset:0;size:16;signed:0;"},
		{name: "empty array", line: "field:char a[];offset:0;size:16;signed:0;"},
		{name: "bad array count", line: "field:char a[no];offset:0;size:16;signed:0;"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			name, field, err := parseTracepointField(tc.line)
			if err == nil || name != "" || field != (TracepointField{}) {
				t.Fatalf("invalid input returned (%q, %+v, %v)", name, field, err)
			}
		})
	}
	_, field, err := parseTracepointField("field:u8 a;offset:4294967294;size:1;signed:0;")
	if err != nil || uint64(field.Offset)+uint64(field.Size) != math.MaxUint32 {
		t.Fatalf("valid uint32 boundary rejected: %+v, %v", field, err)
	}
}

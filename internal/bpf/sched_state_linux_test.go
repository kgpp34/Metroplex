//go:build linux

package bpf

import "testing"

func TestSchedPreemptionEncoding(t *testing.T) {
	for _, format := range []string{`REC->prev_state & 256 ? "+" : ""`, `REC->prev_state & (((0|1|2|4|8|16|32|64)+1)<<1) ? "+" : ""`, `(REC->prev_state & 0x100) ? "+" : ""`} {
		mask, e := schedPreemptMask(format)
		if e != nil || mask != 256 {
			t.Fatalf("%q: %d %v", format, mask, e)
		}
	}
	for _, format := range []string{"", `REC->prev_state & 3 ? "+" : ""`, `REC->prev_state & f() ? "+" : ""`, `REC->prev_state & (1<<80) ? "+" : ""`} {
		if _, e := schedPreemptMask(format); e == nil {
			t.Fatalf("accepted %q", format)
		}
	}
}

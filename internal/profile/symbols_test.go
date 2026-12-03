package profile

import (
	"encoding/xml"
	"io"
	"os"
	"strings"
	"testing"
)

func TestSeparateProfileUnits(t *testing.T) {
	resolver := &Resolver{Kernel: []Symbol{{Address: 16, Name: "nfs_read"}}}
	result := Result{Samples: []FrameSample{{Kind: 1, Kernel: []uint64{17}, Value: 3}, {Kind: 2, Kernel: []uint64{18}, Value: 1000}, {Kind: 4, Kernel: []uint64{}, Value: 9}}}
	Build(&result, resolver)
	if !strings.Contains(result.Folded["cpu_samples"], "nfs_read 3") || !strings.Contains(result.Folded["blocked_nanoseconds"], "nfs_read 1000") || !strings.Contains(result.Folded["offcpu_unclassified_nanoseconds"], "[stack_unavailable] 9") {
		t.Fatal(result.Folded)
	}
	if result.KnownFrames != 2 {
		t.Fatal(result)
	}
}

func TestFlameSVGAndSave(t *testing.T) {
	svg := FlameSVG("blocked_nanoseconds", "a;<b&c> 20\na;d 10\n")
	decoder := xml.NewDecoder(strings.NewReader(string(svg)))
	for {
		_, e := decoder.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	if !strings.Contains(string(svg), "total 30") || !strings.Contains(string(svg), "&lt;b&amp;c&gt;") {
		t.Fatal(string(svg))
	}
	dir := t.TempDir()
	result := Result{Folded: map[string]string{"cpu_samples": "a 2\n"}}
	if e := Save(result, dir); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"profile.json", "cpu_samples.folded", "cpu_samples.svg"} {
		if _, e := os.Stat(dir + "/" + name); e != nil {
			t.Fatal(e)
		}
	}
	if e := Save(result, dir); e == nil {
		t.Fatal("overwrote existing profile")
	}
}

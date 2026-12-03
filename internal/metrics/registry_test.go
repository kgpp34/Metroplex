package metrics

import (
	"strings"
	"sync"
	"testing"
)

func TestHistogramAndEscaping(t *testing.T) {
	r := New(10)
	r.Observe("duration_seconds", Labels{"op": "read\n\"\\"}, .3, []float64{.1, 1})
	r.Observe("duration_seconds", Labels{"op": "read\n\"\\"}, 2, []float64{.1, 1})
	text := string(r.Text())
	for _, s := range []string{`# TYPE duration_seconds histogram`, `le="0.1"`, `le="+Inf"`, `op="read\n\"\\"`, `duration_seconds_count`} {
		if !strings.Contains(text, s) {
			t.Fatalf("missing %q in %s", s, text)
		}
	}
	if !strings.Contains(text, "} 2\n") {
		t.Fatal(text)
	}
}
func TestRegistryBoundAndConcurrency(t *testing.T) {
	r := New(2)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				r.Add("requests_total", nil, 1)
				r.Text()
			}
		}()
	}
	wg.Wait()
	r.Set("state", "gauge", nil, 1)
	r.Set("other", "gauge", nil, 2)
	s := string(r.Text())
	if !strings.Contains(s, "requests_total 800\n") || !strings.Contains(s, "series_dropped_total 1\n") {
		t.Fatal(s)
	}
	r.RemovePrefix("state")
	r.Set("other", "gauge", nil, 2)
	if !strings.Contains(string(r.Text()), "other 2\n") {
		t.Fatal("did not release series capacity")
	}
}
func TestExternalHistogram(t *testing.T) {
	r := New(10)
	r.Histogram("latency", nil, []float64{1, 3}, []uint64{2, 3, 4}, 15)
	s := string(r.Text())
	for _, line := range []string{`latency_bucket{le="1"} 2`, `latency_bucket{le="3"} 5`, `latency_bucket{le="+Inf"} 9`, `latency_count 9`, `latency_sum 15`} {
		if !strings.Contains(s, line) {
			t.Fatal(s)
		}
	}
}

func TestHistogramCapacityCountsPrometheusSeries(t *testing.T) {
	r := New(5)
	r.Observe("duration", nil, 1, []float64{1, 2}) // 3 buckets, sum, count.
	r.Set("extra", "gauge", nil, 1)
	if strings.Contains(string(r.Text()), "extra ") {
		t.Fatal(string(r.Text()))
	}
	r.RemovePrefix("duration")
	r.Set("extra", "gauge", nil, 1)
	if !strings.Contains(string(r.Text()), "extra 1") {
		t.Fatal(string(r.Text()))
	}
	tooSmall := New(4)
	tooSmall.Observe("duration", nil, 1, []float64{1, 2})
	if strings.Contains(string(tooSmall.Text()), "duration_") {
		t.Fatal("partial histogram exported")
	}
}

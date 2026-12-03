// Package metrics implements bounded Prometheus metric storage and text exposition.
package metrics

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Labels maps Prometheus label names to their string values.
type Labels map[string]string

// Entry stores one gauge, counter, or histogram metric series.
type Entry struct {
	Name    string
	Type    string
	Labels  Labels
	Value   float64
	Bounds  []float64
	Buckets []uint64
	Count   uint64
	Sum     float64
	cost    int
}

// Registry maintains a concurrency-safe set of metrics capped by total
// Prometheus time series (counting each histogram bucket, sum, and count).
type Registry struct {
	mu      sync.RWMutex
	entries map[string]*Entry
	limit   int
	series  int
	dropped uint64
}

var metricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)

// New returns a Registry allowing at most limit Prometheus time series.
// Non-positive limits default to 50000.
func New(limit int) *Registry {
	if limit < 1 {
		limit = 50000
	}
	return &Registry{entries: map[string]*Entry{}, limit: limit}
}

func labelKey(labels Labels) string {
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(strconv.Quote(key))
		b.WriteByte('=')
		b.WriteString(strconv.Quote(labels[key]))
		b.WriteByte(',')
	}
	return b.String()
}

func (r *Registry) entry(name, kind string, labels Labels) *Entry {
	if !metricName.MatchString(name) {
		r.dropped++
		return nil
	}
	for key := range labels {
		if !metricName.MatchString(key) {
			r.dropped++
			return nil
		}
	}
	key := name + "\x00" + labelKey(labels)
	if e := r.entries[key]; e != nil {
		if e.Type != kind {
			r.dropped++
			return nil
		}
		return e
	}
	if r.series >= r.limit {
		r.dropped++
		return nil
	}
	cloned := make(Labels, len(labels))
	for k, v := range labels {
		cloned[k] = v
	}
	e := &Entry{Name: name, Type: kind, Labels: cloned, cost: 1}
	r.entries[key] = e
	r.series++
	return e
}

// histogramEntry reserves series capacity for all histogram buckets (including +Inf),
// plus _sum and _count.
func (r *Registry) histogramEntry(name string, labels Labels, bounds []float64) *Entry {
	e := r.entry(name, "histogram", labels)
	if e == nil {
		return nil
	}
	cost := len(bounds) + 3
	if r.series+cost-e.cost > r.limit {
		r.dropped++
		if e.Bounds == nil {
			delete(r.entries, name+"\x00"+labelKey(labels))
			r.series -= e.cost
		}
		return nil
	}
	r.series += cost - e.cost
	e.cost = cost
	return e
}

// Set assigns value to a gauge or cumulative counter series. NaN and Inf are ignored.
func (r *Registry) Set(name, kind string, labels Labels, value float64) {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.entry(name, kind, labels); e != nil {
		e.Value = value
	}
}

// Add increments a counter series by a non-negative finite delta.
func (r *Registry) Add(name string, labels Labels, value float64) {
	if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.entry(name, "counter", labels); e != nil {
		e.Value += value
	}
}

// Observe records a single non-negative sample in a histogram defined by bounds.
func (r *Registry) Observe(name string, labels Labels, value float64, bounds []float64) {
	if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.histogramEntry(name, labels, bounds)
	if e == nil {
		return
	}
	if e.Bounds == nil {
		e.Bounds = append([]float64{}, bounds...)
		e.Buckets = make([]uint64, len(bounds)+1)
	}
	index := sort.SearchFloat64s(e.Bounds, value)
	e.Buckets[index]++
	e.Count++
	e.Sum += value
}

// Histogram replaces a cumulative-source histogram whose buckets are non-cumulative.
func (r *Registry) Histogram(name string, labels Labels, bounds []float64, buckets []uint64, sum float64) {
	if len(buckets) != len(bounds)+1 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.histogramEntry(name, labels, bounds)
	if e == nil {
		return
	}
	e.Bounds = append([]float64{}, bounds...)
	e.Buckets = append([]uint64{}, buckets...)
	e.Sum = sum
	e.Count = 0
	for _, n := range buckets {
		e.Count += n
	}
}

// RemovePrefix removes all series whose metric name begins with prefix and
// releases their series budget. Used when a fresh filesystem inventory replaces
// the previous snapshot.
func (r *Registry) RemovePrefix(prefix string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, e := range r.entries {
		if strings.HasPrefix(e.Name, prefix) {
			r.series -= e.cost
			delete(r.entries, k)
		}
	}
}

func labelsText(labels Labels, extra string, value string) string {
	keys := make([]string, 0, len(labels)+1)
	for k := range labels {
		keys = append(keys, k)
	}
	if extra != "" {
		keys = append(keys, extra)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		v := labels[k]
		if k == extra {
			v = value
		}
		b.WriteString(k)
		b.WriteString("=\"")
		v = strings.ReplaceAll(v, "\\", "\\\\")
		v = strings.ReplaceAll(v, "\n", "\\n")
		v = strings.ReplaceAll(v, "\"", "\\\"")
		b.WriteString(v)
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// Text renders all registered metrics in deterministic Prometheus 0.0.4 text format.
func (r *Registry) Text() []byte {
	r.mu.RLock()
	defer r.mu.RUnlock()

	keys := make([]string, 0, len(r.entries))
	for key := range r.entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	var out bytes.Buffer
	last := ""
	for _, key := range keys {
		e := r.entries[key]
		if last != e.Name {
			fmt.Fprintf(&out, "# TYPE %s %s\n", e.Name, e.Type)
			last = e.Name
		}
		if e.Type != "histogram" {
			fmt.Fprintf(&out, "%s%s %s\n", e.Name, labelsText(e.Labels, "", ""), strconv.FormatFloat(e.Value, 'g', -1, 64))
			continue
		}
		var total uint64
		for i, n := range e.Buckets {
			total += n
			bound := "+Inf"
			if i < len(e.Bounds) {
				bound = strconv.FormatFloat(e.Bounds[i], 'g', -1, 64)
			}
			fmt.Fprintf(&out, "%s_bucket%s %d\n", e.Name, labelsText(e.Labels, "le", bound), total)
		}
		fmt.Fprintf(
			&out,
			"%s_sum%s %s\n%s_count%s %d\n",
			e.Name, labelsText(e.Labels, "", ""), strconv.FormatFloat(e.Sum, 'g', -1, 64),
			e.Name, labelsText(e.Labels, "", ""), e.Count,
		)
	}
	fmt.Fprintf(&out, "# TYPE metroplex_metric_series_dropped_total counter\nmetroplex_metric_series_dropped_total %d\n", r.dropped)
	return out.Bytes()
}

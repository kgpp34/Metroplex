//go:build linux

package agent

import (
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReadinessAuthAndBoundedEvents(t *testing.T) {
	a, err := New(Config{Node: "test", EventLimit: 2, Required: []string{"mounts"}}, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	handler := a.handler()
	r := httptest.NewRequest("GET", "http://example/readyz", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
	a.status("mounts", nil)
	if !a.Ready() {
		t.Fatal("not ready after fresh success")
	}
	a.mu.Lock()
	c := a.state.Components["mounts"]
	c.LastSuccess = time.Now().Add(-time.Hour)
	a.state.Components["mounts"] = c
	a.mu.Unlock()
	if a.Ready() {
		t.Fatal("stale collector reported ready")
	}
	r = httptest.NewRequest("GET", "http://example/api/v1/status", nil)
	r.RemoteAddr = "192.0.2.2:5000"
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	for i := 0; i < 4; i++ {
		a.addEvent("test", map[string]int{"i": i}, 0, "", "")
	}
	s := a.Snapshot()
	if len(s.Events) != 2 || !strings.Contains(string(s.Events[0].Data), "2") {
		t.Fatal(s.Events)
	}
}

func TestKubernetesReadinessUsesItsPollingCadence(t *testing.T) {
	a, e := New(Config{Required: []string{"kubernetes"}}, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if e != nil {
		t.Fatal(e)
	}
	a.status("kubernetes", nil)
	c := a.state.Components["kubernetes"]
	c.LastSuccess = time.Now().Add(-25 * time.Second)
	a.state.Components["kubernetes"] = c
	if !a.Ready() {
		t.Fatal("healthy 30s-poll source became stale before next poll")
	}
}

func TestDiagnosticTokenAndHTTPErrorMetrics(t *testing.T) {
	dir := t.TempDir()
	token := dir + "/token"
	if e := os.WriteFile(token, []byte("secret\n"), 0600); e != nil {
		t.Fatal(e)
	}
	a, e := New(Config{TokenFile: token}, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if e != nil {
		t.Fatal(e)
	}
	for _, header := range []string{"", "secret", "Bearer wrong", "Bearer secret"} {
		request := httptest.NewRequest("GET", "http://example/api/v1/status", nil)
		request.Header.Set("Authorization", header)
		response := httptest.NewRecorder()
		a.handler().ServeHTTP(response, request)
		want := 403
		if header == "Bearer secret" {
			want = 200
		}
		if response.Code != want {
			t.Errorf("%q: %d", header, response.Code)
		}
	}
	if !strings.Contains(string(a.registry.Text()), `status="403"} 3`) {
		t.Fatal(string(a.registry.Text()))
	}
}

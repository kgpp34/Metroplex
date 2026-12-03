//go:build linux

package agent

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"metroplex.local/metroplex/internal/metrics"
)

// authorized checks diagnostic request access: bearer token when configured,
// otherwise loopback clients only.
func (a *Agent) authorized(r *http.Request) bool {
	if a.cfg.TokenFile != "" {
		data, err := os.ReadFile(a.cfg.TokenFile)
		if err != nil {
			return false
		}
		expected := strings.TrimSpace(string(data))
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			return false
		}
		got := strings.TrimPrefix(header, "Bearer ")
		return expected != "" && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// handler builds the HTTP mux for monitoring (/metrics, /healthz, /readyz)
// and authenticated diagnostic endpoints (/api/v1/*).
func (a *Agent) handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		body := a.registry.Text()
		a.mu.RLock()
		names := make([]string, 0, len(a.externalText))
		for name := range a.externalText {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			body = append(body, a.externalText[name]...)
		}
		a.mu.RUnlock()
		_, _ = w.Write(body)
	})

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !a.Ready() {
			http.Error(w, "required collectors unavailable or stale", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ready\n"))
	})

	mux.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !a.authorized(r) {
			http.Error(w, "diagnostic authorization required", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.Snapshot())
	})

	mux.HandleFunc("/api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !a.authorized(r) {
			http.Error(w, "diagnostic authorization required", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.Snapshot().Events)
	})

	mux.HandleFunc("/api/v1/profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
			return
		}
		if !a.cfg.EnableProfileAPI {
			http.Error(w, "profile API disabled", http.StatusNotFound)
			return
		}
		if !a.authorized(r) {
			http.Error(w, "diagnostic authorization required", http.StatusForbidden)
			return
		}
		pid, err := strconv.Atoi(r.URL.Query().Get("pid"))
		if err != nil || pid < 1 {
			http.Error(w, "positive host pid required", http.StatusBadRequest)
			return
		}
		seconds := 10
		if v := r.URL.Query().Get("seconds"); v != "" {
			seconds, err = strconv.Atoi(v)
			if err != nil || seconds < 1 || seconds > 60 {
				http.Error(w, "seconds must be 1..60", http.StatusBadRequest)
				return
			}
		}
		mode := r.URL.Query().Get("mode")
		if mode == "" {
			mode = "offcpu"
		}
		if mode != "cpu" && mode != "offcpu" {
			http.Error(w, "mode must be cpu or offcpu", http.StatusBadRequest)
			return
		}

		// Allow at most one concurrent profile per agent to bound kernel overhead.
		a.profileMu.Lock()
		if a.profiling {
			a.profileMu.Unlock()
			http.Error(w, "profile already running", http.StatusConflict)
			return
		}
		a.profiling = true
		a.profileMu.Unlock()
		defer func() {
			a.profileMu.Lock()
			a.profiling = false
			a.profileMu.Unlock()
		}()

		result, err := CaptureProfile(
			r.Context(),
			a.cfg.BPFDir,
			a.cfg.ProcRoot,
			a.cfg.TraceFSRoot,
			pid,
			mode,
			time.Duration(seconds)*time.Second,
			49,
			r.URL.Query().Get("user_stacks") == "1",
			r.URL.Query().Get("nfs_only") != "0",
		)
		if err != nil {
			http.Error(w, "profile failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		route := r.URL.Path
		switch route {
		case "/metrics", "/healthz", "/readyz", "/api/v1/status", "/api/v1/events", "/api/v1/profile":
		default:
			route = "other"
		}
		defer func() {
			a.registry.Observe(
				"metroplex_http_request_duration_seconds",
				metrics.Labels{"route": route},
				time.Since(start).Seconds(),
				durationBounds,
			)
		}()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		recorder := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		mux.ServeHTTP(recorder, r)
		a.registry.Add(
			"metroplex_http_requests_total",
			metrics.Labels{"route": route, "status": strconv.Itoa(recorder.status)},
			1,
		)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.status = status
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *statusWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (a *Agent) httpServer(ctx context.Context) (*http.Server, net.Listener, error) {
	listener, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("listen: %w", err)
	}
	server := &http.Server{
		Handler:           a.handler(),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      70 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	a.log.Info("agent listening", "address", listener.Addr().String(), "rpc_raw_unit", a.cfg.RPCUnit)
	return server, listener, nil
}

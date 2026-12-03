// Package storage imports explicit kubelet and CSI operation timing sources.
// Imported metrics retain their source prefixes and are never renamed as kernel
// NFS latency.
package storage

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

var supportedTimingMetrics = []string{
	"storage_operation_duration_seconds",
	"volume_operation_total_seconds",
	"storage_operation_status_count",
	"csi_operations_seconds",
	"csi_plugin_operations_seconds",
	"csi_sidecar_operations_seconds",
	"csi_sidecar_operation_duration_seconds",
}

// Scraper fetches and filters Prometheus text metrics from a kubelet or CSI endpoint.
type Scraper struct {
	URL       string
	TokenFile string
	Kind      string
	Client    *http.Client
}

// New validates endpoint and TLS/auth configuration and returns a Scraper.
func New(endpoint, kind, caFile, tokenFile string, insecure bool) (*Scraper, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" {
		return nil, fmt.Errorf("invalid metrics endpoint")
	}
	if kind != "kubelet" && kind != "csi" {
		return nil, fmt.Errorf("unknown timing source")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure}
	if caFile != "" {
		data, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("invalid metrics CA")
		}
	}
	return &Scraper{
		URL:       endpoint,
		Kind:      kind,
		TokenFile: tokenFile,
		Client: &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				Proxy:                 nil,
				TLSClientConfig:       cfg,
				MaxIdleConnsPerHost:   2,
				ResponseHeaderTimeout: 3 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Read scrapes the configured metrics endpoint (capped at 4 MiB) and returns
// only allow-listed timing metrics prefixed with metroplex_<kind>_.
func (s *Scraper) Read(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, err
	}
	if s.TokenFile != "" {
		data, err := os.ReadFile(s.TokenFile)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(data)))
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s metrics returned HTTP %d", s.Kind, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 4<<20 {
		return nil, fmt.Errorf("timing metrics exceed 4 MiB")
	}
	return Filter(data, s.Kind)
}

// Filter retains supported kubelet/CSI timing metrics from raw Prometheus text
// and prefixes each metric name with metroplex_<kind>_.
func Filter(data []byte, kind string) ([]byte, error) {
	prefix := "metroplex_" + kind + "_"
	var out strings.Builder
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), 256<<10)
	samples := 0

	for scanner.Scan() {
		line := scanner.Text()
		name := line
		metadata := ""
		switch {
		case strings.HasPrefix(line, "# HELP "):
			name = strings.TrimPrefix(line, "# HELP ")
			metadata = "# HELP "
		case strings.HasPrefix(line, "# TYPE "):
			name = strings.TrimPrefix(line, "# TYPE ")
			metadata = "# TYPE "
		case strings.HasPrefix(line, "#"):
			continue
		}
		end := strings.IndexAny(name, "{ \t")
		if end < 0 {
			continue
		}
		metric := name[:end]
		matched := false
		for _, base := range supportedTimingMetrics {
			if metric == base || metric == base+"_bucket" || metric == base+"_sum" || metric == base+"_count" {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		out.WriteString(metadata)
		out.WriteString(prefix)
		out.WriteString(name)
		out.WriteByte('\n')
		if metadata == "" {
			samples++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if samples == 0 {
		return nil, fmt.Errorf("no supported %s operation timing metrics exposed", kind)
	}
	return []byte(out.String()), nil
}

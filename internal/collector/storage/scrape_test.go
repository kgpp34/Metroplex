package storage

import (
	"strings"
	"testing"
)

func TestTimingFilter(t *testing.T) {
	input := []byte("# TYPE storage_operation_duration_seconds histogram\nstorage_operation_duration_seconds_bucket{operation_name=\"volume_mount\",le=\"1\"} 4\nother_metric 9\n# TYPE csi_plugin_operations_seconds histogram\ncsi_plugin_operations_seconds_count{method_name=\"/csi.v1.Node/NodePublishVolume\"} 2\n")
	out, err := Filter(input, "kubelet")
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "other_metric") || !strings.Contains(s, "metroplex_kubelet_storage_operation_duration_seconds_bucket") {
		t.Fatal(s)
	}
}
func TestNoSilentEmptyTiming(t *testing.T) {
	if _, err := Filter([]byte("other_metric 1\n"), "csi"); err == nil {
		t.Fatal("empty coverage treated as valid timing")
	}
	if _, err := New("https://user:password@example.com/metrics", "csi", "", "", false); err == nil {
		t.Fatal("accepted credentials in URL")
	}
}

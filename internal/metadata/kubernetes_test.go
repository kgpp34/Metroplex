package metadata

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestNodePodVolumeAssociation(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("test-token"), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Error("missing authorization")
		}
		switch r.URL.Path {
		case "/api/v1/pods":
			if r.URL.Query().Get("fieldSelector") != "spec.nodeName=node-a" {
				t.Error("missing node filter")
			}
			w.Write([]byte(`{"items":[{"metadata":{"uid":"pod-a","namespace":"apps","name":"reader","ownerReferences":[{"kind":"ReplicaSet","name":"reader-rs","controller":true}]},"spec":{"nodeName":"node-a","volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"claim-a"}}]},"status":{"containerStatuses":[{"containerID":"containerd://abc"}]}},{"metadata":{"uid":"other"},"spec":{"nodeName":"node-b"}}]}`))
		case "/api/v1/namespaces/apps/persistentvolumeclaims/claim-a":
			w.Write([]byte(`{"spec":{"volumeName":"pv-a"}}`))
		case "/api/v1/persistentvolumes/pv-a":
			w.Write([]byte(`{"spec":{"nfs":{"server":"nas.example","path":"/share"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := &Kubernetes{BaseURL: server.URL, TokenFile: token, Node: "node-a", HTTP: server.Client()}
	out, err := client.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Pods) != 1 || out.Incomplete || out.Pods["pod-a"].Volumes[0].PV != "pv-a" || out.Pods["pod-a"].Volumes[0].Server != "nas.example" {
		t.Fatalf("%+v", out)
	}
}

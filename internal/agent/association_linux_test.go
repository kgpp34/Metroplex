//go:build linux

package agent

import (
	"testing"

	"metroplex.local/metroplex/internal/collector/nfs"
	"metroplex.local/metroplex/internal/metadata"
)

func TestVolumeAssociationKeepsSharedCandidates(t *testing.T) {
	filesystems := []nfs.Filesystem{{Source: "nas:/export", PodUIDs: []string{"one"}}}
	inventory := metadata.Inventory{Pods: map[string]metadata.Pod{
		"one":   {UID: "one", Namespace: "a", Volumes: []metadata.Volume{{Name: "data", Server: "nas", Export: "/export", Claim: "claim", PV: "pv"}}},
		"two":   {UID: "two", Namespace: "b", Volumes: []metadata.Volume{{Name: "shared", Server: "nas", Export: "/export"}}},
		"other": {UID: "other", Volumes: []metadata.Volume{{Name: "unrelated", Server: "nas", Export: "/different"}}},
	}}
	associateVolumes(filesystems, inventory)
	got := filesystems[0].Workloads
	if len(got) != 2 || got[0].PodUID != "one" || got[0].PVC != "claim" || got[0].PV != "pv" || got[1].Association != "equal_nfs_source_on_node" {
		t.Fatal(got)
	}
}

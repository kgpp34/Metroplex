//go:build linux

package agent

import (
	"slices"
	"sort"
	"strings"

	"metroplex.local/metroplex/internal/collector/nfs"
	"metroplex.local/metroplex/internal/metadata"
)

// associateVolumes links discovered NFS filesystems to candidate Kubernetes
// Pods on the same node. Shared mounts and matching server/export pairs do not
// prove that a specific Pod issued a particular asynchronous RPC.
func associateVolumes(filesystems []nfs.Filesystem, inventory metadata.Inventory) {
	for i := range filesystems {
		fs := &filesystems[i]
		server, export := nfs.SplitNFSSource(fs.Source)
		for _, pod := range inventory.Pods {
			namespaceMatch := slices.Contains(fs.PodUIDs, pod.UID)
			for _, volume := range pod.Volumes {
				sourceMatch := volume.Server == server && volume.Export == export && server != "unknown"
				if !sourceMatch {
					continue
				}
				association := "equal_nfs_source_on_node"
				if namespaceMatch {
					association = "equal_nfs_source_and_observed_mount_namespace_or_target_path"
				}
				fs.Workloads = append(fs.Workloads, nfs.VolumeReference{
					PodUID:      pod.UID,
					Namespace:   pod.Namespace,
					PodName:     pod.Name,
					VolumeName:  volume.Name,
					PVC:         volume.Claim,
					PV:          volume.PV,
					Driver:      volume.Driver,
					Association: association,
				})
			}
		}
		sort.Slice(fs.Workloads, func(i, j int) bool {
			a, b := fs.Workloads[i], fs.Workloads[j]
			return strings.Compare(a.PodUID+"/"+a.VolumeName, b.PodUID+"/"+b.VolumeName) < 0
		})
	}
}

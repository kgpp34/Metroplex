// Package metadata reads node-scoped Kubernetes Pod, PVC, and PV metadata using
// standard in-cluster service account credentials without extra SDK dependencies.
package metadata

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Pod describes a Pod scheduled on the local node and its declared volumes.
type Pod struct {
	UID        string   `json:"uid"`
	Namespace  string   `json:"namespace"`
	Name       string   `json:"name"`
	Node       string   `json:"node"`
	OwnerKind  string   `json:"owner_kind"`
	OwnerName  string   `json:"owner_name"`
	Containers []string `json:"containers"`
	Volumes    []Volume `json:"volumes"`
}

// Volume captures NFS or PVC/PV/CSI references attached to a Pod.
type Volume struct {
	Name   string `json:"name"`
	Claim  string `json:"claim,omitempty"`
	PV     string `json:"pv,omitempty"`
	Driver string `json:"driver,omitempty"`
	Server string `json:"server,omitempty"`
	Export string `json:"export,omitempty"`
}

// Inventory is one bounded snapshot of Pods scheduled on the current node.
type Inventory struct {
	Pods       map[string]Pod `json:"pods"`
	ObservedAt time.Time      `json:"observed_at"`
	Incomplete bool           `json:"incomplete"`
	Errors     []string       `json:"errors"`
}

// Kubernetes queries the Kubernetes API server for node-local workload metadata.
type Kubernetes struct {
	BaseURL   string
	TokenFile string
	Node      string
	HTTP      *http.Client
}

// InCluster constructs a Kubernetes metadata client from in-cluster environment
// variables and the mounted service account CA and bearer token.
func InCluster(node string) (*Kubernetes, error) {
	if node == "" {
		return nil, fmt.Errorf("kubernetes metadata requires a node name")
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if host == "" {
		return nil, fmt.Errorf("not running in Kubernetes")
	}
	if port == "" {
		port = "443"
	}
	base := "/var/run/secrets/kubernetes.io/serviceaccount/"
	data, err := os.ReadFile(base + "ca.crt")
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("invalid Kubernetes CA")
	}
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		Proxy:                 nil,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	return &Kubernetes{
		BaseURL:   "https://" + net.JoinHostPort(host, port),
		TokenFile: base + "token",
		Node:      node,
		HTTP: &http.Client{
			Timeout:   8 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (k *Kubernetes) get(ctx context.Context, path string, out any) error {
	token, err := os.ReadFile(k.TokenFile)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(k.BaseURL, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := k.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Kubernetes %s returned %d", strings.Split(path, "?")[0], resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (8<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 8<<20 {
		return fmt.Errorf("Kubernetes response exceeds limit")
	}
	return json.Unmarshal(data, out)
}

// Poll lists Pods scheduled on k.Node and resolves any referenced PVCs and PVs
// with per-poll caching. Partial resolution failures set Incomplete without
// discarding successfully fetched Pods.
func (k *Kubernetes) Poll(ctx context.Context) (Inventory, error) {
	if k.Node == "" {
		return Inventory{}, fmt.Errorf("kubernetes metadata requires a node name")
	}
	out := Inventory{Pods: map[string]Pod{}, ObservedAt: time.Now(), Errors: []string{}}
	next := ""
	for page := 0; page < 20; page++ {
		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []struct {
				Metadata struct {
					UID, Namespace, Name string
					OwnerReferences      []struct {
						Kind, Name string
						Controller bool
					}
				}
				Spec struct {
					NodeName string
					Volumes  []struct {
						Name                  string
						NFS                   *struct{ Server, Path string }
						PersistentVolumeClaim *struct{ ClaimName string }
					}
				}
				Status struct {
					ContainerStatuses []struct{ ContainerID string }
				}
			}
		}
		query := url.Values{"fieldSelector": {"spec.nodeName=" + k.Node}, "limit": {"500"}}
		if next != "" {
			query.Set("continue", next)
		}
		if err := k.get(ctx, "/api/v1/pods?"+query.Encode(), &list); err != nil {
			return out, err
		}
		for _, item := range list.Items {
			if item.Spec.NodeName != k.Node {
				continue
			}
			p := Pod{
				UID:        item.Metadata.UID,
				Namespace:  item.Metadata.Namespace,
				Name:       item.Metadata.Name,
				Node:       item.Spec.NodeName,
				Containers: []string{},
				Volumes:    []Volume{},
			}
			for _, owner := range item.Metadata.OwnerReferences {
				if owner.Controller {
					p.OwnerKind = owner.Kind
					p.OwnerName = owner.Name
					break
				}
			}
			for _, c := range item.Status.ContainerStatuses {
				if c.ContainerID != "" {
					p.Containers = append(p.Containers, c.ContainerID)
				}
			}
			for _, v := range item.Spec.Volumes {
				volume := Volume{Name: v.Name}
				if v.NFS != nil {
					volume.Server = v.NFS.Server
					volume.Export = v.NFS.Path
				}
				if v.PersistentVolumeClaim != nil {
					volume.Claim = v.PersistentVolumeClaim.ClaimName
				}
				p.Volumes = append(p.Volumes, volume)
			}
			out.Pods[p.UID] = p
		}
		next = list.Metadata.Continue
		if next == "" {
			break
		}
		if page == 19 {
			out.Incomplete = true
		}
	}

	// Resolve only claims referenced by this node and cache repeated lookups within the poll.
	claims := map[string]Volume{}
	pvCache := map[string]Volume{}
	for uid, p := range out.Pods {
		for i, v := range p.Volumes {
			if v.Claim == "" {
				continue
			}
			key := p.Namespace + "/" + v.Claim
			resolved, ok := claims[key]
			if !ok {
				var claim struct {
					Spec struct{ VolumeName string }
				}
				path := "/api/v1/namespaces/" + url.PathEscape(p.Namespace) + "/persistentvolumeclaims/" + url.PathEscape(v.Claim)
				if err := k.get(ctx, path, &claim); err != nil {
					out.Incomplete = true
					out.Errors = append(out.Errors, err.Error())
					continue
				}
				resolved = Volume{PV: claim.Spec.VolumeName}
				claims[key] = resolved
			}
			v.PV = resolved.PV
			if v.PV != "" {
				pv, ok := pvCache[v.PV]
				if !ok {
					var obj struct {
						Spec struct {
							NFS *struct{ Server, Path string }
							CSI *struct{ Driver string }
						}
					}
					if err := k.get(ctx, "/api/v1/persistentvolumes/"+url.PathEscape(v.PV), &obj); err != nil {
						out.Incomplete = true
						out.Errors = append(out.Errors, err.Error())
					} else {
						if obj.Spec.NFS != nil {
							pv.Server = obj.Spec.NFS.Server
							pv.Export = obj.Spec.NFS.Path
						}
						if obj.Spec.CSI != nil {
							pv.Driver = obj.Spec.CSI.Driver
						}
						pvCache[v.PV] = pv
					}
				}
				v.Server, v.Export, v.Driver = pv.Server, pv.Export, pv.Driver
			}
			p.Volumes[i] = v
		}
		out.Pods[uid] = p
	}
	return out, nil
}

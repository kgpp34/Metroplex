#!/usr/bin/env bash
# Dedicated, privileged local lab. Never targets an existing Kubernetes node.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
image=${METROPLEX_LAB_IMAGE:-debian:bookworm-slim}
name=metroplex-integration-$$
out="$root/artifacts"
mkdir -p "$out/full-lab" "$out/metrics-lab" "$out/tmp"
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
case "$arch" in amd64|arm64) ;; *) echo "unsupported image architecture: $arch" >&2; exit 1;; esac
cleanup() {
    status=$?
    trap - EXIT INT TERM
    # Always resume the server before attempting to unmount. Keep the container
    # alive if cleanup fails so an NFS mount never loses its server implicitly.
    docker exec "$name" sh -c 'if [ -f /var/run/ganesha/ganesha.pid ]; then kill -CONT "$(cat /var/run/ganesha/ganesha.pid)" 2>/dev/null || true; fi' || true
    if docker exec "$name" sh -c '
        set -eu
        for p in /mnt/metroplex-mount-test /mnt/metroplex-v4 /mnt/metroplex-v3; do
            if mountpoint -q "$p"; then umount "$p"; fi
        done'; then
        docker rm -f "$name" >/dev/null
    else
        echo "NFS cleanup failed; kept $name with server alive. Unmount before removing." >&2
        exit 1
    fi
    exit "$status"
}
docker run -d --name "$name" --pid host --privileged --pull never \
    --mount "type=bind,source=$root,target=/workspace,readonly" \
    --mount "type=bind,source=$out,target=/out" \
    --workdir /workspace "$image" sleep 14400 >/dev/null
trap cleanup EXIT INT TERM
docker exec "$name" sh -c '
    set -eu
    if ! command -v ganesha.nfsd >/dev/null || ! command -v bpftool >/dev/null; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y clang gcc netbase nfs-ganesha nfs-ganesha-mem nfs-common rpcbind bpftool
    fi
    rm -f /var/run/ganesha/ganesha.pid
    mkdir -p /var/run/ganesha /mnt/metroplex-v3 /mnt/metroplex-v4
    mount -t tracefs tracefs /sys/kernel/tracing
    rpcbind
    bash scripts/build-bpf.sh /out/bpf
    printf "#include <unistd.h>\nint main(void){sleep(2);return 3;}\n" | gcc -x c -o /out/full-lab/mount.nfs -
'
cat > "$out/full-lab/ganesha.conf" <<'EOF'
NFS_CORE_PARAM { Protocols=3,4; Bind_addr=127.0.0.1; NFS_Port=2049; MNT_Port=20048; }
EXPORT { Export_Id=1234; Path=/metroplex; Pseudo=/metroplex; Access_Type=RW; Squash=No_Root_Squash; SecType=sys; FSAL { Name=MEM; } }
MEM { Inode_Size=1048576; }
NFSv4 { Graceless=true; }
EOF
docker exec -d "$name" ganesha.nfsd -F -f /out/full-lab/ganesha.conf -L /out/full-lab/ganesha.log
docker exec "$name" sh -c '
    set -eu
    for i in 1 2 3 4 5; do if rpcinfo -t 127.0.0.1 100003 3; then break; fi; sleep 1; done
    mount -t nfs -o vers=3,proto=tcp,mountproto=udp,port=2049,mountport=20048,nolock,soft,timeo=10,retrans=1 127.0.0.1:/metroplex /mnt/metroplex-v3
    mount -t nfs -o vers=4.1,proto=tcp,port=2049,soft,timeo=10,retrans=1 127.0.0.1:/metroplex /mnt/metroplex-v4
'
cd "$root"
for package in $(CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go list ./...); do
    short=${package##*/}
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$out/full-lab/$short.test" "$package"
    if [ -f "$out/full-lab/$short.test" ]; then
        docker exec -w "/workspace/${package#metroplex.local/metroplex/}" -e TMPDIR=/out/tmp "$name" "/out/full-lab/$short.test" -test.v -test.timeout=60s
    fi
done
for package in bpf agent; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -tags=integration -c -o "$out/full-lab/$package-integration.test" "./internal/$package"
    docker exec -w "/workspace/internal/$package" -e TMPDIR=/out/tmp -e METROPLEX_BPF_DIR=/out/bpf -e METROPLEX_METRICS_OBJECT=/out/bpf/rpc_metrics.bpf.o \
        "$name" "/out/full-lab/$package-integration.test" -test.v -test.timeout=120s
done
docker exec "$name" sh -c 'for file in /workspace/artifacts/kernels/x86_64/*/*/vmlinux.btf; do if [ -f "$file" ]; then METROPLEX_TARGET_BTF="$file" TMPDIR=/out/tmp /out/full-lab/bpf.test -test.v -test.run TestSuppliedTargetBTFFields; fi; done'
echo "Integration passed; artifacts: $out/full-lab"

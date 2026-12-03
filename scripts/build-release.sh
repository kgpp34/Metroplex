#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
out=${1:-"$root/artifacts/release"}
objects=${METROPLEX_BPF_DIR:-"$root/artifacts/bpf"}
version=${METROPLEX_VERSION:-dev}
commit=$(git -C "$root" rev-parse --short HEAD)
if [ -n "$(git -C "$root" status --porcelain --untracked-files=normal)" ]; then commit="$commit-dirty"; fi
mkdir -p "$out"
for arch in amd64 arm64; do
    target="$out/linux-$arch"
    rm -rf "$target"
    mkdir -p "$target/bpf"
    (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
        -ldflags "-s -w -X main.version=$version -X main.commit=$commit" -o "$target/metroplex" ./cmd/metroplex)
    cp "$objects"/*.bpf.o "$target/bpf/"
    cp "$root/README.md" "$target/README.md"
    cp -R "$root/deploy" "$target/deploy"
    (cd "$out" && COPYFILE_DISABLE=1 tar -czf "metroplex-linux-$arch.tar.gz" "linux-$arch")
done

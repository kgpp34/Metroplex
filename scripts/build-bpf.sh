#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
out=${1:-"$root/artifacts/bpf"}
compiler=${CLANG:-clang}
mkdir -p "$out"
for source in "$root"/internal/bpf/c/nfs/*.bpf.c "$root"/internal/bpf/c/profile.bpf.c; do
    name=$(basename "$source" .c)
    "$compiler" -O2 -g -Wall -Werror -target bpfel -mcpu=v1 -c "$source" -o "$out/$name.o"
done
"$compiler" -O2 -g -Wall -Werror -target bpfel -mcpu=v1 -DMP_MODERN_USER_READ \
    -c "$root/internal/bpf/c/nfs/mount_attempt.bpf.c" -o "$out/mount_attempt_user.bpf.o"

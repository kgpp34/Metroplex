#!/usr/bin/env bash
# Offline checks only; does not load BPF or alter the Docker VM kernel.
set -eu

project_root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
# Image must already exist locally. Override with a compatible image ID/tag.
validation_image=${METROPLEX_VALIDATION_IMAGE:-python:3.13-alpine}
docker run --rm --pull never --network none --read-only \
    --tmpfs /tmp:rw,nosuid,nodev,size=64m \
    --mount "type=bind,source=$project_root,target=/workspace,readonly" \
    --env PYTHONDONTWRITEBYTECODE=1 \
    --workdir /workspace --entrypoint /bin/sh "$validation_image" -c '
set -eu
uname -a
python3 --version
python3 -m unittest discover -s tests -v
python3 scripts/check-kernel-artifacts.py
'

#!/usr/bin/env python3
"""Read-only offline verification of imported kernel BTF artifacts."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location(
    "import_btf", Path(__file__).with_name("import-kernel-btf.py"))
import_btf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(import_btf)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", type=Path,
                        default=Path(__file__).resolve().parents[1] / "artifacts/kernels")
    args = parser.parse_args()
    manifests = sorted(args.artifact_root.glob("*/*/*/manifest.json"))
    if not manifests:
        print("No imported kernel artifacts found.", file=sys.stderr)
        return 1
    for path in manifests:
        manifest = json.loads(path.read_text())
        if manifest.get("schema_version") != 1 or manifest.get("file") != "vmlinux.btf":
            raise ValueError("unsupported manifest: {}".format(path))
        expected_parts = (manifest["architecture"], manifest["kernel_release"], manifest["sha256"])
        if path.parent.relative_to(args.artifact_root).parts != expected_parts:
            raise ValueError("manifest identity does not match directory: {}".format(path))
        data = path.with_name("vmlinux.btf").read_bytes()
        if hashlib.sha256(data).hexdigest() != manifest["sha256"]:
            raise ValueError("BTF checksum mismatch: {}".format(path))
        inspection = import_btf.inspect_btf(data)
        if inspection != manifest["inspection"]:
            raise ValueError("BTF inspection differs from manifest: {}".format(path))
        print(json.dumps({"architecture": manifest["architecture"],
                          "release": manifest["kernel_release"],
                          "sha256": manifest["sha256"],
                          "types": inspection["type_count"],
                          "result": "offline_checks_passed",
                          "target_kernel_loaded": False}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as error:
        print("Artifact check failed: {}".format(error), file=sys.stderr)
        sys.exit(1)

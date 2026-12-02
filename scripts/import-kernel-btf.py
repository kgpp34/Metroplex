#!/usr/bin/env python3
"""Inspect standalone raw BTF and register it with supplied host evidence.

Checks binary framing, not full BTF semantics or runtime CO-RE compatibility.
Architecture and release come from evidence; raw BTF cannot attest provenance.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys


KINDS = {
    1: "INT", 2: "PTR", 3: "ARRAY", 4: "STRUCT", 5: "UNION",
    6: "ENUM", 7: "FWD", 8: "TYPEDEF", 9: "VOLATILE", 10: "CONST",
    11: "RESTRICT", 12: "FUNC", 13: "FUNC_PROTO", 14: "VAR",
    15: "DATASEC", 16: "FLOAT", 17: "DECL_TAG", 18: "TYPE_TAG", 19: "ENUM64",
}
SELECTED = {
    "task_struct", "file", "inode", "super_block", "kiocb", "iov_iter",
    "rpc_task", "rpc_clnt", "rpc_rqst", "rpc_xprt", "nfs_inode",
    "nfs_server", "nfs_client", "nfs_pgio_header", "nfs_commit_data",
}


def inspect_btf(data):
    if len(data) < 24 or data[:2] not in (b"\x9f\xeb", b"\xeb\x9f"):
        raise ValueError("expected standalone raw BTF with a complete header")
    endian = "<" if data[:2] == b"\x9f\xeb" else ">"
    _, version, flags, hdr, toff, tlen, soff, slen = struct.unpack_from(endian + "HBBIIIII", data)
    if version != 1 or flags != 0 or not 24 <= hdr <= len(data):
        raise ValueError("unsupported BTF version/flags/header")
    start, end = hdr + toff, hdr + toff + tlen
    sstart, send = hdr + soff, hdr + soff + slen
    if end > len(data) or send > len(data) or not slen or max(start, sstart) < min(end, send):
        raise ValueError("invalid or overlapping BTF sections")
    strings = data[sstart:send]
    if strings[0] != 0 or strings[-1] != 0:
        raise ValueError("BTF string table must start and end with NUL")

    def name_at(offset):
        if offset >= len(strings):
            raise ValueError("BTF string offset outside string table")
        stop = strings.find(b"\0", offset)
        if stop < 0:
            raise ValueError("unterminated BTF string")
        return strings[offset:stop].decode("utf-8", errors="strict")

    counts, selected = Counter(), {}
    cursor, type_id = start, 0
    while cursor < end:
        if cursor + 12 > end:
            raise ValueError("truncated BTF type header")
        name_off, info, size = struct.unpack_from(endian + "III", data, cursor)
        kind, vlen, kflag = (info >> 24) & 0x7f, info & 0xffffff, info >> 31
        if kind not in KINDS:
            raise ValueError("unsupported BTF kind: {}".format(kind))
        extra = {1: 4, 3: 12, 14: 4, 17: 4}.get(kind, 0)
        if kind in (4, 5, 15, 19):
            extra = vlen * 12
        elif kind in (6, 13):
            extra = vlen * 8
        if cursor + 12 + extra > end:
            raise ValueError("truncated BTF type payload")
        type_id += 1
        name = name_at(name_off)
        counts[KINDS[kind]] += 1
        if kind == 4 and name in SELECTED:
            members = []
            for index in range(vlen):
                noff, ref, offset = struct.unpack_from(endian + "III", data, cursor + 12 + index * 12)
                members.append({"name": name_at(noff), "type_id": ref,
                                "bit_offset": offset & 0xffffff if kflag else offset,
                                "bitfield_size": offset >> 24 if kflag else 0})
            selected.setdefault(name, []).append({"type_id": type_id, "size": size, "members": members})
        cursor += 12 + extra
    return {"version": version, "byte_order": "little" if endian == "<" else "big",
            "size_bytes": len(data), "type_count": type_id,
            "kind_counts": dict(sorted(counts.items())), "selected_structs": selected,
            "missing_struct_definitions": sorted(SELECTED - selected.keys())}


def register(evidence, artifact_root, move=False):
    architecture = (evidence / "architecture.txt").read_text().strip()
    uname = (evidence / "uname.txt").read_text().strip().split()
    if architecture not in ("x86_64", "aarch64") or len(uname) < 4 or uname[0] != "Linux":
        raise ValueError("expected Linux evidence for x86_64 or aarch64")
    release = uname[2]
    if not re.fullmatch(r"[A-Za-z0-9_.+\-]+", release):
        raise ValueError("invalid kernel release")
    source = evidence / "vmlinux.btf"
    if source.is_symlink():
        raise ValueError("source BTF must be a regular file, not a symlink")
    data = source.read_bytes()
    summary = inspect_btf(data)
    digest = hashlib.sha256(data).hexdigest()
    destination = artifact_root / architecture / release / digest
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / "vmlinux.btf"
    if target.is_symlink():
        raise ValueError("refusing symlink destination")
    if target.exists():
        if target.read_bytes() != data:
            raise ValueError("destination content does not match digest")
    else:
        with target.open("xb") as handle:
            handle.write(data)
    if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
        raise ValueError("copy verification failed; source preserved")
    manifest = {"schema_version": 1, "architecture": architecture, "kernel_release": release,
                "kernel_build_description": " ".join(uname[3:]),
                "collected_at": (evidence / "collected-at.txt").read_text().strip(),
                "sha256": digest, "file": "vmlinux.btf", "inspection": summary,
                "provenance": "associated with user-supplied evidence; not attested by BTF",
                "runtime_validation": "not_run"}
    (destination / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    # Keep a local receipt so evidence retains a discoverable link after moving.
    (evidence / "btf-import.json").write_text(json.dumps({
        "sha256": digest, "artifact_path": str(target.resolve()),
        "source_removed": move and source.resolve() != target.resolve(),
    }, indent=2) + "\n")
    if move and source.resolve() != target.resolve():
        source.unlink()
    return target, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--artifact-root", type=Path,
                        default=Path(__file__).resolve().parents[1] / "artifacts" / "kernels")
    parser.add_argument("--move", action="store_true", help="remove source only after verified import")
    args = parser.parse_args()
    try:
        target, manifest = register(args.evidence, args.artifact_root, args.move)
    except (OSError, ValueError, struct.error) as error:
        print("BTF import failed: {}".format(error), file=sys.stderr)
        return 1
    print(json.dumps({"artifact_path": str(target), "architecture": manifest["architecture"],
                      "kernel_release": manifest["kernel_release"], "sha256": manifest["sha256"],
                      "type_count": manifest["inspection"]["type_count"],
                      "available_structs": sorted(manifest["inspection"]["selected_structs"]),
                      "missing_struct_definitions": manifest["inspection"]["missing_struct_definitions"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

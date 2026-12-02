import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "import_btf", Path(__file__).resolve().parents[1] / "scripts/import-kernel-btf.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def fixture(endian="<"):
    strings = b"\0int\0task_struct\0pid\0"
    types = struct.pack(endian + "IIII", 1, 1 << 24, 4, 32)
    types += struct.pack(endian + "IIIIII", 5, (4 << 24) | 1, 4, 17, 1, 0)
    return struct.pack(endian + "HBBIIIII", 0xeb9f, 1, 0, 24, 0, len(types), len(types), len(strings)) + types + strings


class InspectTests(unittest.TestCase):
    def test_both_endian_encodings_and_member_layout(self):
        for endian, name in [("<", "little"), (">", "big")]:
            with self.subTest(endian=endian):
                result = module.inspect_btf(fixture(endian))
                self.assertEqual(result["byte_order"], name)
                self.assertEqual(result["type_count"], 2)
                member = result["selected_structs"]["task_struct"][0]["members"][0]
                self.assertEqual(member, {"name": "pid", "type_id": 1, "bit_offset": 0, "bitfield_size": 0})

    def test_truncated_payload_and_sections_rejected(self):
        for length in [0, 12, 23, len(fixture()) - 1]:
            with self.subTest(length=length), self.assertRaises(ValueError):
                module.inspect_btf(fixture()[:length])
        broken = bytearray(fixture())
        struct.pack_into("<I", broken, 12, 14)  # INT payload no longer fits type section.
        with self.assertRaises(ValueError):
            module.inspect_btf(broken)

    def test_overlap_and_unknown_kind_rejected(self):
        broken = bytearray(fixture())
        struct.pack_into("<I", broken, 16, 0)
        with self.assertRaises(ValueError):
            module.inspect_btf(broken)
        broken = bytearray(fixture())
        struct.pack_into("<I", broken, 28, 127 << 24)
        with self.assertRaises(ValueError):
            module.inspect_btf(broken)

    def test_selected_member_string_out_of_bounds_rejected(self):
        broken = bytearray(fixture())
        struct.pack_into("<I", broken, 52, 99999)
        with self.assertRaises(ValueError):
            module.inspect_btf(broken)


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        (self.evidence / "architecture.txt").write_text("x86_64\n")
        (self.evidence / "uname.txt").write_text("Linux anonymous 4.19.test.x86_64 #3 SMP x86_64\n")
        (self.evidence / "collected-at.txt").write_text("2026-11-03T05:55:17Z\n")
        self.source = self.evidence / "vmlinux.btf"
        self.source.write_bytes(fixture())

    def test_copy_repeat_then_move_preserves_verified_bytes(self):
        target, manifest = module.register(self.evidence, self.root / "artifacts")
        self.assertTrue(self.source.exists())
        self.assertIn("x86_64", target.parts)
        self.assertEqual(manifest["runtime_validation"], "not_run")
        same, _ = module.register(self.evidence, self.root / "artifacts", move=True)
        self.assertEqual(same, target)
        self.assertFalse(self.source.exists())
        self.assertEqual(target.read_bytes(), fixture())

    def test_bad_source_never_removed(self):
        self.source.write_bytes(b"bad")
        with self.assertRaises(ValueError):
            module.register(self.evidence, self.root / "artifacts", move=True)
        self.assertEqual(self.source.read_bytes(), b"bad")

    def test_conflict_never_overwritten_or_source_removed(self):
        target, _ = module.register(self.evidence, self.root / "artifacts")
        target.write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            module.register(self.evidence, self.root / "artifacts", move=True)
        self.assertTrue(self.source.exists())
        self.assertEqual(target.read_bytes(), b"corrupt")


if __name__ == "__main__":
    unittest.main()

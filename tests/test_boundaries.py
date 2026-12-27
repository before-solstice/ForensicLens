"""Regression tests for reproducibility, evidence safety and edge cases."""
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from PIL import Image

from forensic_lens.cli import main, run_pipeline
from forensic_lens.core.acquisition import acquire_evidence
from forensic_lens.core.artifacts import search_keywords
from forensic_lens.core.carving import carve_signatures
from forensic_lens.core.filesystem import parse_bpb, read_fat_table, offset_to_cluster
from forensic_lens.core.recovery import validate_file_content, recover_deleted_files
from forensic_lens.demo import demo_image, SHA256


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.image = self.root / "input.dd"
        self.out = self.root / "case"

    def test_source_alias_and_stale_output_refused(self):
        source = self.root / "work_copy.dd"
        source.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            acquire_evidence(str(source), str(self.root))
        self.assertEqual(source.read_bytes(), b"original")
        self.out.mkdir()
        (self.out / "old.json").touch()
        with self.assertRaises(FileExistsError):
            run_pipeline(str(source), str(self.out))

    def test_failed_verification_stops_before_parsing(self):
        self.image.write_bytes(b"original")

        def damaged_copy(source, target):
            Path(target).write_bytes(b"mismatch")
            return 8, 0.1

        with patch("forensic_lens.core.acquisition.create_working_copy", damaged_copy):
            with self.assertRaisesRegex(ValueError, "Integrity verification failed"):
                run_pipeline(str(self.image), str(self.out))
        self.assertFalse(json.loads((self.out / "acquisition_log.json").read_text())["verified"])
        self.assertFalse((self.out / "case_report.json").exists())

    def test_malformed_boot_sectors(self):
        boot = Path(demo_image()).read_bytes()[:512]
        for raw in (b"short", bytes(512), boot, boot[:510] + b"\0\0"):
            self.image.write_bytes(raw)
            with self.assertRaises(ValueError):
                parse_bpb(str(self.image))

    def test_packed_fat12(self):
        buf = bytearray(2880 * 512)
        buf[:11] = b"\xeb\x3c\x90MSDOS5.0"
        struct.pack_into("<HBHBHHBH", buf, 11, 512, 1, 1, 2, 224, 2880, 0xF0, 9)
        buf[54:62] = b"FAT12   "
        buf[510:512] = b"\x55\xaa"
        for start in (512, 5120):
            buf[start:start+6] = bytes.fromhex("f0ffff03f0ff")
        self.image.write_bytes(buf)
        info = parse_bpb(str(self.image))
        self.assertTrue(info.tsk_agreement)
        self.assertEqual(info.inferred_fat_type, "FAT12")
        self.assertEqual(read_fat_table(str(self.image), info)[2:5], [3, 4095, 0])
        self.assertIsNone(offset_to_cluster(len(buf), info))

    def test_boundary_keyword_and_utf8(self):
        self.image.write_bytes(b" " * ((4 << 20) - 2) + "UpLoad 数据".encode())
        hits = search_keywords(str(self.image), ["upload", "数据"])
        self.assertEqual([h.offset for h in hits], [(4 << 20) - 2, (4 << 20) + 5])
        self.assertIn("数据", hits[0].context)

    def test_png_and_zip_with_comment(self):
        png = io.BytesIO()
        Image.new("RGB", (20, 15)).save(png, "PNG")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("test.txt", b"abc")
            z.comment = b"comment"
        self.image.write_bytes(png.getvalue() + buf.getvalue() + buf.getvalue()[:-3])
        hits = carve_signatures(str(self.image), str(self.out))
        self.assertEqual([h.file_type for h in hits], ["png", "zip"])
        self.assertEqual(Path(hits[1].output_path).read_bytes(), buf.getvalue())

    def test_csv_and_unknown_verdicts(self):
        self.assertEqual(validate_file_content("a.csv", b"")[0], "EMPTY")
        self.assertEqual(validate_file_content("a.bin", b"unknown")[0], "UNCHECKED")
        self.assertEqual(validate_file_content("a.log", b"GET / HTTP/1.1")[0], "OK")

    def test_duplicate_output_preserved(self):
        self.out.mkdir()
        previous = self.out / "recovered__ONTRACT.PDF"
        previous.write_bytes(b"old")
        results = recover_deleted_files(demo_image(), str(self.out))
        self.assertEqual(previous.read_bytes(), b"old")
        self.assertIn("recovered__ONTRACT_1.PDF", [r.recovered_name for r in results])

    def test_case_evidence_consistency(self):
        src = demo_image()
        d = run_pipeline(src, str(self.out))
        self.assertEqual(hashlib.sha256(Path(src).read_bytes()).hexdigest(), SHA256)
        self.assertEqual(d["acquisition"]["copy_sha256"], SHA256)
        self.assertEqual(len(d["carved"]), 2)
        self.assertEqual({r["sha256"] for r in d["recovered"] if r["verdict"] == "OK"},
                         {r["sha256"] for r in d["carved"]})
        self.assertEqual(len(d["keyword_hits"]), 9)
        self.assertEqual(len(d["timeline"]), 14)
        self.assertEqual([s["slack_bytes"] for s in d["slack_artifacts"] if s["has_non_zero_data"]], [292])
        html = Path(d["reports"]["html"]).read_text("utf8")
        for term in ("svc_backup", "SYNC_CFG.SYS", "byte 1024", "0x000440FC"):
            self.assertIn(term, html)

    def test_oobgc_export_partial_last_cluster(self):
        buf = io.BytesIO()
        Image.new("RGB", (64, 64)).save(buf, "JPEG")
        self.image.write_bytes(buf.getvalue())
        self.assertEqual(main(["oobgc", "--image", str(self.image), "--out", str(self.out)]), 0)
        obj = json.loads((self.out / "oobgc_manifest.json").read_text())["carved"][0]
        self.assertEqual((self.out / obj["filename"]).read_bytes(), buf.getvalue())

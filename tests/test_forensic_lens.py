"""Unit and integration tests for ForensicLens."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from forensic_lens.cli import run_pipeline
from forensic_lens.core.acquisition import acquire_evidence
from forensic_lens.core.artifacts import analyze_slack_space, search_keywords
from forensic_lens.core.carving import carve_oobgc, carve_signatures
from forensic_lens.core.filesystem import list_directory_tree, parse_bpb, parse_raw_root_entries
from forensic_lens.core.recovery import recover_deleted_files
from forensic_lens.core.timeline import build_timeline

from forensic_lens.demo import demo_image

LAB_IMAGE = demo_image()


class TestForensicLensIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = cls.tmp.name
        cls.acq = acquire_evidence(LAB_IMAGE, cls.out)
        cls.work = cls.acq.work_copy_path
        cls.bpb = parse_bpb(cls.work, cross_check_tsk=True)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_acquisition_hash_verified(self) -> None:
        self.assertTrue(self.acq.verified)
        self.assertEqual(self.acq.source_md5, self.acq.copy_md5)
        self.assertEqual(self.acq.source_sha256, self.acq.copy_sha256)
        self.assertEqual(self.acq.source_md5, "aa1ee1948ebeb0ca50f95efd85f461df")
        self.assertEqual(
            self.acq.source_sha256,
            "cd0341f0cd4f2e3f60e5d4950ebb5481c762b610dfbd2554df263f92804ae500",
        )

    def test_bpb_and_tsk_agreement(self) -> None:
        self.assertEqual(self.bpb.inferred_fat_type, "FAT16")
        self.assertEqual(self.bpb.bytes_per_sector, 512)
        self.assertEqual(self.bpb.data_start_sector, 541)
        self.assertEqual(self.bpb.data_clusters, 64994)
        self.assertEqual(self.bpb.boot_signature, "55AA")
        self.assertTrue(self.bpb.tsk_agreement)

    def test_directory_and_raw_hidden_entry(self) -> None:
        entries = list_directory_tree(self.work, include_virtual=True)
        deleted = [e for e in entries if e.is_deleted]
        self.assertEqual(len(deleted), 3)

        raw = parse_raw_root_entries(self.work, self.bpb)
        hidden = [r for r in raw if r.is_hidden and r.is_system]
        self.assertTrue(any("SYNC_CFG" in r.short_name for r in hidden))
        self.assertTrue(any("drop.acme-cloud.cn" in r.preview for r in hidden))

    def test_deleted_recovery_validation(self) -> None:
        recs = recover_deleted_files(self.work, os.path.join(self.out, "recovered"))
        self.assertEqual(len(recs), 3)
        by_name = {r.recovered_name: r for r in recs}
        self.assertEqual(by_name["recovered__ONTRACT.PDF"].verdict, "OK")
        self.assertEqual(by_name["recovered__MG_2041.JPG"].verdict, "OK")
        self.assertEqual(by_name["recovered__AYROLL.CSV"].verdict, "CORRUPT")

    def test_signature_carving(self) -> None:
        hits = carve_signatures(self.work, os.path.join(self.out, "carved"), bpb=self.bpb)
        types = sorted(h.file_type for h in hits)
        self.assertIn("jpg", types)
        self.assertIn("pdf", types)
        self.assertTrue(all(h.cluster_free for h in hits if h.file_type in ("jpg", "pdf")))

    def test_keywords_and_slack(self) -> None:
        kw_hits = search_keywords(self.work, bpb=self.bpb)
        self.assertGreaterEqual(len(kw_hits), 5)
        slack = analyze_slack_space(self.work, self.bpb)
        self.assertTrue(any("svc_backup" in s.preview for s in slack))

    def test_timeline_sorted(self) -> None:
        events = build_timeline(self.work)
        self.assertGreaterEqual(len(events), 6)
        epochs = [e.epoch for e in events]
        self.assertEqual(epochs, sorted(epochs))

    def test_full_pipeline_reports(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            data = run_pipeline(LAB_IMAGE, d)
            self.assertTrue(os.path.isfile(data["reports"]["json"]))
            self.assertTrue(os.path.isfile(data["reports"]["markdown"]))
            self.assertTrue(os.path.isfile(data["reports"]["html"]))


class TestOOBGCCarving(unittest.TestCase):
    def test_oobgc_recovers_inverted_bifragment(self) -> None:
        import io
        import numpy as np
        from PIL import Image

        # Construct a smooth synthetic RGB JPEG split into 2 inverted fragments
        arr = np.zeros((224, 224, 3), dtype=np.uint8)
        for y in range(224):
            for x in range(224):
                arr[y, x] = (int(x * 1.1) % 255, int(y * 1.1) % 255, int((x + y) * 0.5) % 255)
        buf = io.BytesIO()
        Image.fromarray(arr).save(buf, format="JPEG", quality=85, subsampling=0)
        jpg = buf.getvalue()
        cs = 4096
        pad = (-len(jpg)) % cs
        padded = jpg + b"\x00" * pad
        clusters = [padded[i : i + cs] for i in range(0, len(padded), cs)]
        mid = len(clusters) // 2
        f1 = clusters[:mid]
        f2 = clusters[mid:]

        noise = lambda n: [bytes([(i * 37 + j * 13 + 7) % 256 for j in range(cs)]) for i in range(n)]
        # Inverted layout: noise + F2 + gap + F1 + noise
        disk = b"".join(noise(2) + f2 + noise(4) + f1 + noise(2))

        res_bgc = carve_oobgc(disk, cluster_size=cs, mode="in_order_bgc")
        self.assertEqual(len(res_bgc.carved), 0)

        res_full = carve_oobgc(disk, cluster_size=cs, mode="oobgc_full")
        self.assertEqual(len(res_full.carved), 1)
        self.assertEqual(res_full.carved[0].layout, "out_of_order")
        self.assertEqual(res_full.carved[0].data, jpg)


if __name__ == "__main__":
    unittest.main()

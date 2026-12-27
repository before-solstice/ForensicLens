"""Controlled layouts adapted from the course fragmentation experiment."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from io import BytesIO
import random
import sys
from pathlib import Path

import numpy as np
from PIL import Image

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forensic_lens.core.carving import (
    OOBGCResult, carve_oobgc, _decode_and_score, fast_validate_jpeg, split_clusters,
)

CLUSTER_SIZE = 4096
SEED = 42


@dataclass
class GroundTruthFile:
    file_id: str
    dims: tuple[int, int]
    size_bytes: int
    n_clusters: int
    sha256: str
    layout_type: str
    gap_clusters: int
    header_cluster: int
    data: bytes


def _to_clusters(data: bytes) -> list[bytes]:
    rem = len(data) % CLUSTER_SIZE
    padded = data if rem == 0 else data + b"\x00" * (CLUSTER_SIZE - rem)
    return split_clusters(padded, CLUSTER_SIZE)


def _noise_block(rng: random.Random, count: int) -> list[bytes]:
    phrases = (
        b"Digital forensics carving benchmark log entry. "
        b"Sector unallocated metadata absent. "
        b"Reassembly verification active. \n"
    )
    out: list[bytes] = []
    for i in range(count):
        # Keep boundary clusters random high-entropy so zero-0xFF ASCII text
        # adjacent to a fragment does not mask gap-first BGC evaluation.
        if 0 < i < count - 1 and i % 4 == 2:
            raw = (phrases * (CLUSTER_SIZE // len(phrases) + 1))[:CLUSTER_SIZE]
            out.append(raw)
        else:
            buf = bytearray(rng.randbytes(CLUSTER_SIZE))
            if buf[:3] == b"\xff\xd8\xff":
                buf[0] = 0xAA
            out.append(bytes(buf))
    return out


def _generate_jpeg(
    width: int, height: int, pattern_idx: int, quality: int = 85
) -> tuple[bytes, tuple[int, int]]:
    """Generate a smooth multi-frequency synthetic baseline JPEG."""
    y, x = np.mgrid[0:height, 0:width].astype(np.float32)
    xn = x / max(1, width - 1)
    yn = y / max(1, height - 1)

    if pattern_idx == 0:
        r = 127.5 + 110.0 * np.sin(2 * np.pi * (2.5 * xn + 1.5 * yn))
        g = 127.5 + 110.0 * np.cos(2 * np.pi * (3.0 * xn - 2.0 * yn))
        b = 127.5 + 110.0 * np.sin(2 * np.pi * 2.0 * np.sqrt((xn - 0.5) ** 2 + (yn - 0.5) ** 2))
    elif pattern_idx == 1:
        rad = np.sqrt((xn - 0.45) ** 2 + (yn - 0.55) ** 2)
        r = 220.0 * (0.5 + 0.5 * np.cos(2 * np.pi * 6.0 * rad))
        g = 40.0 + 180.0 * yn
        b = 30.0 + 200.0 * (1.0 - xn)
    elif pattern_idx == 2:
        carrier = np.sin(2 * np.pi * 7.0 * xn) * np.cos(2 * np.pi * 7.0 * yn)
        r = 128.0 + 95.0 * carrier + 25.0 * np.sin(2 * np.pi * 15.0 * xn)
        g = 128.0 + 90.0 * np.sin(2 * np.pi * 6.0 * (xn + yn))
        b = 128.0 + 95.0 * np.cos(2 * np.pi * 8.0 * (xn - yn))
    elif pattern_idx == 3:
        horizon = 0.55 + 0.08 * np.sin(2 * np.pi * 2.0 * xn)
        sky = (yn < horizon).astype(np.float32)
        r = sky * (60.0 + 140.0 * yn) + (1.0 - sky) * (40.0 + 90.0 * np.sin(2 * np.pi * 5.0 * xn))
        g = sky * (130.0 + 80.0 * (1.0 - yn)) + (1.0 - sky) * (140.0 + 60.0 * np.cos(2 * np.pi * 4.0 * yn))
        b = sky * (235.0 - 40.0 * yn) + (1.0 - sky) * (50.0 + 40.0 * xn)
    elif pattern_idx == 4:
        dx, dy = xn - 0.5, yn - 0.5
        rad, ang = np.sqrt(dx * dx + dy * dy), np.arctan2(dy, dx)
        r = 128.0 + 115.0 * np.sin(6.0 * ang + 20.0 * rad)
        g = 128.0 + 110.0 * np.cos(5.0 * ang - 16.0 * rad)
        b = 128.0 + 110.0 * np.sin(4.0 * ang + 12.0 * rad)
    elif pattern_idx == 5:
        b1 = np.exp(-((xn - 0.3) ** 2 + (yn - 0.3) ** 2) / 0.04)
        b2 = np.exp(-((xn - 0.7) ** 2 + (yn - 0.4) ** 2) / 0.05)
        b3 = np.exp(-((xn - 0.5) ** 2 + (yn - 0.75) ** 2) / 0.06)
        r = 35.0 + 210.0 * b1 + 160.0 * b3
        g = 35.0 + 200.0 * b2 + 120.0 * b1
        b = 45.0 + 200.0 * b3 + 140.0 * b2
    elif pattern_idx == 6:
        r = 128.0 + 100.0 * np.sin(2 * np.pi * (11.0 * xn + 4.0 * yn)) * np.cos(2 * np.pi * 5.0 * yn)
        g = 128.0 + 100.0 * np.sin(2 * np.pi * (4.0 * xn - 9.0 * yn)) * np.cos(2 * np.pi * 6.0 * xn)
        b = 128.0 + 100.0 * np.cos(2 * np.pi * (8.0 * xn + 7.0 * yn))
    else:
        r = 250.0 * (1.0 - 0.4 * yn) - 60.0 * np.abs(xn - 0.5)
        g = 180.0 * np.sin(np.pi * xn) * (1.0 - 0.5 * yn)
        b = 40.0 + 190.0 * yn * (0.5 + 0.5 * np.cos(2 * np.pi * 3.0 * xn))

    local_rng = np.random.default_rng(SEED + pattern_idx * 101)
    texture = local_rng.normal(0.0, 5.0, size=(height, width, 1)).astype(np.float32)
    rgb = np.clip(np.stack([r, g, b], axis=-1) + texture, 0, 255).astype(np.uint8)
    buf = BytesIO()
    Image.fromarray(rgb).save(
        buf, format="JPEG", quality=quality, subsampling=0, progressive=False
    )
    return buf.getvalue(), (width, height)


def _generate_decoy(width: int, height: int, seed_offset: int) -> bytes:
    """Create a same-dimension, same-table high-contrast JPEG for cross-stitch decoy tests."""
    y, x = np.mgrid[0:height, 0:width].astype(np.float32)
    xn = x / max(1, width - 1)
    yn = y / max(1, height - 1)
    if seed_offset % 2 == 0:
        r = 255.0 * (xn > 0.5).astype(np.float32)
        g = 25.0 + 20.0 * np.sin(2 * np.pi * 6.0 * yn)
        b = 255.0 * (xn <= 0.5).astype(np.float32)
    else:
        r = 240.0 * (np.sin(2 * np.pi * 8.0 * xn) > 0).astype(np.float32)
        g = 240.0 * (np.cos(2 * np.pi * 8.0 * yn) > 0).astype(np.float32)
        b = 30.0 + 180.0 * yn
    local_rng = np.random.default_rng(SEED + 900 + seed_offset)
    noise = local_rng.normal(0.0, 6.0, size=(height, width, 3)).astype(np.float32)
    rgb = np.clip(np.stack([r, g, b], axis=-1) + noise, 0, 255).astype(np.uint8)
    buf = BytesIO()
    Image.fromarray(rgb).save(
        buf, format="JPEG", quality=85, subsampling=0, progressive=False
    )
    return buf.getvalue()


def _split_jpeg(data: bytes) -> tuple[list[bytes], list[bytes]]:
    clusters = _to_clusters(data)
    if len(clusters) < 2:
        raise ValueError(f"Expected >= 2 clusters, got {len(clusters)}")
    mid = max(1, len(clusters) // 2)
    return clusters[:mid], clusters[mid:]


def _build_s1(rng: random.Random) -> tuple[bytes, list[GroundTruthFile]]:
    """S1: Contiguous Baseline (4 contiguous JPEGs)."""
    specs = [
        ("s1_img0", 224, 224, 0),
        ("s1_img1", 256, 256, 1),
        ("s1_img2", 240, 240, 3),
        ("s1_img3", 256, 256, 4),
    ]
    disk: list[bytes] = _noise_block(rng, 2)
    gt: list[GroundTruthFile] = []
    for fid, w, h, pat in specs:
        data, dims = _generate_jpeg(w, h, pat)
        cs = _to_clusters(data)
        header_idx = len(disk)
        disk.extend(cs)
        disk.extend(_noise_block(rng, 3))
        gt.append(GroundTruthFile(fid, dims, len(data), len(cs), hashlib.sha256(data).hexdigest(), "contiguous", 0, header_idx, data))
    return b"".join(disk), gt


def _build_s2(rng: random.Random) -> tuple[bytes, list[GroundTruthFile]]:
    """S2: In-Order Bifragmented (gaps 1, 3, 8, 16, 24)."""
    specs = [
        ("s2_img0", 224, 224, 0, 1),
        ("s2_img1", 256, 256, 1, 3),
        ("s2_img2", 224, 224, 2, 8),
        ("s2_img3", 240, 240, 3, 16),
        ("s2_img4", 256, 256, 4, 24),
    ]
    disk: list[bytes] = _noise_block(rng, 2)
    gt: list[GroundTruthFile] = []
    for fid, w, h, pat, gap in specs:
        data, dims = _generate_jpeg(w, h, pat)
        f1, f2 = _split_jpeg(data)
        header_idx = len(disk)
        disk.extend(f1)
        disk.extend(_noise_block(rng, gap))
        disk.extend(f2)
        disk.extend(_noise_block(rng, 4))
        gt.append(GroundTruthFile(fid, dims, len(data), len(f1) + len(f2), hashlib.sha256(data).hexdigest(), "in_order_bifragment", gap, header_idx, data))
    return b"".join(disk), gt


def _build_s3(rng: random.Random) -> tuple[bytes, list[GroundTruthFile]]:
    """S3: Out-of-Order & Mixed (2 in-order FIRST, then 4 inverted out-of-order)."""
    disk: list[bytes] = _noise_block(rng, 2)
    gt: list[GroundTruthFile] = []

    io_specs = [
        ("s3_io0", 224, 224, 3, 4),
        ("s3_io1", 256, 256, 7, 9),
    ]
    for fid, w, h, pat, gap in io_specs:
        data, dims = _generate_jpeg(w, h, pat)
        f1, f2 = _split_jpeg(data)
        header_idx = len(disk)
        disk.extend(f1)
        disk.extend(_noise_block(rng, gap))
        disk.extend(f2)
        disk.extend(_noise_block(rng, 4))
        gt.append(GroundTruthFile(fid, dims, len(data), len(f1) + len(f2), hashlib.sha256(data).hexdigest(), "in_order_bifragment", gap, header_idx, data))

    ooo_specs = [
        ("s3_ooo0", 224, 224, 0, 2),
        ("s3_ooo1", 256, 256, 1, 5),
        ("s3_ooo2", 240, 240, 2, 10),
        ("s3_ooo3", 256, 256, 6, 15),
    ]
    for fid, w, h, pat, gap in ooo_specs:
        data, dims = _generate_jpeg(w, h, pat)
        f1, f2 = _split_jpeg(data)
        disk.extend(f2)
        disk.extend(_noise_block(rng, gap))
        header_idx = len(disk)
        disk.extend(f1)
        disk.extend(_noise_block(rng, 4))
        gt.append(GroundTruthFile(fid, dims, len(data), len(f1) + len(f2), hashlib.sha256(data).hexdigest(), "out_of_order_bifragment", gap, header_idx, data))

    return b"".join(disk), gt


def _build_s4(rng: random.Random) -> tuple[bytes, list[GroundTruthFile]]:
    """S4: Decoy & False-Positive Disambiguation Stress Test (2 in-order, 1 OOO)."""
    disk: list[bytes] = _noise_block(rng, 2)
    gt: list[GroundTruthFile] = []

    specs = [
        ("s4_io0", 224, 224, 0, "in_order_bifragment"),
        ("s4_io1", 224, 224, 1, "in_order_bifragment"),
        ("s4_ooo0", 224, 224, 5, "out_of_order_bifragment"),
    ]
    for idx, (fid, w, h, pat, layout) in enumerate(specs):
        data, dims = _generate_jpeg(w, h, pat)
        f1, f2 = _split_jpeg(data)
        true_score = _decode_and_score(data)
        assert true_score is not None

        decoy_f2: list[bytes] | None = None
        for attempt in range(30):
            d_clusters = _to_clusters(_generate_decoy(w, h, idx * 50 + attempt))
            for d_split in range(1, len(d_clusters)):
                cand_tail = d_clusters[d_split:]
                eoi_pos = cand_tail[-1].rfind(b"\xff\xd9")
                if eoi_pos == -1:
                    continue
                stitched = b"".join(f1) + b"".join(cand_tail[:-1]) + cand_tail[-1][: eoi_pos + 2]
                vdims = fast_validate_jpeg(stitched)
                if vdims:
                    score = _decode_and_score(stitched)
                    if score is not None and score > true_score * 1.4:
                        decoy_f2 = cand_tail
                        break
            if decoy_f2 is not None:
                break
        if decoy_f2 is None:
            raise RuntimeError(f"Failed to build cross-decodable decoy for {fid}")

        if layout == "in_order_bifragment":
            header_idx = len(disk)
            disk.extend(f1)
            disk.extend(_noise_block(rng, 1))
            disk.extend(decoy_f2)
            disk.extend(_noise_block(rng, 2))
            disk.extend(f2)
            effective_gap = 1 + len(decoy_f2) + 2
        else:
            disk.extend(f2)
            disk.extend(_noise_block(rng, 2))
            disk.extend(decoy_f2)
            disk.extend(_noise_block(rng, 1))
            header_idx = len(disk)
            disk.extend(f1)
            effective_gap = 2 + len(decoy_f2) + 1

        disk.extend(_noise_block(rng, 6))
        gt.append(GroundTruthFile(fid, dims, len(data), len(f1) + len(f2), hashlib.sha256(data).hexdigest(), layout, effective_gap, header_idx, data))

    return b"".join(disk), gt


def evaluate_stats(stats: OOBGCResult, gt: list[GroundTruthFile]) -> dict:
    gt_hashes = {(g.header_cluster, g.sha256): g for g in gt}
    matched_hashes: set[tuple[int, str]] = set()
    true_scores: list[float] = []
    fp_scores: list[float] = []

    for cf in stats.carved:
        if (cf.header_cluster, cf.sha256) in gt_hashes:
            matched_hashes.add((cf.header_cluster, cf.sha256))
            true_scores.append(cf.continuity_score)
        else:
            fp_scores.append(cf.continuity_score)

    total_gt = len(gt)
    exact = len(matched_hashes)
    return {
        "algorithm": stats.algorithm,
        "ground_truth": total_gt,
        "carved_count": len(stats.carved),
        "exact_matches": exact,
        "recovery_rate_pct": round(100.0 * exact / total_gt, 1) if total_gt else 0.0,
        "false_positives": len(stats.carved) - exact,
        "total_candidates": stats.total_candidates,
        "pruned_by_syntax": stats.pruned_by_syntax,
        "libjpeg_decodes": stats.libjpeg_decodes,
        "elapsed_ms": round(stats.elapsed_ms, 2),
        "mean_true_continuity": round(float(np.mean(true_scores)), 3) if true_scores else None,
        "mean_fp_continuity": round(float(np.mean(fp_scores)), 3) if fp_scores else None,
        "recovered_ids": sorted(gt_hashes[h].file_id for h in matched_hashes),
        "recovered_layouts": [
            {
                "header": cf.header_cluster,
                "footer": cf.footer_cluster,
                "layout": cf.layout,
                "gap": cf.gap_clusters,
                "exact": (cf.header_cluster, cf.sha256) in gt_hashes,
                "continuity_score": round(cf.continuity_score, 3),
                "candidates_checked": cf.candidates_checked,
                "libjpeg_decodes": cf.libjpeg_decodes,
            }
            for cf in stats.carved
        ],
    }


def benchmark_scenarios():
    rng = random.Random(SEED)
    scenarios = {}
    for i, build in enumerate((_build_s1, _build_s2, _build_s3, _build_s4), 1):
        disk, gt = build(rng)
        modes = ["contiguous", "in_order_bgc", "oobgc_struct", "oobgc_full"]
        results = [evaluate_stats(carve_oobgc(disk, CLUSTER_SIZE, mode=mode), gt) for mode in modes]
        if i in (2, 3):
            results.append(evaluate_stats(carve_oobgc(disk, CLUSTER_SIZE, use_pruning=False), gt))
        scenarios[f"S{i}"] = {
            "disk_sha256": hashlib.sha256(disk).hexdigest(),
            "truth": [{k: v for k, v in vars(item).items() if k != "data"} for item in gt],
            "results": results,
        }
    return {"seed": SEED, "cluster_size": CLUSTER_SIZE, "scenarios": scenarios}

if __name__ == "__main__":
    import json

    rng = random.Random(SEED)
    _build_s1(rng)
    _build_s2(rng)
    disk, truth = _build_s3(rng)
    base = Path(__file__).resolve().parents[1] / "samples"
    with (base / "mixed.dd").open("xb") as image:
        image.write(disk)
    with (base / "mixed_truth.json").open("x", encoding="utf8") as f:
        json.dump({str(g.header_cluster): g.sha256 for g in truth}, f, indent=2)
    print("Created samples/mixed.dd and samples/mixed_truth.json")

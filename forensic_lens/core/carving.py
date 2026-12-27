"""Signature-Based File Carving & Out-of-Order Bifragment Gap Carving (OOBGC).

Provides two complementary carving engines:
  1. Standard header-footer linear carver (JPEG, PDF, PNG, ZIP) with FAT
     cluster allocation tagging.
  2. Out-of-Order Bifragment Gap Carver (OOBGC) for fragmented baseline JPEGs,
     combining deterministic marker-bound pruning, bidirectional gap search,
     fast structural validation, strict libjpeg decoding, and CED-inspired
     pixel row continuity scoring.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import time
import zipfile
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
from PIL import Image, ImageFile

from .filesystem import BPBInfo, is_cluster_free, offset_to_cluster, read_fat_table

# Enforce strict JPEG decoding so truncated fragments do not silently pass.
ImageFile.LOAD_TRUNCATED_IMAGES = False

# Standard header-footer signature catalog.
SIGNATURES = [
    ("jpg", b"\xff\xd8\xff", b"\xff\xd9", 10 * 1024 * 1024),
    ("pdf", b"%PDF-", b"%%EOF", 10 * 1024 * 1024),
    ("png", b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", 10 * 1024 * 1024),
    ("zip", b"PK\x03\x04", b"PK\x05\x06", 20 * 1024 * 1024),
]

JPEG_SOI = b"\xff\xd8\xff"
JPEG_EOI = b"\xff\xd9"
JPEG_VALID_RST = set(range(0xD0, 0xD8))
JPEG_STANDALONE_OR_STUFF = {0x00, 0xFF} | JPEG_VALID_RST
JPEG_META_MARKERS = {0xC0, 0xC1, 0xC2, 0xC4, 0xDA, 0xDB, 0xDD, 0xE0, 0xE1, 0xE2, 0xFE}


@dataclass
class CarvedHit:
    file_type: str
    offset: int
    size_bytes: int
    cluster: Optional[int]
    cluster_free: Optional[bool]
    output_path: str
    sha256: str
    valid: bool
    detail: str

    def to_dict(self) -> Dict:
        return asdict(self)


def carve_signatures(
    image_path: str,
    out_dir: str,
    bpb: Optional[BPBInfo] = None,
    save_manifest: bool = True,
) -> List[CarvedHit]:
    """Linear header-footer carving across the raw disk image."""
    os.makedirs(out_dir, exist_ok=True)
    with open(image_path, "rb") as f:
        data = f.read()

    fat = read_fat_table(image_path, bpb) if bpb else []
    hits: List[CarvedHit] = []

    for ext, hdr, ftr, max_len in SIGNATURES:
        pos = 0
        while True:
            start = data.find(hdr, pos)
            if start == -1:
                break
            end = data.find(ftr, start + len(hdr), min(len(data), start + max_len))
            if end == -1:
                pos = start + len(hdr)
                continue

            if ext == "zip":
                # ZIP EOCD record has 22-byte minimum length (plus comment length at +20)
                if end + 22 > len(data):
                    pos = start + len(hdr)
                    continue
                cmt_len = struct.unpack_from("<H", data, end + 20)[0]
                end_pos = end + 22 + cmt_len
                if end_pos > len(data):
                    pos = start + len(hdr)
                    continue
            else:
                end_pos = end + len(ftr)
                if ext == "pdf":
                    # Preserve one optional end-of-line after the final marker.
                    for eol in (b"\r\n", b"\n", b"\r"):
                        if data.startswith(eol, end_pos):
                            end_pos += len(eol)
                            break

            blob = data[start:end_pos]
            if ext == "jpg":
                # Basic validation: require decodable JPEG
                try:
                    with Image.open(io.BytesIO(blob)) as im:
                        im.load()
                        valid, detail = True, f"JPEG {im.width}x{im.height}"
                except Exception as exc:
                    pos = start + len(hdr)
                    continue
            elif ext == "pdf":
                valid, detail = True, "PDF header+%%EOF matched"
            elif ext == "png":
                try:
                    with Image.open(io.BytesIO(blob)) as im:
                        im.load()
                        valid, detail = True, f"PNG {im.width}x{im.height}"
                except Exception:
                    pos = start + len(hdr)
                    continue
            else:
                try:
                    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
                        if not archive.filelist or min(m.header_offset for m in archive.filelist) != 0:
                            raise ValueError("ZIP start mismatch")
                    valid, detail = True, "ZIP central directory readable (CRC unchecked)"
                except (zipfile.BadZipFile, ValueError, NotImplementedError):
                    pos = start + len(hdr)
                    continue

            out_name = f"carved_{start:08X}.{ext}"
            out_path = os.path.join(out_dir, out_name)
            with open(out_path, "xb") as fo:
                fo.write(blob)

            cluster = offset_to_cluster(start, bpb) if bpb else None
            c_free = is_cluster_free(cluster, fat) if (bpb and fat) else None
            hits.append(
                CarvedHit(
                    file_type=ext,
                    offset=start,
                    size_bytes=len(blob),
                    cluster=cluster,
                    cluster_free=c_free,
                    output_path=out_path,
                    sha256=hashlib.sha256(blob).hexdigest(),
                    valid=valid,
                    detail=detail,
                )
            )
            pos = end_pos

    if save_manifest:
        manifest_path = os.path.join(os.path.dirname(os.path.abspath(out_dir)), "carving_manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump([h.to_dict() for h in hits], f, indent=2, ensure_ascii=False)

    return hits


# ---------------------------------------------------------------------------
# OOBGC: Out-of-Order Bifragment Gap Carving (for fragmented baseline JPEGs)
# ---------------------------------------------------------------------------


@dataclass
class OOBGCCarvedObject:
    header_cluster: int
    footer_cluster: int
    layout: str  # "contiguous", "in_order", "out_of_order"
    gap_clusters: int
    e1: int
    s2: int
    size_bytes: int
    sha256: str
    continuity_score: float
    candidates_checked: int
    libjpeg_decodes: int
    data: bytes


@dataclass
class OOBGCResult:
    algorithm: str
    carved: List[OOBGCCarvedObject]
    total_candidates: int
    pruned_by_syntax: int
    libjpeg_decodes: int
    elapsed_ms: float


def split_clusters(disk_bytes: bytes, cluster_size: int = 4096) -> List[bytes]:
    if cluster_size < 3:
        raise ValueError("Cluster size must be at least 3 bytes.")
    n = (len(disk_bytes) + cluster_size - 1) // cluster_size
    return [disk_bytes[i * cluster_size : (i + 1) * cluster_size] for i in range(n)]


def find_jpeg_anchors(clusters: Sequence[bytes]) -> Tuple[List[int], Dict[int, List[int]]]:
    """Return cluster indices containing SOI headers and a map of footer clusters -> EOI offsets."""
    headers: List[int] = []
    footers: Dict[int, List[int]] = {}
    for idx, c in enumerate(clusters):
        if c.startswith(JPEG_SOI):
            headers.append(idx)
        offs: List[int] = []
        pos = 0
        while True:
            hit = c.find(JPEG_EOI, pos)
            if hit == -1:
                break
            offs.append(hit + 2)
            pos = hit + 2
        if offs:
            footers[idx] = offs
    return headers, footers


def _validate_entropy_bytes(buf: bytes, start_pos: int = 0) -> bool:
    """Return False if buffer contains an illegal 0xFF marker byte inside entropy data."""
    n = len(buf)
    i = start_pos
    while i < n:
        idx = buf.find(b"\xff", i)
        if idx == -1 or idx == n - 1:
            return True
        nxt = buf[idx + 1]
        if nxt in JPEG_STANDALONE_OR_STUFF:
            i = idx + 2
            continue
        return False
    return True


def _find_sos_end(buf: bytes) -> Optional[int]:
    """Walk JPEG header segments from SOI to locate the byte offset right after SOS header."""
    if len(buf) < 4 or not buf.startswith(JPEG_SOI):
        return None
    i = 2
    n = len(buf)
    while i + 1 < n:
        if buf[i] != 0xFF:
            return None
        while i < n and buf[i] == 0xFF:
            i += 1
        if i >= n:
            return None
        marker = buf[i]
        i += 1
        if marker == 0xD8:
            return None
        if marker == 0xD9:
            return None
        if marker in JPEG_VALID_RST or marker == 0x01:
            continue
        if i + 2 > n:
            return None
        seg_len = struct.unpack_from(">H", buf, i)[0]
        if seg_len < 2 or i + seg_len > n:
            return None
        i += seg_len
        if marker == 0xDA:  # Start of Scan (SOS)
            return i
    return None


def max_valid_f1_end(
    clusters: Sequence[bytes],
    s1: int,
    max_frag_clusters: int,
    header_set: set[int],
    claimed: set[int],
) -> int:
    """Lossless forward bound: last cluster index e1 reachable from s1 without illegal markers."""
    limit = min(len(clusters) - 1, s1 + max_frag_clusters - 1)
    head_buf = bytearray()
    sos_end: Optional[int] = None
    last_ok = s1
    prev_ended_ff = False

    for c_idx in range(s1, limit + 1):
        if c_idx != s1 and (c_idx in claimed or c_idx in header_set):
            break
        blk = clusters[c_idx]
        if sos_end is None:
            head_buf.extend(blk)
            sos_end = _find_sos_end(bytes(head_buf))
            if sos_end is None:
                if len(head_buf) > 65536:
                    break
                last_ok = c_idx
                continue
            rem_start = sos_end - (len(head_buf) - len(blk))
            if not _validate_entropy_bytes(blk, max(0, rem_start)):
                break
            prev_ended_ff = blk.endswith(b"\xff")
            last_ok = c_idx
        else:
            if prev_ended_ff:
                if blk and blk[0] not in JPEG_STANDALONE_OR_STUFF:
                    break
                start_chk = 1
            else:
                start_chk = 0
            if not _validate_entropy_bytes(blk, start_chk):
                break
            prev_ended_ff = blk.endswith(b"\xff")
            last_ok = c_idx
    return last_ok


def min_valid_f2_start(
    clusters: Sequence[bytes],
    e2: int,
    eoi_end: int,
    max_frag_clusters: int,
    header_set: set[int],
    claimed: set[int],
) -> int:
    """Lossless backward bound: earliest cluster index s2 that can end cleanly at e2:eoi_end."""
    tail_prefix = clusters[e2][: eoi_end - 2]
    if not _validate_entropy_bytes(tail_prefix, 0):
        return e2
    earliest = e2
    next_starts_valid_after_ff = (len(tail_prefix) > 0 and tail_prefix[0] in JPEG_STANDALONE_OR_STUFF)
    lower = max(0, e2 - max_frag_clusters + 1)

    for c_idx in range(e2 - 1, lower - 1, -1):
        if c_idx in claimed or c_idx in header_set:
            break
        blk = clusters[c_idx]
        if blk.endswith(b"\xff") and not next_starts_valid_after_ff:
            break
        if not _validate_entropy_bytes(blk, 0):
            break
        earliest = c_idx
        next_starts_valid_after_ff = len(blk) > 0 and blk[0] in JPEG_STANDALONE_OR_STUFF
    return earliest


def fast_validate_jpeg(data: bytes) -> bool:
    """Fast structural JPEG validation prior to invoking libjpeg."""
    if len(data) < 64 or not data.startswith(JPEG_SOI) or not data.endswith(JPEG_EOI):
        return False
    sos_end = _find_sos_end(data)
    if sos_end is None or sos_end >= len(data) - 2:
        return False
    # Check that there is no premature EOI inside entropy scan data
    body = data[sos_end:-2]
    pos = body.find(JPEG_EOI)
    if pos != -1:
        return False
    return _validate_entropy_bytes(body, 0)


def compute_continuity_score(img_rgb: np.ndarray) -> float:
    """CED-inspired adjacent-row RGB discontinuity score (lower = smoother/more natural)."""
    arr = img_rgb.astype(np.float32)
    if arr.shape[0] < 6:
        return 1.0
    row_diff = np.mean(np.linalg.norm(arr[1:] - arr[:-1], axis=2), axis=1)
    global_med = float(np.median(row_diff))
    global_ratio = float(np.max(row_diff) / (global_med + 1.0))

    n = len(row_diff)
    local_ratios = np.empty(n, dtype=np.float32)
    for y in range(n):
        nbrs = [row_diff[j] for j in (y - 2, y - 1, y + 1, y + 2) if 0 <= j < n]
        local_med = float(np.median(nbrs)) if nbrs else global_med
        local_ratios[y] = row_diff[y] / (local_med + 1.0)
    local_ratio = float(np.max(local_ratios))
    return 0.5 * local_ratio + 0.5 * global_ratio


def _decode_and_score(data: bytes) -> Optional[float]:
    try:
        with Image.open(io.BytesIO(data)) as im:
            rgb = im.convert("RGB")
            rgb.load()
            arr = np.asarray(rgb)
            return compute_continuity_score(arr)
    except Exception:
        return None


def carve_oobgc(
    disk_bytes: bytes,
    cluster_size: int = 4096,
    max_gap: int = 32,
    max_frag_clusters: int = 16,
    max_file_clusters: int = 32,
    mode: str = "oobgc_full",
    use_pruning: bool = True,
) -> OOBGCResult:
    """Run one of: 'contiguous', 'in_order_bgc', 'oobgc_struct', 'oobgc_full'.

    Returns recovered JPEGs along with exact candidate/decode/latency telemetry.
    """
    t0 = time.perf_counter()
    clusters = split_clusters(disk_bytes, cluster_size)
    headers, footers = find_jpeg_anchors(clusters)
    header_set = set(headers)
    claimed: set[int] = set()
    carved: List[OOBGCCarvedObject] = []

    total_cands = 0
    pruned_syntax = 0
    decodes = 0

    # Phase 1: shared contiguous carving pass
    for s1 in headers:
        if s1 in claimed:
            continue
        limit = min(len(clusters) - 1, s1 + max_file_clusters - 1)
        for e2 in range(s1, limit + 1):
            if e2 != s1 and (e2 in claimed or e2 in header_set):
                break
            if e2 not in footers:
                continue
            found_this = False
            for eoi_end in footers[e2]:
                blob = b"".join(clusters[s1:e2]) + clusters[e2][:eoi_end]
                total_cands += 1
                if not fast_validate_jpeg(blob):
                    pruned_syntax += 1
                    continue
                decodes += 1
                score = _decode_and_score(blob)
                if score is not None:
                    carved.append(
                        OOBGCCarvedObject(
                            header_cluster=s1,
                            footer_cluster=e2,
                            layout="contiguous",
                            gap_clusters=0,
                            e1=e2,
                            s2=e2,
                            size_bytes=len(blob),
                            sha256=hashlib.sha256(blob).hexdigest(),
                            continuity_score=round(score, 4),
                            candidates_checked=1,
                            libjpeg_decodes=1,
                            data=blob,
                        )
                    )
                    for c_idx in range(s1, e2 + 1):
                        claimed.add(c_idx)
                    found_this = True
                    break
            if found_this:
                break

    if mode == "contiguous":
        return OOBGCResult(
            algorithm="Contiguous",
            carved=carved,
            total_candidates=total_cands,
            pruned_by_syntax=pruned_syntax,
            libjpeg_decodes=decodes,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    # Phase 2: precompute lossless marker bounds (unless ablation disables pruning)
    allow_ooo = mode in ("oobgc_struct", "oobgc_full")
    pick_best_score = mode == "oobgc_full"

    e1_max_map: Dict[int, int] = {}
    s2_min_map: Dict[Tuple[int, int], int] = {}

    for s1 in headers:
        if s1 in claimed:
            continue
        if use_pruning:
            e1_max_map[s1] = max_valid_f1_end(clusters, s1, max_frag_clusters, header_set, claimed)
        else:
            e1_max_map[s1] = min(len(clusters) - 1, s1 + max_frag_clusters - 1)

    for e2, offs in footers.items():
        if e2 in claimed:
            continue
        for eoi_end in offs:
            if use_pruning:
                s2_min_map[(e2, eoi_end)] = min_valid_f2_start(
                    clusters, e2, eoi_end, max_frag_clusters, header_set, claimed
                )
            else:
                s2_min_map[(e2, eoi_end)] = max(0, e2 - max_frag_clusters + 1)

    # Phase 3: gap carving
    for s1 in headers:
        if s1 in claimed:
            continue
        best_obj: Optional[OOBGCCarvedObject] = None
        h_cands = 0
        h_decodes = 0
        max_e1 = e1_max_map[s1]

        footer_keys = sorted(
            [e2 for e2 in footers.keys() if e2 not in claimed and e2 != s1],
            key=lambda x: abs(x - s1),
        )

        stop_early = False
        for e2 in footer_keys:
            if stop_early:
                break
            if e2 < s1 and not allow_ooo:
                continue
            dist = abs(e2 - s1)
            if dist > max_gap + max_file_clusters:
                continue

            for eoi_end in footers[e2]:
                if stop_early:
                    break
                min_s2 = s2_min_map[(e2, eoi_end)]
                if e2 > s1:
                    # In-order bifragment (gap-first)
                    max_possible_gap = min(max_gap, e2 - s1 - 1)
                    for gap in range(1, max_possible_gap + 1):
                        if stop_early:
                            break
                        for e1 in range(s1, min(max_e1, e2 - gap - 1) + 1):
                            s2 = e1 + 1 + gap
                            if s2 < min_s2 or s2 > e2:
                                continue
                            len_f1 = e1 - s1 + 1
                            len_f2 = e2 - s2 + 1
                            if len_f1 + len_f2 > max_file_clusters:
                                continue
                            if any(c in claimed for c in range(s1, e1 + 1)) or any(
                                c in claimed for c in range(s2, e2 + 1)
                            ):
                                continue
                            blob = (
                                b"".join(clusters[s1 : e1 + 1])
                                + b"".join(clusters[s2:e2])
                                + clusters[e2][:eoi_end]
                            )
                            total_cands += 1
                            h_cands += 1
                            if not fast_validate_jpeg(blob):
                                pruned_syntax += 1
                                continue
                            decodes += 1
                            h_decodes += 1
                            score = _decode_and_score(blob)
                            if score is not None:
                                obj = OOBGCCarvedObject(
                                    header_cluster=s1,
                                    footer_cluster=e2,
                                    layout="in_order",
                                    gap_clusters=gap,
                                    e1=e1,
                                    s2=s2,
                                    size_bytes=len(blob),
                                    sha256=hashlib.sha256(blob).hexdigest(),
                                    continuity_score=round(score, 4),
                                    candidates_checked=h_cands,
                                    libjpeg_decodes=h_decodes,
                                    data=blob,
                                )
                                if best_obj is None or score < best_obj.continuity_score:
                                    best_obj = obj
                                if not pick_best_score:
                                    stop_early = True
                                    break
                else:
                    # Out-of-order / inverted bifragment (longest-first)
                    for e1 in range(max_e1, s1 - 1, -1):
                        if stop_early:
                            break
                        for s2 in range(min_s2, e2 + 1):
                            len_f1 = e1 - s1 + 1
                            len_f2 = e2 - s2 + 1
                            if len_f1 + len_f2 > max_file_clusters:
                                continue
                            gap = s1 - e2 - 1
                            if gap < 0 or gap > max_gap:
                                continue
                            if any(c in claimed for c in range(s1, e1 + 1)) or any(
                                c in claimed for c in range(s2, e2 + 1)
                            ):
                                continue
                            blob = (
                                b"".join(clusters[s1 : e1 + 1])
                                + b"".join(clusters[s2:e2])
                                + clusters[e2][:eoi_end]
                            )
                            total_cands += 1
                            h_cands += 1
                            if not fast_validate_jpeg(blob):
                                pruned_syntax += 1
                                continue
                            decodes += 1
                            h_decodes += 1
                            score = _decode_and_score(blob)
                            if score is not None:
                                obj = OOBGCCarvedObject(
                                    header_cluster=s1,
                                    footer_cluster=e2,
                                    layout="out_of_order",
                                    gap_clusters=gap,
                                    e1=e1,
                                    s2=s2,
                                    size_bytes=len(blob),
                                    sha256=hashlib.sha256(blob).hexdigest(),
                                    continuity_score=round(score, 4),
                                    candidates_checked=h_cands,
                                    libjpeg_decodes=h_decodes,
                                    data=blob,
                                )
                                if best_obj is None or score < best_obj.continuity_score:
                                    best_obj = obj
                                if not pick_best_score:
                                    stop_early = True
                                    break

        if best_obj is not None:
            best_obj.candidates_checked = h_cands
            best_obj.libjpeg_decodes = h_decodes
            carved.append(best_obj)
            for c_idx in range(best_obj.header_cluster, best_obj.e1 + 1):
                claimed.add(c_idx)
            for c_idx in range(best_obj.s2, best_obj.footer_cluster + 1):
                claimed.add(c_idx)

    name_map = {
        "in_order_bgc": "In-Order BGC",
        "oobgc_struct": "OOBGC-StructOnly",
        "oobgc_full": "OOBGC-Full" if use_pruning else "OOBGC-NoPrune",
    }
    return OOBGCResult(
        algorithm=name_map.get(mode, mode),
        carved=carved,
        total_candidates=total_cands,
        pruned_by_syntax=pruned_syntax,
        libjpeg_decodes=decodes,
        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )

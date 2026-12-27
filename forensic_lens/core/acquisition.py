"""Evidence Acquisition & Integrity Verification Module.

Implements forensically sound read-only hashing (MD5 + SHA-256),
block-level dd-style working copy creation, post-copy verification,
and JSON chain-of-custody logging.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

CHUNK_SIZE = 1 << 20  # 1 MiB streaming buffer
DEFAULT_TZ = timezone(timedelta(hours=8))


@dataclass
class HashResult:
    md5: str
    sha256: str
    size_bytes: int
    elapsed_sec: float
    throughput_mbs: float


@dataclass
class AcquisitionRecord:
    case_id: str
    examiner: str
    timestamp: str
    source_path: str
    source_name: str
    work_copy_path: str
    size_bytes: int
    source_md5: str
    source_sha256: str
    copy_md5: str
    copy_sha256: str
    verified: bool
    hash_elapsed_sec: float
    copy_elapsed_sec: float
    verify_elapsed_sec: float
    copy_throughput_mbs: float


def compute_hashes(
    path: str,
    chunk_size: int = CHUNK_SIZE,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> HashResult:
    """Compute MD5 and SHA-256 in a single streaming read pass."""
    size = os.path.getsize(path)
    md5_h = hashlib.md5()
    sha_h = hashlib.sha256()
    read_bytes = 0
    t0 = time.perf_counter()
    with open(path, "rb") as f:
        while True:
            buf = f.read(chunk_size)
            if not buf:
                break
            md5_h.update(buf)
            sha_h.update(buf)
            read_bytes += len(buf)
            if progress_cb:
                progress_cb(read_bytes, size)
    elapsed = max(time.perf_counter() - t0, 1e-9)
    mbs = (read_bytes / (1024 * 1024)) / elapsed
    return HashResult(
        md5=md5_h.hexdigest(),
        sha256=sha_h.hexdigest(),
        size_bytes=read_bytes,
        elapsed_sec=round(elapsed, 4),
        throughput_mbs=round(mbs, 2),
    )


def create_working_copy(
    src_path: str,
    dst_path: str,
    chunk_size: int = CHUNK_SIZE,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> tuple[int, float]:
    """Create a byte-for-byte working copy using fixed-size blocks."""
    os.makedirs(os.path.dirname(os.path.abspath(dst_path)), exist_ok=True)
    size = os.path.getsize(src_path)
    copied = 0
    t0 = time.perf_counter()
    with open(src_path, "rb") as fi, open(dst_path, "xb") as fo:
        while True:
            buf = fi.read(chunk_size)
            if not buf:
                break
            fo.write(buf)
            copied += len(buf)
            if progress_cb:
                progress_cb(copied, size)
    elapsed = max(time.perf_counter() - t0, 1e-9)
    return copied, round(elapsed, 4)


def acquire_evidence(
    src_path: str,
    work_dir: str,
    case_id: str = "CASE-2026-001",
    examiner: str = "Examiner",
    work_copy_name: str = "work_copy.dd",
    save_log: bool = True,
) -> AcquisitionRecord:
    """Execute full acquisition: hash original -> copy -> verify copy -> log."""
    os.makedirs(work_dir, exist_ok=True)
    if os.path.basename(work_copy_name) != work_copy_name or work_copy_name.lower() == "acquisition_log.json":
        raise ValueError("Choose a simple working-copy filename.")
    if os.listdir(work_dir):
        raise FileExistsError("Output folder must be empty. Choose a new case folder.")
    work_path = os.path.join(work_dir, work_copy_name)

    src_hash = compute_hashes(src_path)
    copied, copy_elapsed = create_working_copy(src_path, work_path)
    copy_hash = compute_hashes(work_path)

    verified = (
        copied == src_hash.size_bytes == copy_hash.size_bytes
        and copy_hash.md5 == src_hash.md5
        and copy_hash.sha256 == src_hash.sha256
    )
    copy_mbs = round((copied / (1024 * 1024)) / max(copy_elapsed, 1e-9), 2)

    record = AcquisitionRecord(
        case_id=case_id,
        examiner=examiner,
        timestamp=datetime.now(DEFAULT_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8"),
        source_path=os.path.abspath(src_path),
        source_name=os.path.basename(src_path),
        work_copy_path=os.path.abspath(work_path),
        size_bytes=src_hash.size_bytes,
        source_md5=src_hash.md5,
        source_sha256=src_hash.sha256,
        copy_md5=copy_hash.md5,
        copy_sha256=copy_hash.sha256,
        verified=verified,
        hash_elapsed_sec=src_hash.elapsed_sec,
        copy_elapsed_sec=copy_elapsed,
        verify_elapsed_sec=copy_hash.elapsed_sec,
        copy_throughput_mbs=copy_mbs,
    )

    if save_log:
        log_path = os.path.join(work_dir, "acquisition_log.json")
        with open(log_path, "x", encoding="utf-8") as f:
            json.dump(asdict(record), f, indent=2, ensure_ascii=False)

    return record

"""Deleted-File Recovery & Type-Aware Integrity Validation Module."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
from dataclasses import asdict, dataclass
from typing import Dict, List, Tuple

from PIL import Image

try:
    import pytsk3

    HAS_TSK = True
except ImportError:
    HAS_TSK = False

from .filesystem import list_directory_tree


@dataclass
class RecoveredFile:
    original_path: str
    recovered_name: str
    output_path: str
    expected_size: int
    recovered_size: int
    sha256: str
    verdict: str  # "OK", "CORRUPT", "EMPTY"
    detail: str

    def to_dict(self) -> Dict:
        return asdict(self)


def validate_file_content(name: str, data: bytes) -> Tuple[str, str]:
    """Validate recovered bytes using format-aware structural checks."""
    if not data:
        return "EMPTY", "zero bytes recovered"

    ext = os.path.splitext(name.lower())[1]
    if ext in (".jpg", ".jpeg"):
        has_soi = data.startswith(b"\xff\xd8\xff")
        has_eoi = b"\xff\xd9" in data[-64:] or data.endswith(b"\xff\xd9")
        if not has_soi:
            return "CORRUPT", "missing JPEG SOI (FF D8 FF)"
        if not has_eoi:
            return "CORRUPT", "missing JPEG EOI (FF D9)"
        try:
            with Image.open(io.BytesIO(data)) as im:
                im.load()
                return "OK", f"valid JPEG ({im.width}x{im.height}, {im.mode})"
        except Exception as exc:
            return "CORRUPT", f"JPEG decode error: {exc}"

    if ext == ".pdf":
        has_hdr = data.startswith(b"%PDF-")
        has_eof = b"%%EOF" in data[-128:]
        if has_hdr and has_eof:
            return "OK", "valid PDF header and %%EOF marker"
        return "CORRUPT", f"PDF check failed (hdr={has_hdr}, eof={has_eof})"

    if ext in (".csv", ".txt", ".log", ".ini", ".cfg"):
        printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
        ratio = printable / len(data)
        response = re.search(rb"HTTP/1\.[01] [0-9]{3} ", data)
        if ext == ".csv" and response and response.start() > 0:
            return "CORRUPT", f"possible HTTP overwrite at byte {response.start()} (printable={ratio:.1%})"
        if ratio >= 0.90:
            return "OK", f"printable ASCII text ({ratio:.1%})"
        return "CORRUPT", f"low printable ratio ({ratio:.1%})"

    return "UNCHECKED", f"no validator for {ext or 'unknown extension'}"


def recover_deleted_files(
    image_path: str,
    out_dir: str,
    save_manifest: bool = True,
) -> List[RecoveredFile]:
    """Recover all deleted non-directory entries via TSK and validate each output."""
    if not HAS_TSK:
        raise RuntimeError("pytsk3 is required for deleted-file recovery.")

    os.makedirs(out_dir, exist_ok=True)
    fs = pytsk3.FS_Info(pytsk3.Img_Info(image_path))
    entries = list_directory_tree(image_path, include_virtual=False)
    deleted_files = [e for e in entries if e.is_deleted and not e.is_dir and e.size_bytes > 0]

    recovered: List[RecoveredFile] = []
    for entry in deleted_files:
        name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", entry.name).rstrip(" .") or "unnamed"
        stem, ext = os.path.splitext(name)
        base = "recovered_" + stem[:100]
        safe_name = base + ext[:16]
        suffix = 0
        while os.path.lexists(os.path.join(out_dir, safe_name)):
            suffix += 1
            safe_name = f"{base}_{suffix}{ext[:16]}"
        out_path = os.path.join(out_dir, safe_name)
        data = b""
        try:
            fobj = fs.open_meta(inode=entry.inode)
            if fobj.info.meta and fobj.info.meta.size > 0:
                offset = 0
                remaining = int(fobj.info.meta.size)
                chunks = []
                while remaining > 0:
                    chunk = fobj.read_random(offset, min(remaining, 1 << 20))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    offset += len(chunk)
                    remaining -= len(chunk)
                data = b"".join(chunks)
        except Exception as exc:
            recovered.append(
                RecoveredFile(
                    original_path=entry.path,
                    recovered_name=safe_name,
                    output_path=out_path,
                    expected_size=entry.size_bytes,
                    recovered_size=0,
                    sha256="",
                    verdict="CORRUPT",
                    detail=f"TSK read error: {exc}",
                )
            )
            continue

        with open(out_path, "xb") as fo:
            fo.write(data)

        sha = hashlib.sha256(data).hexdigest()
        verdict, detail = validate_file_content(entry.name, data)
        if data and len(data) != entry.size_bytes:
            verdict, detail = "CORRUPT", f"short read: {len(data)} of {entry.size_bytes} bytes"
        recovered.append(
            RecoveredFile(
                original_path=entry.path,
                recovered_name=safe_name,
                output_path=out_path,
                expected_size=entry.size_bytes,
                recovered_size=len(data),
                sha256=sha,
                verdict=verdict,
                detail=detail,
            )
        )

    if save_manifest:
        manifest_path = os.path.join(os.path.dirname(os.path.abspath(out_dir)), "recovery_manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump([r.to_dict() for r in recovered], f, indent=2, ensure_ascii=False)

    return recovered

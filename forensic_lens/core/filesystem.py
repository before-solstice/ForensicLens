"""File-System Identification, BPB Parsing, Directory Traversal & Attribute Decoder.

Provides dual-verification:
  1. Independent raw FAT16 boot-sector (BPB) and 32-byte directory entry parser.
  2. Cross-validation with The Sleuth Kit (pytsk3) when available.
"""

from __future__ import annotations

import os
import struct
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

try:
    import pytsk3

    HAS_TSK = True
except ImportError:
    HAS_TSK = False

SECTOR_SIZE = 512
DEFAULT_TZ = timezone(timedelta(hours=8))

ATTR_FLAGS = [
    (0x01, "RO"),
    (0x02, "HIDDEN"),
    (0x04, "SYSTEM"),
    (0x08, "VOLUME"),
    (0x10, "DIR"),
    (0x20, "ARCHIVE"),
]


@dataclass
class BPBInfo:
    oem_name: str
    bytes_per_sector: int
    sectors_per_cluster: int
    reserved_sectors: int
    num_fats: int
    root_entries: int
    total_sectors: int
    media_descriptor: str
    fat_size_sectors: int
    volume_serial: str
    volume_label: str
    fs_type_string: str
    boot_signature: str
    root_dir_start_sector: int
    root_dir_sectors: int
    data_start_sector: int
    data_clusters: int
    inferred_fat_type: str
    cluster_size_bytes: int
    tsk_ftype: Optional[int] = None
    tsk_block_size: Optional[int] = None
    tsk_block_count: Optional[int] = None
    tsk_agreement: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DirectoryEntry:
    path: str
    name: str
    is_dir: bool
    is_deleted: bool
    size_bytes: int
    inode: Optional[int]
    mtime: str
    ctime: str
    atime: str
    mtime_epoch: int
    ctime_epoch: int
    atime_epoch: int
    is_virtual: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RawFatEntry:
    slot_index: int
    short_name: str
    long_name: str
    attr_hex: str
    attributes: List[str]
    is_deleted: bool
    is_hidden: bool
    is_system: bool
    first_cluster: int
    size_bytes: int
    preview: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _fmt_ts(epoch: Optional[int]) -> str:
    if not epoch:
        return "-"
    try:
        return datetime.fromtimestamp(int(epoch), DEFAULT_TZ).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError, OverflowError):
        return str(epoch)


def _decode_attr(attr: int) -> List[str]:
    return [label for bit, label in ATTR_FLAGS if attr & bit]


def parse_bpb(image_path: str, cross_check_tsk: bool = True) -> BPBInfo:
    """Parse FAT12/16 BPB directly from sector 0 and optionally cross-check via TSK."""
    with open(image_path, "rb") as f:
        sec = f.read(SECTOR_SIZE)
    if len(sec) < SECTOR_SIZE:
        raise ValueError(f"Image too small ({len(sec)} bytes) to contain a 512-byte boot sector.")

    oem = sec[3:11].decode("ascii", errors="replace").strip()
    bps = struct.unpack_from("<H", sec, 11)[0]
    spc = sec[13]
    reserved = struct.unpack_from("<H", sec, 14)[0]
    nfats = sec[16]
    root_entries = struct.unpack_from("<H", sec, 17)[0]
    tot16 = struct.unpack_from("<H", sec, 19)[0]
    media = sec[21]
    fat16 = struct.unpack_from("<H", sec, 22)[0]
    tot32 = struct.unpack_from("<I", sec, 32)[0]
    total_sectors = tot16 if tot16 != 0 else tot32
    serial = struct.unpack_from("<I", sec, 39)[0]
    label = sec[43:54].decode("ascii", errors="replace").strip()
    fs_type = sec[54:62].decode("ascii", errors="replace").strip()
    sig = f"{sec[510]:02X}{sec[511]:02X}"

    if (sig != "55AA" or bps not in (512, 1024, 2048, 4096)
            or spc not in (1, 2, 4, 8, 16, 32, 64, 128)
            or not all((reserved, nfats, fat16, root_entries, total_sectors))):
        raise ValueError("Expected a FAT12/16 volume starting at offset 0. Invalid boot sector.")
    if os.path.getsize(image_path) < total_sectors * bps:
        raise ValueError("Truncated image: smaller than the BPB volume size.")

    root_dir_start = reserved + nfats * fat16
    root_dir_sectors = ((root_entries * 32) + (bps - 1)) // bps if bps else 0
    data_start = root_dir_start + root_dir_sectors
    data_sectors = max(0, total_sectors - data_start)
    data_clusters = data_sectors // spc if spc else 0

    if data_clusters < 4085:
        inferred = "FAT12"
    elif data_clusters < 65525:
        inferred = "FAT16"
    else:
        raise ValueError("FAT32 is unsupported. Select a FAT12/16 volume.")
    bits = 12 if inferred == "FAT12" else 16
    if data_clusters == 0 or (data_clusters + 2) * bits > fat16 * bps * 8:
        raise ValueError("Inconsistent data area or FAT size.")

    info = BPBInfo(
        oem_name=oem,
        bytes_per_sector=bps,
        sectors_per_cluster=spc,
        reserved_sectors=reserved,
        num_fats=nfats,
        root_entries=root_entries,
        total_sectors=total_sectors,
        media_descriptor=f"0x{media:02X}",
        fat_size_sectors=fat16,
        volume_serial=f"{serial:08X}",
        volume_label=label,
        fs_type_string=fs_type,
        boot_signature=sig,
        root_dir_start_sector=root_dir_start,
        root_dir_sectors=root_dir_sectors,
        data_start_sector=data_start,
        data_clusters=data_clusters,
        inferred_fat_type=inferred,
        cluster_size_bytes=bps * spc,
    )

    if cross_check_tsk and HAS_TSK:
        fs = pytsk3.FS_Info(pytsk3.Img_Info(image_path))
        info.tsk_ftype = int(fs.info.ftype)
        info.tsk_block_size = int(fs.info.block_size)
        info.tsk_block_count = int(fs.info.block_count)
        tsk_type = pytsk3.TSK_FS_TYPE_FAT16 if inferred == "FAT16" else pytsk3.TSK_FS_TYPE_FAT12
        info.tsk_agreement = (
            info.tsk_block_size == bps
            and info.tsk_block_count == total_sectors
            and info.tsk_ftype == tsk_type
        )

    return info


def read_fat_table(image_path: str, bpb: BPBInfo) -> List[int]:
    """Read the first FAT, including packed FAT12 entries."""
    fat_offset = bpb.reserved_sectors * bpb.bytes_per_sector
    count = bpb.data_clusters + 2
    fat_bytes_len = (count * 3 + 1) // 2 if bpb.inferred_fat_type == "FAT12" else count * 2
    with open(image_path, "rb") as f:
        f.seek(fat_offset)
        raw = f.read(fat_bytes_len)
    if len(raw) != fat_bytes_len:
        raise ValueError("Truncated FAT")
    if bpb.inferred_fat_type == "FAT12":
        table = []
        for i in range(count):
            word = struct.unpack_from("<H", raw, i * 3 // 2)[0]
            table.append(word >> 4 if i % 2 else word & 0xfff)
        return table
    return list(struct.unpack(f"<{count}H", raw[: count * 2]))


def offset_to_cluster(offset: int, bpb: BPBInfo) -> Optional[int]:
    """Convert an absolute byte offset to its FAT data cluster number (>= 2)."""
    sector = offset // bpb.bytes_per_sector
    if not bpb.data_start_sector <= sector < bpb.data_start_sector + bpb.data_clusters * bpb.sectors_per_cluster:
        return None
    return (sector - bpb.data_start_sector) // bpb.sectors_per_cluster + 2


def cluster_to_offset(cluster: int, bpb: BPBInfo) -> int:
    """Convert a FAT data cluster number (>= 2) to its byte offset."""
    return (bpb.data_start_sector + (cluster - 2) * bpb.sectors_per_cluster) * bpb.bytes_per_sector


def is_cluster_free(cluster: Optional[int], fat: List[int]) -> Optional[bool]:
    if cluster is None or cluster < 2 or cluster >= len(fat):
        return None
    return fat[cluster] == 0


def list_directory_tree(image_path: str, include_virtual: bool = True) -> List[DirectoryEntry]:
    """Recursively list all entries (including deleted 0xE5 entries) via TSK."""
    if not HAS_TSK:
        raise RuntimeError("pytsk3 is required for TSK directory traversal.")

    fs = pytsk3.FS_Info(pytsk3.Img_Info(image_path))
    entries: List[DirectoryEntry] = []

    visited = {int(fs.info.root_inum)}

    def walk(directory, prefix: str) -> None:
        for entry in directory:
            raw_name = entry.info.name.name
            if not raw_name:
                continue
            name = raw_name.decode("utf-8", errors="replace")
            if name in (".", ".."):
                continue

            meta = entry.info.meta
            flags = entry.info.name.flags
            is_deleted = bool(flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
            is_dir = bool(meta and meta.type == pytsk3.TSK_FS_META_TYPE_DIR)
            is_virtual = name.startswith("$")
            if is_virtual and not include_virtual:
                continue

            full_path = f"{prefix}/{name}" if prefix else f"/{name}"
            mtime = int(meta.mtime) if meta and meta.mtime else 0
            ctime = int(meta.crtime) if meta and getattr(meta, "crtime", 0) else 0
            atime = int(meta.atime) if meta and meta.atime else 0
            size = int(meta.size) if meta else 0
            inode = int(entry.info.name.meta_addr) if entry.info.name.meta_addr is not None else None

            entries.append(
                DirectoryEntry(
                    path=full_path,
                    name=name,
                    is_dir=is_dir,
                    is_deleted=is_deleted,
                    size_bytes=size,
                    inode=inode,
                    mtime=_fmt_ts(mtime),
                    ctime=_fmt_ts(ctime),
                    atime=_fmt_ts(atime),
                    mtime_epoch=mtime,
                    ctime_epoch=ctime,
                    atime_epoch=atime,
                    is_virtual=is_virtual,
                )
            )

            if is_dir and not is_deleted and not is_virtual and inode not in visited:
                visited.add(inode)
                walk(entry.as_directory(), full_path)

    walk(fs.open_dir("/"), "")
    return entries


def _decode_lfn_chunk(raw: bytes) -> str:
    part = raw[1:11] + raw[14:26] + raw[28:32]
    text = part.decode("utf-16-le", errors="ignore")
    return text.split("\x00", 1)[0].rstrip("\uffff")


def parse_raw_root_entries(image_path: str, bpb: Optional[BPBInfo] = None) -> List[RawFatEntry]:
    """Decode raw 32-byte FAT16 root-directory entries including attributes & LFN."""
    if bpb is None:
        bpb = parse_bpb(image_path, cross_check_tsk=False)

    root_off = bpb.root_dir_start_sector * bpb.bytes_per_sector
    root_len = bpb.root_dir_sectors * bpb.bytes_per_sector

    results: List[RawFatEntry] = []
    lfn_parts: List[str] = []

    with open(image_path, "rb") as f:
        f.seek(root_off)
        root_data = f.read(root_len)

        for idx in range(0, len(root_data), 32):
            rec = root_data[idx : idx + 32]
            if len(rec) < 32:
                break
            first = rec[0]
            if first == 0x00:
                break  # end of directory
            attr = rec[11]
            if attr == 0x0F:
                lfn_parts.insert(0, _decode_lfn_chunk(rec))
                continue

            is_deleted = first == 0xE5
            base_bytes = (b"_" + rec[1:8]) if is_deleted else rec[0:8]
            base = base_bytes.decode("ascii", errors="replace").strip()
            ext = rec[8:11].decode("ascii", errors="replace").strip()
            short_name = f"{base}.{ext}" if ext else base
            long_name = "".join(lfn_parts) if lfn_parts else short_name
            lfn_parts.clear()

            first_cluster = struct.unpack_from("<H", rec, 26)[0]
            size_bytes = struct.unpack_from("<I", rec, 28)[0]
            attr_labels = _decode_attr(attr)

            preview = ""
            if (attr & 0x02 or attr & 0x04) and not (attr & 0x10) and first_cluster >= 2 and size_bytes > 0:
                off = cluster_to_offset(first_cluster, bpb)
                f.seek(off)
                raw_content = f.read(min(size_bytes, 256))
                preview = "".join(chr(b) if 32 <= b < 127 or b in (10, 13) else "." for b in raw_content).strip()

            results.append(
                RawFatEntry(
                    slot_index=idx // 32,
                    short_name=short_name,
                    long_name=long_name,
                    attr_hex=f"0x{attr:02X}",
                    attributes=attr_labels,
                    is_deleted=is_deleted,
                    is_hidden=bool(attr & 0x02),
                    is_system=bool(attr & 0x04),
                    first_cluster=first_cluster,
                    size_bytes=size_bytes,
                    preview=preview,
                )
            )

    return results

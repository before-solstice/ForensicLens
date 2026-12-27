"""Keyword Search & File Slack-Space Analysis Module."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Sequence

try:
    import pytsk3

    HAS_TSK = True
except ImportError:
    HAS_TSK = False

from .filesystem import BPBInfo, is_cluster_free, list_directory_tree, offset_to_cluster, read_fat_table

DEFAULT_KEYWORDS = [
    "password",
    "credential",
    "bank_account",
    "acme-cloud",
    "CONFIDENTIAL",
    "svc_backup",
    "vpn_gateway",
    "upload",
]


@dataclass
class KeywordHit:
    keyword: str
    offset: int
    cluster: Optional[int]
    cluster_free: Optional[bool]
    context: str

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class SlackArtifact:
    file_path: str
    logical_size: int
    allocated_size: int
    slack_bytes: int
    printable_ratio: float
    preview: str
    has_non_zero_data: bool
    raw_hex: str

    def to_dict(self) -> Dict:
        return asdict(self)


def _clean_ascii(raw: bytes) -> str:
    return "".join(c if c.isprintable() else "." for c in raw.decode("utf-8", errors="replace"))


def search_keywords(
    image_path: str,
    keywords: Sequence[str] = DEFAULT_KEYWORDS,
    bpb: Optional[BPBInfo] = None,
    context_radius: int = 40,
    max_hits_per_kw: int = 50,
) -> List[KeywordHit]:
    """Case-insensitive raw image keyword search with cluster allocation mapping."""
    terms = list(dict.fromkeys(kw for kw in keywords if kw))
    if not terms:
        return []
    needles = {kw: kw.encode("utf-8").lower() for kw in terms}
    fat = read_fat_table(image_path, bpb) if bpb else []
    hits = {kw: [] for kw in terms}
    next_pos = {kw: 0 for kw in terms}
    block = 4 << 20
    overlap = max(map(len, needles.values())) + context_radius
    with open(image_path, "rb") as f:
        base = 0
        while True:
            # Each block owns matches starting inside it. Read margins for context.
            start = max(0, base - context_radius)
            f.seek(start)
            data = f.read(base - start + block + overlap)
            if len(data) <= base - start:
                break
            lower = data.lower()
            for kw, needle in needles.items():
                pos = max(base, next_pos[kw]) - start
                while len(hits[kw]) < max_hits_per_kw:
                    idx = lower.find(needle, pos)
                    if idx < 0 or idx + start >= base + block:
                        break
                    offset = idx + start
                    pos = idx + len(needle)
                    next_pos[kw] = start + pos
                    context = _clean_ascii(data[max(0, idx-context_radius):pos+context_radius])
                    cluster = offset_to_cluster(offset, bpb) if bpb else None
                    hits[kw].append(KeywordHit(kw, offset, cluster, is_cluster_free(cluster, fat), context))
            base += block
            if start + len(data) <= base or all(len(v) >= max_hits_per_kw for v in hits.values()):
                break
    return [hit for group in hits.values() for hit in group]


def analyze_slack_space(image_path: str, bpb: BPBInfo) -> List[SlackArtifact]:
    """Inspect unused tail bytes (slack space) of live files via TSK slack reads."""
    if not HAS_TSK:
        raise RuntimeError("pytsk3 is required for slack-space analysis.")

    fs = pytsk3.FS_Info(pytsk3.Img_Info(image_path))
    entries = list_directory_tree(image_path, include_virtual=False)
    live_files = [e for e in entries if not e.is_deleted and not e.is_dir and e.size_bytes > 0]
    cluster_size = bpb.cluster_size_bytes

    artifacts: List[SlackArtifact] = []
    for entry in live_files:
        rem = entry.size_bytes % cluster_size
        if rem == 0:
            continue
        slack_len = cluster_size - rem
        alloc_size = entry.size_bytes + slack_len
        try:
            fobj = fs.open(entry.path)
            slack_bytes = fobj.read_random(
                entry.size_bytes,
                slack_len,
                flags=pytsk3.TSK_FS_FILE_READ_FLAG_SLACK,
            )
        except Exception as exc:
            raise RuntimeError(f"Cannot inspect slack of {entry.path}: {exc}") from exc
        if not slack_bytes:
            continue
        non_zero = any(b != 0 for b in slack_bytes)
        printable = sum(1 for b in slack_bytes if 32 <= b < 127 or b in (9, 10, 13))
        ratio = round(printable / len(slack_bytes), 3)
        artifacts.append(
            SlackArtifact(
                file_path=entry.path,
                logical_size=entry.size_bytes,
                allocated_size=alloc_size,
                slack_bytes=len(slack_bytes),
                printable_ratio=ratio,
                preview=_clean_ascii(slack_bytes).rstrip("."),
                has_non_zero_data=non_zero,
                raw_hex=slack_bytes.hex(),
            )
        )
    return artifacts

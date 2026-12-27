"""MAC Timestamp Timeline Reconstruction Module."""

from __future__ import annotations

import csv
import json
import os
from dataclasses import asdict, dataclass
from typing import Dict, List

from .filesystem import list_directory_tree


@dataclass
class TimelineEvent:
    timestamp: str
    epoch: int
    event_type: str  # "CREATED", "MODIFIED", "ACCESSED"
    state: str       # "LIVE", "DELETED"
    path: str
    size_bytes: int

    def to_dict(self) -> Dict:
        return asdict(self)


def build_timeline(image_path: str, include_accessed: bool = False) -> List[TimelineEvent]:
    """Build a chronologically sorted timeline from FAT MAC timestamps."""
    entries = list_directory_tree(image_path, include_virtual=False)
    events: List[TimelineEvent] = []

    for e in entries:
        if e.is_dir:
            continue
        state = "DELETED" if e.is_deleted else "LIVE"
        if e.ctime_epoch > 0:
            events.append(
                TimelineEvent(
                    timestamp=e.ctime,
                    epoch=e.ctime_epoch,
                    event_type="CREATED",
                    state=state,
                    path=e.path,
                    size_bytes=e.size_bytes,
                )
            )
        if e.mtime_epoch > 0:
            events.append(
                TimelineEvent(
                    timestamp=e.mtime,
                    epoch=e.mtime_epoch,
                    event_type="MODIFIED",
                    state=state,
                    path=e.path,
                    size_bytes=e.size_bytes,
                )
            )
        if include_accessed and e.atime_epoch > 0:
            events.append(
                TimelineEvent(
                    timestamp=e.atime,
                    epoch=e.atime_epoch,
                    event_type="ACCESSED",
                    state=state,
                    path=e.path,
                    size_bytes=e.size_bytes,
                )
            )

    events.sort(key=lambda ev: (ev.epoch, ev.path, ev.event_type))
    return events


def export_timeline_csv(events: List[TimelineEvent], csv_path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(csv_path)), exist_ok=True)
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["timestamp", "epoch", "event_type", "state", "path", "size_bytes"],
        )
        writer.writeheader()
        for ev in events:
            writer.writerow(ev.to_dict())


def export_timeline_json(events: List[TimelineEvent], json_path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(json_path)), exist_ok=True)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump([ev.to_dict() for ev in events], f, indent=2, ensure_ascii=False)

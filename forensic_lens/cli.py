"""ForensicLens Command-Line Interface.

Usage examples:
  python -m forensic_lens.cli pipeline --image samples/evidence_usb.dd --out ./case_out
  python -m forensic_lens.cli acquire --image samples/evidence_usb.dd --out ./case_out
  python -m forensic_lens.cli bpb --image ./case_out/work_copy.dd
  python -m forensic_lens.cli oobgc --image frag.dd --mode oobgc_full
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import asdict
from typing import Any, Dict

from .core.acquisition import acquire_evidence
from .core.artifacts import DEFAULT_KEYWORDS, analyze_slack_space, search_keywords
from .core.carving import carve_oobgc, carve_signatures
from .core.filesystem import list_directory_tree, parse_bpb, parse_raw_root_entries
from .core.recovery import recover_deleted_files
from .core.reporter import write_case_reports
from .core.timeline import build_timeline, export_timeline_csv, export_timeline_json


def run_pipeline(
    image_path: str,
    out_dir: str,
    case_id: str = "CASE-2026-001",
    examiner: str = "Examiner",
    keywords: list[str] | None = None,
) -> Dict[str, Any]:
    """Run the full end-to-end digital forensics pipeline and save reports."""
    os.makedirs(out_dir, exist_ok=True)
    timings: Dict[str, float] = {}

    t0 = time.perf_counter()
    acq = acquire_evidence(image_path, out_dir, case_id=case_id, examiner=examiner)
    timings["acquisition_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    if not acq.verified:
        raise ValueError("Integrity verification failed. Analysis stopped. Check acquisition_log.json.")
    work_img = acq.work_copy_path

    t0 = time.perf_counter()
    bpb = parse_bpb(work_img, cross_check_tsk=True)
    if not bpb.tsk_agreement:
        raise ValueError("FAT geometry unverified. Check pytsk3 and the input volume.")
    entries = list_directory_tree(work_img, include_virtual=True)
    raw_entries = parse_raw_root_entries(work_img, bpb=bpb)
    timings["filesystem_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

    t0 = time.perf_counter()
    recovered = recover_deleted_files(work_img, os.path.join(out_dir, "recovered"))
    timings["recovery_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

    t0 = time.perf_counter()
    carved = carve_signatures(work_img, os.path.join(out_dir, "carved"), bpb=bpb)
    timings["carving_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

    t0 = time.perf_counter()
    kw_hits = search_keywords(work_img, keywords=keywords or DEFAULT_KEYWORDS, bpb=bpb)
    slack = analyze_slack_space(work_img, bpb=bpb)
    timings["artifacts_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

    t0 = time.perf_counter()
    timeline = build_timeline(work_img, include_accessed=False)
    export_timeline_csv(timeline, os.path.join(out_dir, "timeline.csv"))
    export_timeline_json(timeline, os.path.join(out_dir, "timeline.json"))
    timings["timeline_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

    case_data: Dict[str, Any] = {
        "acquisition": asdict(acq),
        "bpb": bpb.to_dict(),
        "directory_entries": [e.to_dict() for e in entries],
        "raw_root_entries": [r.to_dict() for r in raw_entries],
        "recovered": [r.to_dict() for r in recovered],
        "carved": [c.to_dict() for c in carved],
        "keywords": keywords or DEFAULT_KEYWORDS,
        "keyword_hits": [k.to_dict() for k in kw_hits],
        "slack_artifacts": [s.to_dict() for s in slack],
        "timeline": [t.to_dict() for t in timeline],
        "timings_ms": timings,
    }
    report_paths = write_case_reports(case_data, out_dir)
    case_data["reports"] = report_paths
    return case_data


def _print_banner(title: str) -> None:
    print("=" * 72)
    print(f"  ForensicLens :: {title}")
    print("=" * 72)


def _run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ForensicLens Digital Forensics CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pipe = sub.add_parser("pipeline", help="Run full forensic investigation pipeline")
    p_pipe.add_argument("--image", required=True, help="Path to raw disk image (.dd)")
    p_pipe.add_argument("--out", default="./case_output", help="Output directory")
    p_pipe.add_argument("--keyword", action="append", help="Repeat to replace the default keyword list")
    p_pipe.add_argument("--case-id", default="CASE-2026-001")
    p_pipe.add_argument("--examiner", default="Examiner")

    p_acq = sub.add_parser("acquire", help="Hash original image & create verified copy")
    p_acq.add_argument("--image", required=True)
    p_acq.add_argument("--out", default="./case_output")

    p_bpb = sub.add_parser("bpb", help="Parse FAT BPB and cross-check with TSK")
    p_bpb.add_argument("--image", required=True)

    p_oobgc = sub.add_parser("oobgc", help="Run OOBGC fragmented JPEG carving")
    p_oobgc.add_argument("--image", required=True)
    p_oobgc.add_argument("--out", help="New or empty folder for recovered JPEGs and manifest")
    p_oobgc.add_argument("--cluster-size", type=int, default=4096)
    p_oobgc.add_argument(
        "--mode",
        choices=["contiguous", "in_order_bgc", "oobgc_struct", "oobgc_full"],
        default="oobgc_full",
    )
    p_oobgc.add_argument("--no-prune", action="store_true")

    args = parser.parse_args(argv)

    if args.cmd == "pipeline":
        _print_banner("END-TO-END PIPELINE")
        data = run_pipeline(args.image, args.out, case_id=args.case_id, examiner=args.examiner, keywords=args.keyword)
        acq = data["acquisition"]
        print(f"Evidence   : {acq['source_name']} ({acq['size_bytes']:,} bytes)")
        print(f"SHA-256    : {acq['source_sha256']}")
        print(f"Verified   : {'PASS' if acq['verified'] else 'FAIL'}")
        print(f"FileSystem : {data['bpb']['inferred_fat_type']} (TSK agreement: {data['bpb']['tsk_agreement']})")
        print(f"Recovered  : {len(data['recovered'])} deleted files")
        print(f"Carved     : {len(data['carved'])} objects")
        print(f"Keywords   : {len(data['keyword_hits'])} hits | Slack files: {len(data['slack_artifacts'])}")
        print(f"Timeline   : {len(data['timeline'])} events")
        print(f"Timings    : {json.dumps(data['timings_ms'])}")
        print(f"Reports    : {data['reports']['html']}")
        return 0 if acq["verified"] else 1

    if args.cmd == "acquire":
        rec = acquire_evidence(args.image, args.out)
        print(json.dumps(asdict(rec), indent=2))
        return 0 if rec.verified else 1

    if args.cmd == "bpb":
        info = parse_bpb(args.image, cross_check_tsk=True)
        print(json.dumps(info.to_dict(), indent=2))
        return 0

    if args.cmd == "oobgc":
        with open(args.image, "rb") as f:
            raw = f.read()
        res = carve_oobgc(raw, cluster_size=args.cluster_size, mode=args.mode, use_pruning=not args.no_prune)
        if args.out:
            os.makedirs(args.out, exist_ok=True)
            if os.listdir(args.out):
                raise FileExistsError("Choose an empty folder for OOBGC output.")
            manifest = {k: v for k, v in vars(res).items() if k != "carved"}
            manifest.update(cluster_size=args.cluster_size, carved=[])
            for obj in res.carved:
                name = f"jpeg_{obj.header_cluster:08d}.jpg"
                with open(os.path.join(args.out, name), "xb") as f:
                    f.write(obj.data)
                item = {k: v for k, v in vars(obj).items() if k != "data"}
                manifest["carved"].append(dict(item, filename=name))
            with open(os.path.join(args.out, "oobgc_manifest.json"), "x", encoding="utf8") as f:
                json.dump(manifest, f, indent=2)
        print(f"Algorithm  : {res.algorithm}")
        print(f"Carved     : {len(res.carved)} objects")
        print(f"Candidates : {res.total_candidates} (pruned by syntax: {res.pruned_by_syntax})")
        print(f"Decodes    : {res.libjpeg_decodes} | Elapsed: {res.elapsed_ms:.2f} ms")
        for obj in res.carved:
            print(
                f"  - hdr={obj.header_cluster} ftr={obj.footer_cluster} layout={obj.layout} "
                f"gap={obj.gap_clusters} score={obj.continuity_score:.3f} sha256={obj.sha256[:16]}"
            )
        return 0

    return 1


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ForensicLens: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

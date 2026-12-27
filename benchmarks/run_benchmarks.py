"""Time the entire pipeline and evaluate the shipped JPEG carver on S1-S4."""

from __future__ import annotations

import json
import platform
from importlib.metadata import version
import os
import sys
import tempfile
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from forensic_lens.cli import run_pipeline

from forensic_lens.demo import demo_image
from scenarios import benchmark_scenarios

LAB_IMAGE = demo_image()
OUT_DIR = os.path.join(ROOT, "benchmarks")
FIG_DIR = os.path.join(OUT_DIR, "figures")


def run_pipeline_benchmark(runs: int = 5) -> dict:
    os.makedirs(FIG_DIR, exist_ok=True)
    size_mb = os.path.getsize(LAB_IMAGE) / (1024 * 1024)
    all_timings = []
    wall = []
    last_data = None
    for _ in range(runs):
        with tempfile.TemporaryDirectory() as d:
            start = time.perf_counter()
            last_data = run_pipeline(LAB_IMAGE, d)
            elapsed = (time.perf_counter() - start) * 1000
            wall.append(round(elapsed, 3))
            stages = dict(last_data["timings_ms"])
            stages["report_and_overhead_ms"] = round(elapsed - sum(stages.values()), 3)
            all_timings.append(stages)

    keys = list(all_timings[0].keys())
    mean_ms = {k: round(float(np.mean([t[k] for t in all_timings])), 2) for k in keys}
    total_ms = round(float(np.mean(wall)), 2)


    return {
        "image_name": os.path.basename(LAB_IMAGE),
        "image_size_bytes": os.path.getsize(LAB_IMAGE),
        "image_size_mib": round(size_mb, 2),
        "runs": runs,
        "mean_stage_ms": mean_ms,
        "total_mean_ms": total_ms,
        "overall_throughput_mib_s": round(size_mb / max(total_ms / 1000.0, 1e-6), 2),
        "wall_ms": wall,
        "stage_runs": all_timings,
        "median_ms": round(float(np.median(wall)), 2),
        "std_ms": round(float(np.std(wall, ddof=1)), 2),
        "system": platform.platform(),
        "python": platform.python_version(),
        "packages": {name: version(name) for name in ("pytsk3", "numpy", "pillow", "matplotlib")},
        "recovered_count": len(last_data["recovered"]),
        "carved_count": len(last_data["carved"]),
        "keyword_hits": len(last_data["keyword_hits"]),
        "timeline_events": len(last_data["timeline"]),
    }


def make_charts(pipe_bench: dict) -> None:
    # Chart 1: Pipeline stage latency breakdown (horizontal bar chart)
    stages = [
        ("Acquisition\n(MD5+SHA256+dd)", pipe_bench["mean_stage_ms"]["acquisition_ms"]),
        ("File System\n(BPB+TSK+Raw)", pipe_bench["mean_stage_ms"]["filesystem_ms"]),
        ("Deleted Recovery\n(+Validation)", pipe_bench["mean_stage_ms"]["recovery_ms"]),
        ("Signature Carving\n(JPEG/PDF/PNG/ZIP)", pipe_bench["mean_stage_ms"]["carving_ms"]),
        ("Artifacts & Slack\n(8 Keywords)", pipe_bench["mean_stage_ms"]["artifacts_ms"]),
        ("Timeline\n(CSV/JSON)", pipe_bench["mean_stage_ms"]["timeline_ms"]),
        ("Reports + overhead", pipe_bench["mean_stage_ms"]["report_and_overhead_ms"]),
    ]
    labels = [s[0] for s in stages][::-1]
    vals = [s[1] for s in stages][::-1]
    colors = ["#327a82"] * 6 + ["#14375c"]

    fig, ax = plt.subplots(figsize=(7.4, 3.6), dpi=180)
    bars = ax.barh(labels, vals, color=colors, height=0.58)
    ax.set_xlabel("Mean Execution Time (ms) — 32 MiB FAT16 Image (5 runs)", fontsize=9)
    ax.set_title("ForensicLens End-to-End Pipeline Stage Latency", fontsize=11, fontweight="bold", pad=10)
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)
    for bar, v in zip(bars, vals):
        ax.text(v + max(vals) * 0.02, bar.get_y() + bar.get_height() / 2, f"{v:.1f} ms", va="center", fontsize=8.5)
    ax.set_xlim(0, max(vals) * 1.22)
    plt.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "pipeline_latency.png"))
    plt.close(fig)

    oobgc = pipe_bench["fragmentation"]
    sc_keys = ["S1", "S2", "S3", "S4"]
    sc_labels = ["S1\nContiguous", "S2\nIn-Order\n(g=1..24)", "S3\nMixed &\nInverted", "S4\nDecoy\nStress"]
    algos = ["Contiguous", "In-Order BGC", "OOBGC-StructOnly", "OOBGC-Full"]
    palette = ["#94a3b8", "#f59e0b", "#0ea5e9", "#16a34a"]

    x = np.arange(len(sc_keys))
    w = 0.19
    fig, ax = plt.subplots(figsize=(7.4, 3.6), dpi=180)
    for i, algo in enumerate(algos):
        rates = []
        for sk in sc_keys:
            rows = oobgc["scenarios"][sk]["results"]
            match = next((r for r in rows if r["algorithm"] == algo), None)
            rates.append(match["recovery_rate_pct"] if match else 0.0)
        bars = ax.bar(x + (i - 1.5) * w, rates, width=w, label=algo, color=palette[i])
        for b, r in zip(bars, rates):
            if r > 0:
                ax.text(b.get_x() + b.get_width() / 2, r + 1.8, f"{r:.0f}%", ha="center", va="bottom", fontsize=6.5)

    ax.set_xticks(x)
    ax.set_xticklabels(sc_labels, fontsize=8.5)
    ax.set_ylabel("Exact SHA-256 Recovery Rate (%)", fontsize=9)
    ax.set_ylim(0, 118)
    ax.set_title("Fragmentation Gap Carving Recovery Rate (S1–S4)", fontsize=11, fontweight="bold", pad=10)
    ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.22), fontsize=8, frameon=False)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_axisbelow(True)
    plt.tight_layout()
    fig.savefig(os.path.join(FIG_DIR, "oobgc_recovery.png"), bbox_inches="tight")
    plt.close(fig)



def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    pipe_bench = run_pipeline_benchmark()
    pipe_bench["fragmentation"] = benchmark_scenarios()
    make_charts(pipe_bench)
    out_json = os.path.join(OUT_DIR, "benchmark_results.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(pipe_bench, f, indent=2)
    print(json.dumps({k:v for k,v in pipe_bench.items() if k not in ("stage_runs","fragmentation")}, indent=2))
    for name, scene in pipe_bench["fragmentation"]["scenarios"].items():
        for row in scene["results"]:
            print(name, *(row[k] for k in ("algorithm", "exact_matches", "false_positives", "total_candidates", "libjpeg_decodes", "elapsed_ms")))


if __name__ == "__main__":
    main()

# ForensicLens 1.1

A modular digital forensics workbench developed for the **Digital Forensics & Data Recovery** course.  
It preserves and verifies a raw FAT12/16 volume image, cross-checks file-system metadata against **The Sleuth Kit (`pytsk3`)**, compares directory-based deleted-file recovery with signature carving, inspects raw keyword hits and file slack, and exports a chronological timeline. It also includes a standalone CLI experiment for **Out-of-Order Bifragment Gap Carving (OOBGC)** on baseline JPEGs.

> **Environment:** Tested on Windows 11 with Python 3.13.5 (with Tk), `pytsk3 20260715`, Pillow `11.1.0`, NumPy `2.1.3`, and matplotlib `3.10.0`. Requires Python 3.10+ and a compatible `pytsk3` build.

---

## Core Features

| Stage | Module | Capabilities |
| :--- | :--- | :--- |
| **Acquisition** | `core/acquisition.py` | Single-pass MD5 & SHA-256 hashing, 1 MiB block working copy (`work_copy.dd`), post-copy verification, and `acquisition_log.json`. Stops on mismatch or non-empty output folder. |
| **File System** | `core/filesystem.py` | Independent FAT12/16 BPB & FAT1 parser cross-checked with TSK (`pytsk3`), recursive listing (live + `0xE5` deleted entries), raw 32-byte root entry & VFAT LFN decoding. |
| **Deleted Recovery** | `core/recovery.py` | Recovers deleted entries by metadata address (inode) with SHA-256 manifests and format-aware screening (`JPEG`, `PDF`, `CSV`/`TXT` HTTP-overwrite check). |
| **Signature Carving** | `core/carving.py` | Linear header–footer carving (`JPEG`, `PDF`, `PNG`, `ZIP`) with starting-cluster allocation tagging and Pillow decoding for image hits. |
| **Fragmented JPEG (OOBGC)** | `core/carving.py` | Experimental bidirectional gap carver for cluster-aligned bifragmented baseline JPEGs using marker-bound pruning, fast validation, and CED-inspired continuity scoring. |
| **Artifacts & Timeline** | `core/artifacts.py`, `core/timeline.py` | Block-overlapped UTF-8 keyword search (case-insensitive ASCII), live-file slack extraction (with raw hex), and UTC+8 MAC timeline exported to CSV/JSON. |
| **Reporting** | `core/reporter.py` | Automated `case_report.html`, `case_report.md`, and `case_report.json` outputs. |

---

## Quick Start

Run all commands from the repository root folder. The bundled `samples/evidence_usb.dd.gz` archive contains only synthetic course data (simulated accounts and HTTP records).

### 1. Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

### 2. Desktop GUI (Tkinter)

```powershell
python -m forensic_lens.gui
```

On Windows, you can also double-click `Start_ForensicLens.bat`.

1. Click **载入示例** to unpack and verify the synthetic 32 MiB FAT16 sample.
2. Click **开始分析** to run the full pipeline into a fresh output directory.
3. Review the five tabs (**概览 / 文件系统 / 恢复与雕刻 / 关键词与松弛空间 / 时间线**), then click **打开报告** or **打开结果目录**.

### 3. Command-Line Interface (CLI)

```powershell
# Materialize and verify the synthetic sample image
python -m forensic_lens.demo

# Inspect FAT BPB geometry (cross-checked with TSK)
python -m forensic_lens.cli bpb --image samples/evidence_usb.dd

# Copy and verify evidence only
python -m forensic_lens.cli acquire --image samples/evidence_usb.dd --out case_output/copy1

# Run full end-to-end analysis (requires a new or empty --out folder)
python -m forensic_lens.cli pipeline --image samples/evidence_usb.dd --out case_output/run1

# Replace the 8 default keywords with custom terms
python -m forensic_lens.cli pipeline --image samples/evidence_usb.dd --out case_output/run2 --keyword upload --keyword svc_backup
```

**Expected output on `samples/evidence_usb.dd`:**
- **Deleted recovery:** 3 entries (`_ONTRACT.PDF` **OK**, `_MG_2041.JPG` **OK**, `_AYROLL.CSV` **CORRUPT** — overwritten at byte 1,024).
- **Signature carving:** 2 hits (PDF and JPEG, byte-identical to directory recovery).
- **Keywords & slack:** 9 hits with default terms (3 hits with `upload`, `svc_backup`); 3 slack regions (292 B non-zero in `project_plan.txt`).
- **Timeline:** 14 creation/modification events (UTC+8).

---

## Fragmented JPEG Experiment (OOBGC)

Generate the synthetic S3 mixed layout fixture once, then run the carver into an empty output directory:

```powershell
python benchmarks/scenarios.py
python -m forensic_lens.cli oobgc --image samples/mixed.dd --out case_output/mixed1
```

Compare recovered SHA-256 digests in `oobgc_manifest.json` against `samples/mixed_truth.json` (keyed by header cluster). The S3 fixture contains **2 in-order** and **4 out-of-order (inverted)** bifragmented JPEGs.

**Available options:**
- `--mode contiguous | in_order_bgc | oobgc_struct | oobgc_full` *(default: `oobgc_full`)*
- `--cluster-size 4096` *(default: `4096`)*
- `--no-prune` *(disable deterministic marker-bound pruning)*

---

## Testing & Benchmarks

```powershell
# Run automated unit and integration tests (19 tests)
python -m unittest discover -s tests -v

# Run desktop GUI smoke test (requires a graphical session)
python tests/gui_smoke.py

# Re-run 5x pipeline benchmarks + S1–S4 OOBGC evaluation and regenerate charts
python benchmarks/run_benchmarks.py
```

`benchmarks/run_benchmarks.py` updates `benchmarks/benchmark_results.json` and both PNG figures under `benchmarks/figures/`.

---

## Project Layout

```text
.
├── forensic_lens/
│   ├── cli.py              # CLI entrypoint & shared pipeline orchestrator
│   ├── gui.py              # Tkinter desktop workbench
│   ├── demo.py             # Synthetic sample unpacker & SHA-256 verifier
│   └── core/
│       ├── acquisition.py  # Read-only hashing, dd copy, custody log
│       ├── filesystem.py   # BPB/FAT parser, TSK traversal, raw root entries
│       ├── recovery.py     # Deleted-file extraction & format validation
│       ├── carving.py      # Linear signature carver & OOBGC engine
│       ├── artifacts.py    # Keyword search & slack-space extractor
│       ├── timeline.py     # MAC timeline & CSV/JSON export
│       └── reporter.py     # HTML / Markdown / JSON case report writer
├── benchmarks/             # Scenario generator, benchmark runner & charts
├── samples/                # Compressed synthetic FAT16 fixture
├── tests/                  # Unit, boundary & GUI smoke tests
├── Start_ForensicLens.bat  # Windows GUI launcher
└── requirements.txt
```

---

## Scope & Limitations

- **Supported volumes:** Raw FAT12/16 **volumes** starting at byte offset 0. Full integration testing covers FAT16; FAT12 is covered by geometry and table tests. Partitioned disks, live-device acquisition, NTFS, exFAT, and FAT32 are not supported.
- **Memory footprint:** Intended for classroom-sized images. Linear carving and OOBGC load the image into memory; OOBGC targets bounded, cluster-aligned (4,096 B) bifragmented baseline JPEGs.
- **Validation semantics:** Format checks are screening heuristics—PDF markers and ZIP central-directory checks do not verify every payload byte. `OK` means the implemented check passed; `UNCHECKED` means no validator applies.
- **Timestamps & state:** Timeline display uses UTC+8 based on TSK's interpretation of FAT local times. `DELETED` indicates directory-entry state at inspection time, not a deletion timestamp.
- **Data handling:** Keep real evidence images and all `case_output/` folders private (JSON reports retain paths, keyword contexts, and raw slack hex). Never execute recovered files.

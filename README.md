# ForensicLens 1.1

A digital forensics course project. It verifies an existing image,
examines FAT12/16 metadata, compares deleted-file recovery with signature carving,
and exports raw keyword offsets, file slack and creation/modification events.
A separate CLI experiment recovers cluster-aligned, bifragmented baseline JPEGs.

## Quick start

Tested on Windows 11 with Python 3.13.5 including Tk, pytsk3 20260715, Pillow 11.1.0,
NumPy 2.1.3 and matplotlib 3.10.0. Use Python 3.10+ with a compatible pytsk3 build.
Run commands in the folder containing this README. The compressed sample contains
only synthetic course data, including simulated accounts and HTTP records.

```powershell
python -m pip install -r requirements.txt
python -m forensic_lens.gui
```

On Windows you can also launch `Start_ForensicLens.bat`. In the desktop app select
**载入示例** (load sample), **开始分析** (run), then **打开报告** (open report)
or **打开结果目录** (open output). [中文使用说明](使用说明.md)

### CLI

```powershell
python -m forensic_lens.demo
python -m forensic_lens.cli bpb --image samples/evidence_usb.dd
python -m forensic_lens.cli pipeline --image samples/evidence_usb.dd --out case_output/run1
python -m forensic_lens.cli pipeline --image samples/evidence_usb.dd --out case_output/run2 --keyword upload --keyword svc_backup
```

Each case requires a new or empty output directory. Full analysis verifies a working
copy before processing it. Expect three deleted entries (two OK and one CORRUPT),
two signature hits, nine default term matches, three slack regions and 14 events.
The custom search returns three matches. Acquisition alone is available via
`python -m forensic_lens.cli acquire --image samples/evidence_usb.dd --out case_output/copy1`.

### Fragmented JPEG demonstration

```powershell
python benchmarks/scenarios.py
python -m forensic_lens.cli oobgc --image samples/mixed.dd --out case_output/mixed1
```

Generate the fixture only once. Compare SHA-256 values in `oobgc_manifest.json`
with `samples/mixed_truth.json` keyed by header cluster. With the tested versions
this S3 disk contains two forward and four inverted files. Other modes are
`--mode contiguous`, `--mode in_order_bgc`, `--mode oobgc_struct`. Use
`--no-prune` to run the full search without marker bounds.

### Validation

```powershell
python -m unittest discover -s tests -v
python tests/gui_smoke.py
python benchmarks/run_benchmarks.py
```

The desktop smoke check requires a graphical session. The benchmark updates
`benchmarks/benchmark_results.json` and both charts. It times five full runs
including case reports and runs all four JPEG scenarios using the bundled engine.

### Boundaries

- Use a raw FAT12/16 **volume** starting at byte zero. The full integration fixture
  is FAT16. FAT12 has geometry and table tests. No partition discovery, live-device
  acquisition, NTFS, exFAT or FAT32 support.
- The pipeline handles classroom-sized images. Linear carving and OOBGC read the
  image into RAM. The JPEG experiment uses a 4096-byte grid by default and only
  considers bounded, cluster-aligned layouts.
- A format check is a screening decision. PDF markers and ZIP metadata do not prove
  that every payload byte is intact. Timeline display uses UTC+8 and depends on
  TSK's interpretation of FAT local times. DELETED describes entry state.
- Keep real images and all case outputs private. The JSON reports include paths,
  keyword contexts and slack bytes. Do not execute recovered content.

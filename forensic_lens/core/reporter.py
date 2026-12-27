"""Automated Case Report Generator (JSON + Markdown + HTML)."""

from __future__ import annotations

import html
import json
import os
from typing import Any, Dict


def write_case_reports(case_data: Dict[str, Any], out_dir: str) -> Dict[str, str]:
    """Write structured JSON, Markdown, and HTML forensic case reports."""
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "case_report.json")
    md_path = os.path.join(out_dir, "case_report.md")
    html_path = os.path.join(out_dir, "case_report.html")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(case_data, f, indent=2, ensure_ascii=False)

    acq = case_data.get("acquisition", {})
    bpb = case_data.get("bpb", {})
    recovered = case_data.get("recovered", [])
    carved = case_data.get("carved", [])
    keywords = case_data.get("keyword_hits", [])
    slack = case_data.get("slack_artifacts", [])
    timeline = case_data.get("timeline", [])

    flagged = [r for r in case_data["raw_root_entries"] if r["is_hidden"] or r["is_system"]]
    lines = [
        f"# ForensicLens Case Report: {acq.get('case_id', 'CASE')}",
        "",
        f"- **Examiner:** {acq.get('examiner', 'N/A')}",
        f"- **Timestamp:** {acq.get('timestamp', 'N/A')}",
        f"- **Evidence Image:** `{acq.get('source_name', 'N/A')}` ({acq.get('size_bytes', 0):,} bytes)",
        f"- **MD5:** `{acq.get('source_md5', '')}`",
        f"- **SHA-256:** `{acq.get('source_sha256', '')}`",
        f"- **Integrity Verified:** `{'PASS' if acq.get('verified') else 'FAIL'}`",
        "",
        "## File System Summary",
        f"- **Type:** {bpb.get('inferred_fat_type', 'N/A')} (TSK agreement: {bpb.get('tsk_agreement')})",
        f"- **Cluster Size:** {bpb.get('cluster_size_bytes', 0)} bytes | **Data Clusters:** {bpb.get('data_clusters', 0):,}",
        "",
        "## Recovered Deleted Files",
        "| Original Path | Recovered | Size | Verdict | Detail |",
        "|---|---|---:|---|---|",
    ]
    for r in recovered:
        lines.append(
            f"| `{r['original_path']}` | `{r['recovered_name']}` | {r['recovered_size']:,} | {r['verdict']} | {r['detail']} |"
        )
    lines += [
        "",
        "## Carved Objects",
        "| Type | Offset | Size | Cluster | Free? | Detail |",
        "|---|---:|---:|---:|---|---|",
    ]
    for c in carved:
        lines.append(
            f"| {c['file_type'].upper()} | `0x{c['offset']:08X}` | {c['size_bytes']:,} | {c['cluster']} | {c['cluster_free']} | {c['detail']} |"
        )
    lines += [
        "",
        f"## Keyword Hits ({len(keywords)}) & Slack Artifacts ({len(slack)})",
    ]
    for hit in keywords:
        lines.append(f"- {hit['keyword']} at 0x{hit['offset']:08X} (cluster {hit['cluster']}, free={hit['cluster_free']})")
    for s in slack:
        if s.get("has_non_zero_data"):
            lines.append(f"- **Slack in `{s['file_path']}`** ({s['slack_bytes']} B): `{s['preview'][:160]}`")
    lines += [
        "",
        "## Hidden or system entries in root",
        *[f"- {r['short_name']} {r['attr_hex']} ({', '.join(r['attributes'])})" for r in flagged],
        "",
        "## Event Timeline (creation and modification, UTC+8)",
        "DELETED is the current directory state. The deletion time is unknown.",
        "",
        "| Timestamp | Event | State | Path | Size |",
        "|---|---|---|---|---:|",
    ]
    for ev in timeline:
        lines.append(
            f"| {ev['timestamp']} | {ev['event_type']} | {ev['state']} | `{ev['path']}` | {ev['size_bytes']:,} |"
        )

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    esc = html.escape
    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ForensicLens Case Report — {esc(str(acq.get('case_id', 'CASE')))}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 32px; color: #1e293b; }}
  h1, h2 {{ color: #0f172a; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0 24px; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 6px 10px; text-align: left; }}
  td, code {{ overflow-wrap: anywhere; }}
  th {{ background: #f1f5f9; }}
  code {{ background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-size: 12px; }}
  .ok {{ color: #15803d; font-weight: 600; }}
  .bad {{ color: #b91c1c; font-weight: 600; }}
</style>
</head>
<body>
<h1>ForensicLens Case Report — {esc(str(acq.get('case_id', 'CASE')))}</h1>
<p><strong>Examiner:</strong> {esc(str(acq.get('examiner', 'N/A')))} &nbsp;|&nbsp;
<strong>Timestamp:</strong> {esc(str(acq.get('timestamp', 'N/A')))} &nbsp;|&nbsp;
<strong>Verified:</strong> <span class="{'ok' if acq.get('verified') else 'bad'}">{'PASS' if acq.get('verified') else 'FAIL'}</span></p>
<p><strong>Evidence:</strong> <code>{esc(str(acq.get('source_name', '')))}</code> ({acq.get('size_bytes', 0):,} B)<br>
<strong>MD5:</strong> <code>{esc(str(acq.get('source_md5', '')))}</code><br>
<strong>SHA-256:</strong> <code>{esc(str(acq.get('source_sha256', '')))}</code></p>
<h2>Volume and raw directory evidence</h2>
<p>{esc(bpb['inferred_fat_type'])} | TSK agreement: {bpb['tsk_agreement']} | Data start: sector {bpb['data_start_sector']} | {bpb['cluster_size_bytes']} bytes per cluster</p>
<table><tr><th>Hidden or system root entry</th><th>Attributes</th><th>First cluster</th><th>Preview</th></tr>
{''.join(f"<tr><td>{esc(r['short_name'])}</td><td>{r['attr_hex']} {esc(', '.join(r['attributes']))}</td><td>{r['first_cluster']}</td><td><code>{esc(r['preview'])}</code></td></tr>" for r in flagged)}
</table>
<h2>Recovered Deleted Files ({len(recovered)})</h2>
<table><tr><th>Original Path</th><th>Output</th><th>Size</th><th>Verdict</th><th>Detail</th></tr>
{''.join(f"<tr><td><code>{esc(r['original_path'])}</code></td><td><code>{esc(r['recovered_name'])}</code></td><td>{r['recovered_size']:,}</td><td class='{'ok' if r['verdict']=='OK' else 'bad'}'>{esc(r['verdict'])}</td><td>{esc(r['detail'])}</td></tr>" for r in recovered)}
</table>
<h2>Carved Objects ({len(carved)})</h2>
<table><tr><th>Type</th><th>Offset</th><th>Size</th><th>Cluster</th><th>Free?</th><th>Detail</th></tr>
{''.join(f"<tr><td>{esc(c['file_type'].upper())}</td><td><code>0x{c['offset']:08X}</code></td><td>{c['size_bytes']:,}</td><td>{esc(str(c['cluster']))}</td><td>{esc(str(c['cluster_free']))}</td><td>{esc(c['detail'])}</td></tr>" for c in carved)}
</table>
<h2>Keyword hits ({len(keywords)})</h2>
<p>Up to 50 hits per term. Search terms: {esc(', '.join(case_data['keywords']))}</p>
<table><tr><th>Term</th><th>Offset</th><th>Cluster</th><th>Free?</th><th>Context</th></tr>
{''.join(f"<tr><td>{esc(k['keyword'])}</td><td>0x{k['offset']:08X}</td><td>{k['cluster']}</td><td>{k['cluster_free']}</td><td><code>{esc(k['context'])}</code></td></tr>" for k in keywords)}
</table>
<h2>Slack space ({len(slack)} files)</h2>
<table><tr><th>File</th><th>Slack (B)</th><th>Nonzero?</th><th>Preview</th></tr>
{''.join(f"<tr><td>{esc(s['file_path'])}</td><td>{s['slack_bytes']}</td><td>{s['has_non_zero_data']}</td><td><code>{esc(s['preview'][:250])}</code></td></tr>" for s in slack)}
</table>
<h2>Timeline ({len(timeline)} events, UTC+8)</h2>
<p>Creation and modification times only. DELETED describes directory state, not a recorded deletion time.</p>
<table><tr><th>Timestamp</th><th>Type</th><th>State</th><th>Path</th><th>Size</th></tr>
{''.join(f"<tr><td>{esc(ev['timestamp'])}</td><td>{esc(ev['event_type'])}</td><td>{esc(ev['state'])}</td><td><code>{esc(ev['path'])}</code></td><td>{ev['size_bytes']:,}</td></tr>" for ev in timeline)}
</table>
</body></html>
"""
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_body)

    return {"json": json_path, "markdown": md_path, "html": html_path}

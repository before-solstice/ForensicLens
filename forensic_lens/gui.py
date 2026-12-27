"""ForensicLens Interactive Desktop GUI (Tkinter)."""

from __future__ import annotations

import json
import os
import threading
import webbrowser
from pathlib import Path
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from .cli import run_pipeline
from .demo import demo_image


class ForensicLensGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("ForensicLens 1.1 · 数字取证工作台")
        self.geometry("1040x700")
        self.minsize(880, 560)

        self.image_var = tk.StringVar()
        self.out_var = tk.StringVar(value=self._fresh_folder())
        self.case_var = tk.StringVar(value="CASE-2026-001")
        self.examiner_var = tk.StringVar(value="Examiner")
        self.status_var = tk.StringVar(value="请选择从第 0 扇区开始的 FAT12/16 卷镜像，或点击“载入示例”。")
        self.keyword_var = tk.StringVar()
        self.case_data = None

        self._build_ui()

    def _build_ui(self) -> None:
        top = ttk.LabelFrame(self, text="案件设置", padding=10)
        top.pack(fill=tk.X, padx=10, pady=8)

        ttk.Label(top, text="证据镜像").grid(row=0, column=0, sticky=tk.W, padx=4, pady=3)
        ttk.Entry(top, textvariable=self.image_var, width=62).grid(row=0, column=1, padx=4, pady=3, sticky=tk.EW)
        ttk.Button(top, text="浏览…", command=self._browse_image).grid(row=0, column=2, padx=4)

        ttk.Label(top, text="输出目录").grid(row=1, column=0, sticky=tk.W, padx=4, pady=3)
        ttk.Entry(top, textvariable=self.out_var, width=62).grid(row=1, column=1, padx=4, pady=3, sticky=tk.EW)
        ttk.Button(top, text="浏览…", command=self._browse_out).grid(row=1, column=2, padx=4)

        ttk.Label(top, text="案件编号").grid(row=2, column=0, sticky=tk.W, padx=4, pady=3)
        row2 = ttk.Frame(top)
        row2.grid(row=2, column=1, sticky=tk.W, padx=4)
        ttk.Entry(row2, textvariable=self.case_var, width=20).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Label(row2, text="检查人").pack(side=tk.LEFT, padx=(0, 4))
        ttk.Entry(row2, textvariable=self.examiner_var, width=20).pack(side=tk.LEFT)

        self.run_btn = ttk.Button(top, text="开始分析", command=self._start_pipeline)
        self.run_btn.grid(row=2, column=2, padx=4, sticky=tk.EW)
        ttk.Label(top, text="关键词").grid(row=3, column=0, sticky=tk.W, padx=4)
        ttk.Entry(top, textvariable=self.keyword_var).grid(row=3, column=1, sticky=tk.EW, padx=4)
        ttk.Button(top, text="载入示例", command=self._demo).grid(row=3, column=2, padx=4, pady=4)
        ttk.Label(top, text="留空使用 8 个默认词，多个词用逗号分隔。输出目录须为空。").grid(row=4, column=1, sticky=tk.W, padx=4)
        self.report_btn = ttk.Button(top, text="打开报告", state=tk.DISABLED, command=self._open_report)
        self.report_btn.grid(row=4, column=2, padx=4)
        bar = ttk.Frame(self, padding=(10, 4))
        self.folder_btn = ttk.Button(bar, text="打开结果目录", state=tk.DISABLED,
                                     command=self._open_folder)
        top.columnconfigure(1, weight=1)

        nb = ttk.Notebook(self)
        self.notebook = nb
        nb.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 6))

        self.tabs: dict[str, scrolledtext.ScrolledText] = {}
        for title in ["概览", "文件系统", "恢复与雕刻", "关键词与松弛空间", "时间线"]:
            frame = ttk.Frame(nb)
            nb.add(frame, text=title)
            txt = scrolledtext.ScrolledText(frame, wrap=tk.CHAR, font=("Consolas", 10))
            txt.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)
            self.tabs[title] = txt

        bar.pack(fill=tk.X)
        self.folder_btn.pack(side=tk.RIGHT)
        ttk.Label(bar, textvariable=self.status_var).pack(side=tk.LEFT)

    def _fresh_folder(self) -> str:
        return os.path.abspath("case_output/" + datetime.now().strftime("case_%Y%m%d_%H%M%S_%f"))

    def _demo(self) -> None:
        try:
            self.image_var.set(demo_image())
            self.out_var.set(self._fresh_folder())
            self.keyword_var.set("")
            self.status_var.set("已载入模拟 U 盘镜像，点击“开始分析”。")
        except (OSError, ValueError) as exc:
            messagebox.showerror("示例载入失败", str(exc))

    def _open_report(self) -> None:
        webbrowser.open(Path(self.case_data["reports"]["html"]).resolve().as_uri())

    def _open_folder(self) -> None:
        folder = Path(self.case_data["reports"]["html"]).resolve().parent
        if hasattr(os, "startfile"):
            os.startfile(folder)
        else:
            webbrowser.open(folder.as_uri())

    def _browse_image(self) -> None:
        path = filedialog.askopenfilename(
            title="选择 FAT12/16 卷镜像",
            filetypes=[("镜像文件", "*.dd *.img *.raw"), ("所有文件", "*.*")],
        )
        if path:
            self.image_var.set(path)

    def _browse_out(self) -> None:
        path = filedialog.askdirectory(title="选择空的输出目录")
        if path:
            self.out_var.set(path)

    def _set_text(self, tab: str, content: str) -> None:
        widget = self.tabs[tab]
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, content)
        widget.configure(state=tk.DISABLED)

    def _start_pipeline(self) -> None:
        img = self.image_var.get().strip()
        out = self.out_var.get().strip()
        if not img or not os.path.isfile(img):
            messagebox.showerror("输入错误", "请选择有效的镜像文件。")
            return
        try:
            occupied = os.path.exists(out) and (not os.path.isdir(out) or os.listdir(out))
        except OSError as exc:
            messagebox.showerror("无法读取目录", str(exc))
            return
        if not out or occupied:
            messagebox.showerror("输入错误", "请选择一个空的输出目录，防止覆盖证据或旧结果。")
            return
        self.case_data = None
        self.report_btn.configure(state=tk.DISABLED)
        self.folder_btn.configure(state=tk.DISABLED)
        for tab in self.tabs:
            self._set_text(tab, "")
        self.run_btn.configure(state=tk.DISABLED)
        self.status_var.set("正在校验镜像并分析工作副本…")
        keywords = [k.strip() for k in self.keyword_var.get().replace("，", ",").split(",") if k.strip()]
        args = (img, out, self.case_var.get(), self.examiner_var.get(), keywords)
        threading.Thread(target=self._worker, args=args, daemon=True).start()

    def _worker(self, img, out, case_id, examiner, keywords) -> None:
        try:
            data = run_pipeline(img, out, case_id, examiner, keywords)
            self.after(0, self._populate, data)
        except Exception as exc:
            self.after(0, self._on_error, str(exc))

    def _on_error(self, msg: str) -> None:
        self.run_btn.configure(state=tk.NORMAL)
        self.out_var.set(self._fresh_folder())
        self.status_var.set("分析失败，请检查镜像格式或目录权限。")
        messagebox.showerror("分析失败", msg)

    def _populate(self, data: dict) -> None:
        self.case_data = data
        acq = data["acquisition"]
        bpb = data["bpb"]
        summary = (
            f"案件编号    ： {acq['case_id']}\n"
            f"检查人      ： {acq['examiner']}\n"
            f"采集时间    ： {acq['timestamp']}\n"
            f"证据镜像    ： {acq['source_name']} ({acq['size_bytes']:,} bytes)\n"
            f"原始 MD5    ： {acq['source_md5']}\n"
            f"原始 SHA-256： {acq['source_sha256']}\n"
            f"副本校验    ： {'PASS' if acq['verified'] else 'FAIL'}\n"
            f"文件系统    ： {bpb['inferred_fat_type']} (与 TSK 一致： {bpb['tsk_agreement']})\n"
            f"删除文件    ： {len(data['recovered'])} 个，请在“恢复与雕刻”查看完整性判定\n"
            f"签名雕刻    ： {len(data['carved'])} 个\n"
            f"关键词命中  ： {len(data['keyword_hits'])}\n"
            f"有松弛空间的文件数： {len(data['slack_artifacts'])}\n"
            f"时间线事件  ： {len(data['timeline'])}\n"
            f"分阶段耗时（毫秒）： {json.dumps(data['timings_ms'])}\n"
            f"分析报告    ： {data['reports']['html']}\n"
        )
        self._set_text("概览", summary)

        fs_lines = ["--- BPB ---", json.dumps(bpb, indent=2), "", "--- 目录项 ---"]
        for e in data["directory_entries"]:
            state = "DEL" if e["is_deleted"] else "LIVE"
            fs_lines.append(f"[{state:4}] {e['size_bytes']:>9,} B  {e['mtime']:19}  {e['path']}")
        fs_lines.append("\n--- RAW ROOT / 属性与隐藏项 ---")
        for r in data["raw_root_entries"]:
            fs_lines.append(f"{r['short_name']}  {r['attr_hex']}  {', '.join(r['attributes'])}  {r['preview']}")
        self._set_text("文件系统", "\n".join(fs_lines))

        rc_lines = ["--- 删除文件恢复 · OK 通过格式检查 / CORRUPT 疑似损坏 / UNCHECKED 未验证 ---"]
        for r in data["recovered"]:
            rc_lines.append(f"[{r['verdict']:7}] {r['original_path']} -> {r['recovered_name']} ({r['detail']})")
        rc_lines += ["", "--- 签名雕刻 · free 表示起始簇是否空闲 ---"]
        for c in data["carved"]:
            rc_lines.append(
                f"[{c['file_type'].upper():3}] 0x{c['offset']:08X}  {c['size_bytes']:>8,} B  "
                f"cluster={c['cluster']} free={c['cluster_free']}  {c['detail']}"
            )
        self._set_text("恢复与雕刻", "\n".join(rc_lines))

        ar_lines = ["--- 关键词命中 ---"]
        for k in data["keyword_hits"]:
            ar_lines.append(f"[{k['keyword']}] @ 0x{k['offset']:08X} (cluster={k['cluster']}) {k['context']}")
        ar_lines += ["", "--- 文件松弛空间 ---"]
        for s in data["slack_artifacts"]:
            ar_lines.append(
                f"{s['file_path']}  slack={s['slack_bytes']} B  non_zero={s['has_non_zero_data']}\n  {s['preview']}"
            )
        self._set_text("关键词与松弛空间", "\n".join(ar_lines))

        tl_lines = [
            f"{ev['timestamp']}  {ev['event_type']:8}  [{ev['state']:7}]  {ev['size_bytes']:>9,} B  {ev['path']}"
            for ev in data["timeline"]
        ]
        self._set_text("时间线", "创建与修改时间（UTC+8）。DELETED 表示当前已删除，不代表删除发生时间。\n\n" + "\n".join(tl_lines))

        self.run_btn.configure(state=tk.NORMAL)
        self.report_btn.configure(state=tk.NORMAL)
        self.folder_btn.configure(state=tk.NORMAL)
        self.notebook.select(0)
        self.out_var.set(self._fresh_folder())
        self.status_var.set("分析完成。可打开本次 HTML 报告。再次运行将使用新目录。")


def launch_gui() -> None:
    app = ForensicLensGUI()
    app.mainloop()


if __name__ == "__main__":
    launch_gui()

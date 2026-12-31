"""双击“开始试用.cmd”，或运行 python trial.py --demo。"""
import argparse
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import os

ROOT = Path(__file__).resolve().parent


def run(src, dest, compare=None, host=None):
    args = [sys.executable, "-B", str(ROOT / "scripts/analyze_forensics.py"), str(src), "-o", str(dest)]
    if compare:
        args.extend(["--compare-with", str(compare)])
    if host:
        args.extend(["--host", host])
    subprocess.run(args, check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--demo", action="store_true")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    if args.demo:
        folder = args.output or ROOT / "local_reports" / stamp
        run(ROOT / "demo/normal", folder / "normal")
        run(ROOT / "demo/incident", folder / "incident", folder / "normal")
        print("合成演示完成，打开", folder / "incident/incident_report.html")
        if os.name == "nt" and args.output is None:
            os.startfile(str((folder / "incident" / "incident_report.html").resolve()))
        return
    import tkinter as tk
    from tkinter import messagebox, filedialog, simpledialog
    ui = tk.Tk()
    ui.withdraw()
    choice = messagebox.askyesnocancel("应急响应分析 · 本地试用", "选择输入类型\n\n是　 ZIP 或 TAR.GZ 压缩包\n否　 已解压的单主机目录\n取消　退出")
    if choice is None:
        return
    src = (filedialog.askopenfilename(title="选择取证压缩包") if choice else
           filedialog.askdirectory(title="选择原始取证目录"))
    if not src:
        return
    baseline = None
    host = None
    if messagebox.askyesno("可信基线", "是否已有同一主机的可信 baseline.json？"):
        baseline = filedialog.askopenfilename(title="选择可信基线", filetypes=[("JSON", "*.json")])
        if not baseline:
            return
    if messagebox.askyesno("主机标识", "原始材料缺少主机名，需要手动填写吗？\n基线对比要求两次主机名一致。"):
        host = simpledialog.askstring("主机标识", "输入已核实的主机名")
        if not host:
            return
    target = filedialog.askdirectory(title="选择受控的报告保存位置，须位于取证目录外")
    if not target:
        return
    out = Path(target) / ("IR-" + stamp)
    try:
        run(src, out, baseline, host)
    except subprocess.CalledProcessError as exc:
        messagebox.showerror("分析未完成", "报告已生成但契约校验未通过，请检查 jsonschema 依赖与报告。" if exc.returncode == 3 else "请查看控制台错误。原始取证包未修改。")
        return
    messagebox.showinfo("分析完成", "请先查看 incident_report.html\n\n" + str(out))
    if os.name == "nt":
        os.startfile(str(out))


if __name__ == "__main__":
    main()

"""本地多机选择器。"""
import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path
from datetime import datetime
import os
import subprocess
from case_review import run_case

def main():
    win=tk.Tk()
    win.withdraw()
    sources=[]
    while True:
        answer=messagebox.askyesnocancel('多主机联合分析',f'已选 {len(sources)} 份。每台主机选择一个原始包。\n是　选择一个或多个压缩包\n否　选择一台主机的原始目录\n取消　退出')
        if answer is None: return
        if answer:
            chosen=filedialog.askopenfilenames(title='选择多台主机的 ZIP 或 TAR.GZ')
        else:
            chosen=[filedialog.askdirectory(title='选择单台主机的证据目录')]
        for path in chosen:
            if path and path not in sources:sources.append(path)
        if len(sources)>=2 and not messagebox.askyesno('继续添加',f'已选择 {len(sources)} 份，是否继续添加？'):break
    parent=filedialog.askdirectory(title='选择证据目录之外的报告保存位置')
    if not parent:return
    try:
        report=run_case(sources,Path(parent)/('IR-Case-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f')))
    except (ValueError,OSError,subprocess.CalledProcessError) as err:
        messagebox.showerror('未完成，请核对各主机清单和日志',str(err))
        return
    if os.name=='nt':os.startfile(str(report))
    else:messagebox.showinfo('完成',str(report))

if __name__=='__main__':main()

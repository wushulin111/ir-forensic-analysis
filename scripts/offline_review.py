"""离线试用入口，按案件隔离工作副本。"""
import argparse
import hashlib
import os
import re
from pathlib import Path, PurePosixPath
import sys
import tarfile
import tempfile
import zipfile
from reconstruction import put, read_json

BASE = Path(__file__).resolve().parents[1]
IGNORE = {"_derived", "_evtx", "_browser", "_artifacts", "_prefetch", "_amcache", "_jumplist",
          ".git", "__pycache__"}


def archive_hash(path):
    if path.is_dir():
        return {"archive_status": "目录输入", "sha256": None}
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    actual = h.hexdigest()
    sidecar = Path(str(path) + ".sha256")
    if not sidecar.exists():
        return {"archive_status": "未提供 .sha256", "sha256": actual}
    with sidecar.open("rb") as f:
        line = f.read(4097)
    match = re.fullmatch(rb"(?:\xef\xbb\xbf)?([A-Fa-f0-9]{64})(?:[ \t]+[^\r\n]*)?\r?\n?", line)
    if len(line) > 4096 or not match or actual != match[1].decode().lower():
        raise ValueError("整包 SHA-256 校验失败。已停止，原件保持不变。")
    return {"archive_status": "已与 .sha256 核对", "sha256": actual}


def verify_members(root, inventory):
    idx = root / "evidence_index.json"
    if not idx.is_file():
        from trace_inputs import verify_csv
        return verify_csv(root, inventory)
    data = read_json(idx)
    if not isinstance(data, dict) or data.get("schema") != "ir-evidence-v1" or not isinstance(data.get("files"), list):
        raise ValueError("成员清单格式无法识别")
    members = {}
    for item in data["files"]:
        if not isinstance(item, dict) or not isinstance(item.get("file"), str) or item["file"] in members:
            raise ValueError("成员清单含重复或无效文件名")
        members[item["file"]] = (item.get("bytes"), item.get("sha256"))
    actual = {r["file"]: (r["bytes"], r["sha256"]) for r in inventory["files"] if r["file"] != idx.name}
    if not members or actual != members or inventory["ignored"]:
        raise ValueError("成员清单核对失败。存在缺失、额外文件或内容差异。")
    return "已逐项核对 " + str(len(members)) + " 个成员"


def stage(source, dest, limit):
    budget = limit * 1024**3
    inventory, ignored, used = [], [], set()

    def ingest(name, size, opener):
        nonlocal budget
        rel = PurePosixPath(name.replace("\\", "/"))
        if rel.is_absolute() or ".." in rel.parts or any(":" in part or part.endswith((" ", "."))
                                                        or (os.path.isreserved(part) if hasattr(os.path, "isreserved") else Path(part).is_reserved()) for part in rel.parts):
            raise ValueError(f"不接受异常文件名 {name!r}")
        if any(part.casefold() in IGNORE for part in rel.parts):
            ignored.append(str(rel))
            return
        key = str(rel).casefold()
        if key in used:
            raise ValueError("发现重名文件 " + str(rel))
        used.add(key)
        if len(used) > 200000 or size > budget or size < 0:
            raise ValueError("输入文件数量或解压体积超过限制。请检查数据包及 --max-gib。")
        path = dest.joinpath(*rel.parts)
        if not path.resolve().is_relative_to(dest.resolve()):
            raise ValueError("非法输出路径")
        path.parent.mkdir(exist_ok=True, parents=True)
        digest, n = hashlib.sha256(), 0
        with opener() as src, path.open("xb") as out:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                n += len(chunk)
                if n > size:
                    raise ValueError("文件大小发生变化")
                digest.update(chunk)
                out.write(chunk)
        if n != size:
            raise ValueError("文件不完整")
        budget -= size
        inventory.append({"file": str(rel), "bytes": size, "sha256": digest.hexdigest()})

    if source.is_dir():
        for root, dirs, files in os.walk(source, followlinks=False):
            for name in list(dirs) + files:
                p = Path(root) / name
                if p.is_symlink() or (getattr(p.lstat(), "st_file_attributes", 0) & 1024):
                    raise ValueError("证据目录包含链接，请先导出普通文件。")
            for name in files:
                p = Path(root) / name
                if not p.is_file():
                    raise ValueError("不支持特殊文件")
                ingest(p.relative_to(source).as_posix(), p.stat().st_size, lambda: p.open("rb"))
    elif zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as z:
            for f in z.infolist():
                if f.is_dir():
                    continue
                if f.external_attr >> 28 == 10:
                    raise ValueError("ZIP 含链接，已停止。")
                ingest(f.filename, f.file_size, lambda: z.open(f))
    elif tarfile.is_tarfile(source):
        with tarfile.open(source, "r:*") as t:
            for item in t:
                if item.isdir():
                    continue
                if not item.isfile():
                    raise ValueError("TAR 含链接或特殊文件，已停止。")
                ingest(item.name, item.size, lambda: t.extractfile(item))
    else:
        raise ValueError("输入须为取证目录、ZIP 或 TAR 压缩包。")
    if not inventory:
        raise ValueError("输入中没有原始文件")
    return dict(files=inventory, ignored=ignored)


def main(analyzer):
    parser = argparse.ArgumentParser(description="IR 单机复核 · 单主机离线分析，输入保持不变")
    parser.add_argument("input", help="原始目录或 ZIP / TAR.GZ")
    parser.add_argument("-r", "--rules", type=Path, default=BASE / "rules")
    parser.add_argument("-o", "--output", type=Path, default=Path("report"))
    parser.add_argument("--only", help="逗号分隔的模块，如 processes,evtx,history")
    parser.add_argument("-c", "--compare-with", help="同主机可信的 baseline.json 或报告目录")
    parser.add_argument("--host", default="", help="原始清单缺失时手动补充主机名")
    parser.add_argument("--max-gib", type=int, default=16, help="解压体积上限，默认 16 GiB")
    parser.add_argument("--export-ioc", type=Path, help="另存本地 IOC JSON")
    parser.add_argument("--ai-audit",type=Path,help="包外独立的 JSONL / CSV，必须含匹配的主机名")
    args = parser.parse_args()
    try:
        source = Path(args.input).resolve(strict=True)
        out = args.output.resolve()
        if out == source or out.is_relative_to(source) or (out.exists() and any(out.iterdir())):
            raise ValueError("请选择位于取证目录以外的新报告文件夹，原报告不会被覆盖。")
        if not (args.rules / "process_rules.json").is_file():
            raise ValueError("未找到完整的规则目录")
        if args.export_ioc and (args.export_ioc.exists() or args.export_ioc.resolve().is_relative_to(source)):
            raise ValueError("IOC 导出位置必须是取证包外的新文件。")
        out.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".ir-work-", dir=out.parent) as tmp:
            tmp = Path(tmp)
            copy = tmp / "input"
            copy.mkdir()
            checks = archive_hash(source)
            prior = source.stat() if source.is_file() else None
            inventory = stage(source, copy, args.max_gib)
            if prior is not None:
                current = source.stat()
                if (prior.st_size, prior.st_mtime_ns, prior.st_ino) != (current.st_size, current.st_mtime_ns, current.st_ino):
                    raise ValueError("导入期间原始归档发生变化，请使用已封存的副本。")
            entries = list(copy.iterdir())
            if len(entries) == 1 and entries[0].is_dir() and not entries[0].name[0].isdigit() and entries[0].name not in {"browser_artifacts", "tasks_xml","history","extended","recovered"}:
                copy = entries[0]
                for item in inventory["files"]:
                    item["file"] = item["file"].split("/", 1)[1]
            checks["member_status"] = verify_members(copy, inventory)
            inventory["integrity"] = checks
            a = analyzer(str(copy), str(args.rules))
            if args.ai_audit:
                extra=args.ai_audit.resolve(strict=True)
                if not extra.is_file() or extra.suffix.lower() not in ('.jsonl','.csv') or extra.is_relative_to(source):
                    raise ValueError('补充审计须为原包外的独立 CSV 或 JSONL 文件')
                if args.only and 'history' not in args.only.split(','):
                    raise ValueError('补充审计需要启用 history 模块')
                a.audit_path=tmp/('ai_audit'+extra.suffix.lower())
                digest=hashlib.sha256()
                with extra.open('rb') as src,a.audit_path.open('xb') as dst:
                    for block in iter(lambda:src.read(1024*1024),b''):
                        if dst.tell()+len(block)>256*1024*1024:raise ValueError('补充审计超过 256 MiB')
                        dst.write(block)
                        digest.update(block)
                inventory['supplement']={'file':extra.name,'bytes':a.audit_path.stat().st_size,'sha256':digest.hexdigest()}
                checks['supplement_sha256']=digest.hexdigest()
            a.offline = True
            a.original_source = source
            a.integrity = checks
            a.compare_with = args.compare_with
            a.override_host = args.host.strip()
            if inventory["ignored"]:
                a.warnings.append("已忽略输入中的旧派生目录或元数据，按原始记录重新解析。")
            a.run_full_analysis(str(tmp / "result"), only=args.only)
            put(tmp / "result/input_hashes.json", inventory)
            statuses = {k: {f: v for f, v in p.items() if f not in ("dir", "summary_path")}
                        for k, p in a.manifest.get("parsers", {}).items()}
            put(tmp / "result/parser_status.json", statuses)
            summary = read_json(tmp / "result/report_summary.json")
            if out.exists():
                out.rmdir()  # 只能替换空的输出目录
            (tmp / "result").rename(out)
            if args.export_ioc:
                with args.export_ioc.open("xb") as f:
                    f.write((out / "ioc_extracted.json").read_bytes())
        print("报告位置", out / "incident_report.md")
        return 0 if summary["self_check"]["json_fields_valid"] else 3
    except (ValueError, OSError, tarfile.TarError, zipfile.BadZipFile, RuntimeError) as exc:
        print("试用版未完成分析", exc, file=sys.stderr)
        return 2

if __name__ == "__main__":
    from analyze_forensics import ForensicAnalyzer
    sys.exit(main(ForensicAnalyzer))

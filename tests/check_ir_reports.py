"""离线报告质量检查，适配 ir-forensic-analysis d3e0b11，Python 3.10+。

在可信的仓库根目录运行 python /path/to/check_ir_reports.py
也可将仓库路径作为第一个参数。需要 requests 和 jsonschema。
仅用合成数据，不需要管理员权限。预期旧版本报告多项 FAIL。
退出码 0 表示通过，1 表示发现差异，2 表示环境或接口不兼容。
"""
import contextlib
import csv
import io
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch


def main():
    repo = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    if not (repo / "scripts/analyze_forensics.py").is_file():
        raise ValueError("请传入 ir-forensic-analysis 仓库根目录")

    def offline(event, args):
        if event in ("socket.connect", "socket.sendto", "socket.getaddrinfo",
                     "socket.gethostbyname", "subprocess.Popen", "os.system"):
            raise PermissionError("此检查禁止网络与子进程操作")

    sys.addaudithook(offline)
    sys.path.insert(0, str(repo / "scripts"))
    from jsonschema import Draft7Validator
    import analyze_forensics as ir
    import threat_intel_lookup as intel

    results = []

    def check(label, ok, actual):
        results.append(bool(ok))
        print(f"[{'PASS' if ok else 'FAIL'}] {label} | {actual}")

    def load(path):
        return json.loads(path.read_text(encoding="utf-8-sig"))

    with tempfile.TemporaryDirectory(prefix="ir-quality-") as tmp:
        src = Path(tmp) / "demo"
        src.mkdir()
        out = Path(tmp) / "out"
        filename = "white_black_history_alerts.csv"
        event_time = "2026-01-01T02:00:00Z"
        (src / filename).write_text(
            "TimeCreated,ProcessName,Findings,RiskScore,PID\n"
            f"{event_time},exampleA.exe,synthetic-A,80,123\n"
            ",exampleB.exe,synthetic-B,80,456\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), patch.object(
                ir, "lookup_iocs", return_value={}):
            engine = ir.ForensicAnalyzer(str(src), str(repo / "rules"))
            engine.run_full_analysis(str(out), only="processes")
        data = load(out / "report_summary.json")
        status = load(src / "_derived/manifest.json")["parsers"]["evtx"]["status"]
        dims = data["coverage"]["dimensions_complete"]
        check("仅运行进程分析时不把 EVTX 列入已完成",
              "evtx" not in dims and not data["self_check"]["all_dimensions_covered"],
              f"EVTX={status}, 已完成维度数={len(dims)}, 全覆盖={data['self_check']['all_dimensions_covered']}")
        with (out / "timeline.csv").open(encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        first = next(row for row in rows if "synthetic-A" in row["description"])
        check("对照组，带时间的进程记录写入 CSV",
              first["timestamp"] == event_time and filename in first["source"],
              f"时间={first['timestamp']}, 来源={first['source']}")
        missing = next(row for row in rows if "synthetic-B" in row["description"])
        check("无事发时间时保持未知", missing["timestamp"] in ("", "unknown", "未知"),
              f"CSV timestamp={missing['timestamp']!r}")
        known = next(row for row in data["timeline"] if "synthetic-A" in row["event"])
        check("JSON 时间线保留事件时间和来源",
              bool(known.get("timestamp") and known.get("source")),
              f"实际字段={list(known)}")
        check("CSV 与 JSON 置信度一致", known["confidence"] == first["confidence"],
              f"输入风险分 80, CSV={first['confidence']}, JSON={known['confidence']}")
        doc = (repo / "references/REPORT_CONTRACT.md").read_text(encoding="utf-8")
        schema = json.loads(doc.split("```json", 1)[1].split("```", 1)[0])
        errors = list(Draft7Validator(schema).iter_errors(data))
        check("按仓库内嵌的 Draft 7 Schema 校验报告", not errors,
              f"错误数={len(errors)}, 自检={data['self_check']['json_fields_valid']}, "
              f"不符合枚举的值={[e.instance for e in errors if e.validator == 'enum'][:10]}")

        # 对评分函数做单元测试，直接注入单条合成发现，不伪造 EVTX 文件。
        for key in ("suspicious_processes", "evtx_traces", "silverfox_rmm", "browser_traces", "artifact_traces"):
            candidate = ir.ForensicAnalyzer(str(src), str(repo / "rules"))
            candidate.findings[key].append({"risk_level": "high", "confidence": 0.9})
            score, level, _ = candidate._calculate_threat_score()
            check(f"单条 high 发现参与评分 {key}", score > 0, f"得分={score}, 等级={level}")

        # 以普通说明文档模拟“仅提及”场景，内存中的测试 IOC 不写回规则库。
        notes = Path(tmp) / "notes"
        notes.mkdir()
        (notes / "notice.txt").write_text("Training notice only: 192.0.2.1", encoding="utf-8")
        incident = ir.ForensicAnalyzer(str(notes), str(repo / "rules"))
        incident.rules["ioc_library"] = {"ips": ["192.0.2.1"]}
        with contextlib.redirect_stdout(io.StringIO()), patch.object(
                ir, "lookup_iocs", return_value={}):
            incident.run_full_analysis(str(out), only="advanced")
        note_report = load(out / "report_summary.json")
        check("只有说明文本提及 IOC 时不认定存在 C2",
              not note_report["verdict"]["has_c2"],
              f"has_c2={note_report['verdict']['has_c2']}, 标题={[x['title'] for x in note_report['findings']]}")
        # 仅检查调用分派。使用文档保留地址，替换实际查询函数。
        with patch.object(intel, "query_ipinfo", return_value={}) as ipinfo:
            intel.multi_source_query_ip("192.0.2.1", {"sources": [], "ip_query_order": []})
        check("无启用情报源时不调用 IPinfo", not ipinfo.called,
              f"模拟调用次数={ipinfo.call_count}，未发送网络请求")
    print(f"共 {len(results)} 项，通过 {sum(results)} 项，待复核 {results.count(False)} 项。")
    return 0 if all(results) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"检查未完成，{type(exc).__name__} {exc}", file=sys.stderr)
        sys.exit(2)

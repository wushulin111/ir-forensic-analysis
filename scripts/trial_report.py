"""共享的维度登记表、评分、覆盖率与报告生成。"""
import csv
import html
import json
import re
from pathlib import Path
from reconstruction import EVENTS, collect_events, compare, correlate, put, read_json, snapshot, time_key

# bucket: (输出名称, --only 参数, 权重, 输入线索)
DIMS = {
    "suspicious_processes": ("process", "processes", 3, "process|tasklist|white_black|ps_aux"),
    "persistence_mechanisms": ("persistence", "persistence", 3, "run|startup|crontab|systemd|services|schtask|persistence"),
    "anomaly_accounts": ("account", "accounts", 2, "passwd|local_users|account|user|group"),
    "suspicious_ips": ("network", "ips", 4, "netstat|network|connection|tcp|udp"),
    "webshell_traces": ("webshell", "webshell", 3, "web|iis|apache|nginx"),
    "injection_indicators": ("injection", "injection", 4, "malfind|vad|inject|dlllist|ldrmodules|handles|memmap"),
    "lateral_movement": ("lateral", "lateral", 3, "netstat|network|connection|tcp|udp|logon|security|auth"),
    "advanced_indicators": ("advanced", "advanced", 4, r"\.(txt|log)$|process_|tasklist"),
    "signature_anomalies": ("signature", "signature", 3, "process_authenticode|process_name_anomalies"),
    "packer_indicators": ("packer", "packer", 3, "temp_mei|process_authenticode|process_tree|tasklist"),
    "ransomware_indicators": ("ransomware", "ransomware", 4, "encrypted_extensions|ransom_notes|vss_shadows"),
    "browser_traces": ("browser", "browser", 3, ""),
    "artifact_traces": ("artifact", "artifact", 3, ""),
    "evtx_traces": ("evtx", "evtx", 4, ""),
    "silverfox_rmm": ("silverfox", "silverfox", 4, "lsa_authentication_packages|credential_providers|suspicious_rmm_services|opaque_paired_files|silent_msiexec")
}
PARSERS = {"evtx": ["evtx"], "browser": ["browser"], "artifact": ["artifacts", "amcache", "jumplist", "prefetch"]}
RANK = {"none": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MULT = {"none": 0, "info": 0, "low": .5, "medium": 1, "high": 2, "critical": 3}
LEVEL = {"critical": "🔴 危急", "high": "🟠 高危", "medium": "🟡 中危", "low": "🟢 低危"}
STATUS = {"complete": "已解析对应输入", "limited": "仅有限线索", "not_run": "未运行", "no_input": "无对应输入", "missing_dep": "缺依赖",
          "error": "失败", "partial": "部分完成", "ok": "已解析", "cached": "已有解析结果"}


def severity(item):
    s = str(item.get("risk_level", "medium")).lower()
    return s if s in MULT and s != "none" else "medium"


def score_for(a):
    total = 0
    peak = 0
    for key, (_, _, weight, _) in DIMS.items():
        items = [severity(item) for item in a.findings[key]]
        total += weight * max((MULT[s] for s in items), default=0)
        peak = max(peak, max((RANK[s] for s in items), default=0))
    grade = ("critical" if total >= 25 or peak >= 4 else "high" if total >= 15 or peak >= 3
             else "medium" if total >= 5 or peak >= 2 else "low")
    return total, LEVEL[grade], "按预案复核，先保全证据"


def coverage_for(a):
    files = [p for p in a.extracted_path.rglob("*") if p.is_file() and "_derived" not in p.parts]
    from evidence_sources import coverage_basis
    valid=coverage_basis(a)
    states = {}
    executed=[]
    parsers = a.manifest.get("parsers", {})
    for key, (dim, cli, _, pattern) in DIMS.items():
        flags = [parsers.get(p, {}).get("status", "no_input") for p in PARSERS.get(dim, [])]
        candidates = a.loaded
        if dim in {"persistence", "network", "lateral", "injection", "silverfox"}:
            candidates = [path for path in a.loaded if path in a.txt_contents]
        good = bool(set(flags) & {"ok", "cached"} or a.findings[key] or
                    (pattern and any(re.search(pattern, Path(path).name, re.I) for path in candidates)))
        issue = next((s for s in flags if s in {"missing_dep", "error", "partial"}), None)
        if cli in a.ran:executed.append(dim)
        if cli not in a.ran:
            state = "not_run"
        elif issue:
            state = "partial" if good else issue
        elif dim in {'process','account','persistence','network'}:
            state='complete' if dim in valid else ('limited' if good else 'no_input')
        elif dim in {'advanced','webshell','lateral','injection'}:
            # Text matching, access logs and inventory cannot establish full coverage.
            state='limited' if good else 'no_input'
        elif good:
            state = "complete"
        else:
            state = "no_input"
        dependencies={'process':{'ps_aux','ps_ef','process_tree'},'account':{'passwd','local_users','account_status'},
                      'network':{'ss','ss_listen','netstat'},'persistence':{'systemd_unit_contents','bashrc_profile','crontab'}}
        if state=='complete' and any(str(x['source']).lower() in dependencies.get(dim,set()) for x in a.trace['gaps']):
            state='partial'
        states[dim] = state
    return dict(total_files=len(files), analyzed_files=len(a.loaded), skipped_files=a.skipped,
                dimensions_complete=[d for d, s in states.items() if s == "complete"],
                executed=executed, dimensions=states, parsers={k: v["status"] for k, v in parsers.items()})


def gaps_for(a, coverage, events, diff, ran_history):
    gaps = list(a.warnings)
    for name, p in a.manifest.get("parsers", {}).items():
        if p["status"] in ("missing_dep", "error", "partial"):
            gaps.append(f"{name} {STATUS[p['status']]}，核对依赖、解析清单与原件后重跑。")
    if a.skipped:
        gaps.append(f"{len(a.skipped)} 个文件读取异常，核对 skipped_files 和原始编码。")
    if len(coverage["dimensions_complete"]) < len(DIMS):
        gaps.append("存在未覆盖的维度，详见覆盖表。无发现不能排除入侵。")
    if not ran_history:
        return gaps + ["本次限定了检测范围，未重建历史事件。"]
    ids = {e["event_id"] for e in events}
    old_security = {e["event_id"] for e in events if e.get("channel","").casefold()=="security"}
    if not ids & {"4624", "ssh_Accepted"} and not old_security & {"528","540"}:
        gaps.append("缺成功登录记录。补充身份平台、VPN、堡垒机或 SSH 认证审计，核实账号和入口。")
    if not ids & {"1", "4688", "audit_syscall","audit_EXECVE"} and "592" not in old_security:
        gaps.append("缺历史进程或系统调用记录。优先补充 EDR、Sysmon、Security 4688 或 auditd。")
    elif not any(e["guid"] or e["session"] for e in events):
        gaps.append("缺进程 GUID 或会话标识，无法可靠串联。补充带结构化字段的事件日志。")
    if not ids & {"3", "5156"}:
        gaps.append("缺历史网络连接或放行记录。调取防火墙会话、代理、DNS 或 EDR 日志核实通信。")
    if ids & {"1102", "104"} or "517" in old_security:
        gaps.append("出现日志清除记录。核对维护工单及集中日志副本，排查缺失区间。")
    if any(e["time_basis"] == "unknown" for e in events):
        gaps.append("部分记录时间无法确定，未参与排序关联。请补充带年份和时区的日志。")
    if any(e["time_basis"] == "local" for e in events):
        gaps.append("存在未带时区的本地时间，单独排列，不与 UTC 记录自动关联。")
    if diff["status"] == "not_requested":
        gaps.append("尚无基线对比。如有经确认的正常快照，请使用 --compare-with。")
    if diff["missing"] or diff["status"] == "no_common_tables":
        gaps.append("部分或全部基线表缺失，未据此推断整表对象被删除。")
    if diff["changes"]:
        gaps.append("将基线差异与上线记录、补丁和账号审批记录逐项核对。")
    if a.findings["suspicious_ips"] or a.findings["advanced_indicators"]:
        gaps.append("网络或情报线索需核对进程、会话与传输审计，确认控制通信或外发结果。")
    return list(dict.fromkeys(gaps))


def clean(value):
    return html.escape(str(value or "—")).replace("|", "｜").replace("\n", " ").replace("\r", " ").replace("[", "［").replace("]", "］").replace(chr(96), "｀")


def report_md(data, rec):
    meta, verdict, cov = data["meta"], data["verdict"], data["coverage"]
    history, diff = rec["events"], rec["comparison"]
    ref = {e["id"]: e for e in history}
    lines = ["# 应急响应研判报告 · 6.1.1 本地测试", "",
             f"主机 **{clean(meta['hostname'])}**　平台 {meta['source_type']}　分析时间 {meta['analysis_time']}",
             f"采集时间 {clean(meta['collection_time'])}　离线分析　未执行外部查询或自动处置", "",
             f"## 规则评分 · {LEVEL[verdict['threat_level']]} · {verdict['threat_score']} 分" if verdict['score_applicable'] else "## 证据不足，暂不进行整机风险评级 · 单项发现仍须复核",
             f"最高发现等级 {verdict['max_severity']}　已运行 {len(cov['executed'])} 个维度　有对应输入 {len(cov['dimensions_complete'])}/{len(DIMS)}　"
             f"历史记录 {len(history)} 条　关联 {len(rec['links'])} 条　密集窗口 {len(rec['bursts'])} 个", "",
             "> 分数用于安排人工复核。缺少证据时低分不代表安全。时间相近、命中情报或出现密集操作均不能证明 AI 参与。", ""]
    checks = meta.get("integrity", {})
    if checks.get("supplement_sha256"):
        lines.append("已单列包外审计 SHA-256　"+checks["supplement_sha256"]+"，不在原包清单内。")
    if meta.get("collection_mode") == "demo":
        lines.insert(2, "**合成演示**　此包由测试数据生成，不代表本机发生过这些活动。")
    lines.extend(["## 归档核验与采集状态", "",
                  f"整包 {clean(checks.get('archive_status'))}　清单 {clean(checks.get('member_status'))}",
                  "摘要只校验内容一致性。另需核实交接来源。"])
    if meta.get("collection_modules"):
        lines.extend(["", "|来源|状态|条数或文件数|最早记录 UTC|最晚记录 UTC|备注|","|---|---|---|---|---|---|"])
        for m in meta["collection_modules"][:80]:
            lines.append("|"+"|".join(map(clean,[m.get("name"),m.get("status"),str(m.get("rows",m.get("file_count",""))),
                                                 m.get("first_record_utc"),m.get("last_record_utc"),m.get("reason") or m.get("error")]))+"|")
    from trace_review import sections
    lines.extend(sections(rec,clean))
    lines.extend(["","## 优先调查",""])
    if rec["bursts"]:
        lines.append("- **复核密集操作**　对照工单和身份审计，确认授权与执行主体。该提示独立于规则分。")
    if diff["changes"]:
        lines.append(f"- **核对 {len(diff['changes'])} 项基线差异**　请结合变更审批核实，详见下方对比。")
    hot = sorted(data["findings"], key=lambda f: -RANK[f["severity"]])
    for f in hot[:8]:
        lines.append(f"- {f['id']} · {f['severity']} · {clean(f['title'])}　{clean(f['detail'])}")
    if not hot:
        lines.append("已运行的规则未产生发现。历史关联和基线差异单独列示。" if cov['dimensions_complete'] else "证据不足以运行完整的评分维度。请查看历史记录和缺口。")
    lines.extend(["", "## 证据缺口与补证顺序", ""])
    lines.extend(f"{i}. {clean(g)}" for i, g in enumerate(rec["gaps"], 1))
    lines.extend(["", "## 行为链与短生命周期", "",
                  "按同主机进程 GUID、父进程 GUID 或登录会话关联。60 秒内至少 6 条、涵盖至少 3 类事件才标记密集窗口。请先排除运维、批处理和软件部署。"])
    for b in rec["bursts"][:15]:
        first, last = b["events"][0], b["events"][-1]
        lines.append(f"- 密集活动 {first} 至 {last}，{b['seconds']:.2f} 秒，{len(b['events'])} 条，依据 {b['basis']}。")
    for life in sorted(rec["lifetimes"], key=lambda v: v["seconds"])[:15]:
        lines.append(f"- {life['start']} → {life['end']}　{clean(life['process'])}　{life['seconds']:.2f} 秒" +
                     (" · 短生命周期" if life["short"] else ""))
    for edge in rec["links"][:30]:
        x, y = ref[edge["from"]], ref[edge["to"]]
        lines.append(f"- {x['id']} {clean(x['event'])} → {y['id']} {clean(y['event'])}　关联依据 {edge['basis']}")
    if not rec["links"]:
        lines.append("暂无可验证的相邻事件关联。")
    lines.extend(["", "## 基线对比", "",
                  f"状态 {diff['status']}　对比表 {clean(', '.join(diff['compared']))}　缺表 {clean(', '.join(diff['missing']))}　差异 {len(diff['changes'])} 项"])
    for change in diff["changes"][:40]:
        lines.append(f"- {change['change']} · {change['table']} · {clean(change['object'])} · {clean(', '.join(change['fields']))}")
    lines.extend(["", "## 历史事件摘录", "", "UTC、本地时间、未知时间分组显示。E 编号用于回查，完整记录见 history.jsonl。", "",
                  "|编号|时间|主机|事件|用户或进程|目标|证据位置|", "|---|---|---|---|---|---|---|"])
    for e in history[:80]:
        origin = e["source"] + (" 记录 " + e["record_id"] if e["record_id"] else " 行 " + str(e["row"]))
        lines.append("|" + "|".join(map(clean, [e["id"], e["timestamp"] or "未知", e["host"], e["event"],
                                                  e["process"] or e["user"], e["target"], origin])) + "|")
    lines.extend(["", "## 检测项与证据", "", "|编号|维度|等级 / 置信度|发现|依据|ATT&CK|",
                  "|---|---|---|---|---|---|"])
    for f in hot[:200]:
        lines.append("|" + "|".join(map(clean, [f["id"], f["dimension"], f["severity"] + " / " + f["confidence"],
                                                 f["title"], f["detail"] + " " + f.get("evidence", ""), ", ".join(f["attck_ids"])])) + "|")
    lines.extend(["", "## 检测时间线", "", "|时间|阶段|描述|来源|", "|---|---|---|---|"])
    for t in data["timeline"][:80]:
        lines.append("|" + "|".join(map(clean, [t["timestamp"] or "未知", t["phase"], t["event"], t["source"]])) + "|")
    lines.extend(["", "## 实际覆盖与校验", "", "|维度|状态|", "|---|---|"])
    lines.extend(f"|{d}|{STATUS[s]}|" for d, s in cov["dimensions"].items())
    lines.append(f"\n原始文件 {cov['total_files']} 个，读取文本及 CSV {cov['analyzed_files']} 个。JSON 校验 {data['self_check']['json_fields_valid']}。")
    lines.extend(["", "## 后续处置", "", "按单位预案升级，保全证据并核对业务影响。隔离、停服、删改或封禁须经授权复核。",
                  "本页为摘要。完整发现见 report_summary.json，原始分项见各维度 JSON，全部关联见 reconstruction.json。"])
    return "\n".join(lines) + "\n"


def review_index(data, history, rec):
    """仅使用受限字段，不携带原始文本、文件名或地址。"""
    by_id = {e["id"]: e for e in history}
    top = sorted(data["findings"], key=lambda f: -RANK[f["severity"]])[:80]
    windows = []
    for burst in rec["bursts"][:20]:
        labels = [EVENTS.get(by_id[e]["event_id"], "其他事件") for e in burst["events"][:30]]
        windows.append(dict(first=burst["events"][0], last=burst["events"][-1],
                            seconds=burst["seconds"], count=len(burst["events"]),
                            basis=burst["basis"], sequence_sample=labels))
    return {
        "schema": "ir-review-index-v1", "coverage": data["coverage"]["dimensions"],
        "priority_findings": [{k: f[k] for k in ("id", "dimension", "severity", "confidence")} for f in top],
        "finding_count": len(data["findings"]), "event_count": len(history),
        "short_process_examples": [{k: x[k] for k in ("start", "end", "seconds")}
                                   for x in rec["lifetimes"] if x["short"]][:30],
        "trace_counts": data["trace_counts"],
        "burst_count": len(rec["bursts"]), "burst_examples": windows,
        "baseline_status": rec["comparison"]["status"],
        "baseline_changes": len(rec["comparison"]["changes"]),
        "unknown_time_count": sum(e["time_basis"] == "unknown" for e in history),
    }


def generate(a, output):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    from trace_review import initial,finalize
    a.trace=initial()
    ran_history = a.full or "history" in a.ran
    history = collect_events(a) if ran_history else []
    rec = correlate(history)
    baseline = snapshot(a)
    diff = compare(baseline, a.compare_with)
    cov = coverage_for(a)
    rec.update(comparison=diff, gaps=gaps_for(a, cov, history, diff, ran_history))
    finalize(a,history,rec)
    a.timeline.sort(key=time_key)
    score, level, _ = score_for(a)
    data = a._build_summary(score, level, cov["total_files"], cov["analyzed_files"])
    data.update(meta=a.meta, coverage=cov, reconstruction=dict(events=len(history), links=len(rec["links"]),
                bursts=rec["bursts"], lifetimes=rec["lifetimes"], gaps=rec["gaps"], comparison=diff))
    data["trace_counts"]={k:len(a.trace[k]) for k in ("gaps","classic","requests","renames","chains","collector_bursts","launch_items","tcc")}
    data["trace_counts"].update(merged=a.trace["duplicates"],tcp_new=sum(a.trace["tcp_new"].values()),
        ntfs_events=sum(a.trace["ntfs"].values()),invalid=sum(a.trace["invalid"].values()),
        calls_without_matching_approval=sum(g["unmatched_approval"] for g in a.trace["requests"]))
    # Conservative gate for an overall rating. Preserve individual finding severities.
    usable=set(cov["dimensions_complete"])
    applicable=len(usable)>=2 and bool(usable & {"process","account","persistence","network","evtx"})
    data["verdict"]["score_applicable"]=applicable
    data["verdict"]["rating_basis"]="至少两个有对应输入的维度，含进程、账号、持久化、网络或事件日志之一"
    if not applicable:
        data["verdict"]["rule_level"]=data["verdict"]["threat_level"]
        data["verdict"]["threat_level"]="unknown"
    data["self_check"].update(all_dimensions_covered=len(cov["dimensions_complete"]) == len(DIMS),
                              timeline_built=bool(history or a.timeline), json_fields_valid=False,
                              config_risks_listed="config" in a.ran)
    try:
        from jsonschema import Draft7Validator
        validator = Draft7Validator(read_json(Path(__file__).resolve().parents[1] / "references/report.schema.json"))
        errors = [str(list(err.path)) + " " + err.message[:180] for err in validator.iter_errors(data)]
    except ImportError:
        errors = ["缺少 jsonschema，未执行契约校验。"]
    data["self_check"]["json_fields_valid"] = not errors
    data["validation_errors"] = errors
    for name, items in a.findings.items():
        put(out / (name + ".json"), items)
    put(out / "attack_heatmap.json", a._generate_attack_heatmap())
    put(out / "ioc_extracted.json", a.ioc_extracted)
    put(out / "baseline.json", baseline)
    put(out / "trace_review.json",a.trace)
    put(out / "reconstruction.json", rec)
    put(out / "report_summary.json", data)
    put(out / "ai_review_index.json", review_index(data, history, rec))
    with (out / "history.jsonl").open("w", encoding="utf-8") as f:
        for e in history:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    with (out / "timeline.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["timestamp", "phase", "description", "mitre_attack", "confidence", "source"])
        writer.writeheader()
        for row in a.timeline:
            writer.writerow({k: "'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "@", "+", "-")) else v
                             for k, v in row.items()})
    from report_view import render
    md = report_md(data, dict(rec, events=history))
    (out / "incident_report.md").write_text(md, encoding="utf-8")
    (out / "incident_report.html").write_text(render(md), encoding="utf-8")
    if errors:
        print("报告校验未通过，请核对 validation_errors", errors[:3])

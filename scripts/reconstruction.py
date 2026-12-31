"""静态证据关联。只在同一主机和可信标识范围内推断关联，缺时间不补时。"""
import hashlib
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

EVENTS = {
    "1": "进程创建", "3": "网络连接", "5": "进程退出", "7": "模块加载",
    "11": "文件创建", "13": "注册表变更", "22": "DNS 查询",
    "4624": "登录成功", "4625": "登录失败", "4634": "注销", "4647": "主动注销",
    "4672": "特权分配", "4688": "进程创建", "4689": "进程退出",
    "4698": "创建任务", "4720": "账号创建", "4726": "账号删除", "4732": "本地组变更",
    "7045": "服务安装", "1102": "日志清除", "104": "日志清除", "4104": "脚本块",
    "5156": "连接放行", "5157": "连接阻断", "1116": "防护告警", "1117": "防护处置",
}
SOURCES = ("evtx_events.csv", "security_key_events.csv", "sysmon_events.csv",
           "history_events.csv", "security_4688.csv", "sysmon_1.csv", "sysmon_7.csv")
HOST_LOGS = {"auth_log.txt", "secure_log.txt", "auth.log", "secure", "audit.log", "audit_log.txt"}
PLACEHOLDERS = {"", "-", "none", "unknown", "null", "0", "0x0", "00000000-0000-0000-0000-000000000000"}


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def put(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def field(row, *keys):
    for key in keys:
        val = str(row.get(key) or "").strip()
        if val and val != "-":
            return val
    return ""


def normalize_time(value):
    """保留无时区的本地时间，禁止与 UTC 自动混排。"""
    value = str(value or "").strip()
    if not value:
        return None, "unknown"
    try:
        if not re.search(r"\d:\d", value):
            return None, "unknown"
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00").replace("/", "-"))
        except ValueError:
            dt = datetime.strptime(value.replace("/", "-"), "%Y-%m-%d %H:%M:%S")
        if dt.tzinfo is None:
            return dt.isoformat(), "local"
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), "utc"
    except (ValueError, OverflowError):
        return None, "unknown"


def time_key(row):
    stamp, basis = normalize_time(row.get("timestamp"))
    return ({"utc": 0, "local": 1, "unknown": 2}[basis], (stamp or "").rstrip("Z"))


def label(value):
    value = value.casefold().strip("{} ")
    return value if value not in PLACEHOLDERS else ""


def metadata(a):
    root = a.extracted_path
    files = sorted(root.rglob("collection_manifest.json"))
    m = {}
    if len(files) > 1:
        raise ValueError("发现多个采集清单。请分别分析每台主机，避免跨主机混合。")
    if files:
        try:
            m = read_json(files[0])
            if not isinstance(m, dict):
                raise ValueError()
        except (ValueError, OSError):
            m = {}
            a.warnings.append("采集清单无法读取，核对原始清单及主机标识。")
    host = field(m, "hostname", "computer")
    names = set(a.csv_rows)
    legacy_ps2 = False
    legacy_mac = False
    for path, content in a.txt_contents.items():
        src = Path(path)
        if src.name.casefold() == "ir_metadata.txt" and content.startswith("Script: IR_Collect_PS2 "):
            legacy_ps2 = True
            match = re.search(r"(?m)^Host:[ \t]*([^\r\n]+)", content)
        elif (src.name.casefold() == "metadata.txt" and src.parent.name.casefold() == "11_metadata"
              and content.startswith("macOS 取证包元数据")):
            legacy_mac = True
            match = re.search(r"(?m)^主机名:[ \t]*([^\r\n]+)", content)
        else:
            continue
        if match and match[1].strip():
            if host and host.casefold() != match[1].strip().casefold():
                raise ValueError("主机标识冲突，无法作为同一台主机继续分析。")
            host = match[1].strip()
    system = next((t for f, t in a.txt_contents.items() if Path(f).name.lower() == "system_info.txt"), "")
    if re.search(r"(?m)^Linux\s+(\S+)", system):
        host = host or re.search(r"(?m)^Linux\s+(\S+)", system).group(1)
    for name,body in a.txt_contents.items():
        if Path(name).name.lower()=='ir_metadata.txt':
            h=re.search(r'(?mi)^(?:Host|主机名):[ \t]*([^\r\n]+)',body)
            if h:
                if host and host.casefold()!=h[1].strip().casefold(): raise ValueError('主机名与 IR_metadata 不符')
                host=h[1].strip()
    if legacy_mac or "Darwin" in system or "macos" in str(m.get("os", "")).lower() or re.search(
            r"(?im)^ProductName:[ \t]*(macOS|Mac OS X)\b", system):
        a.source_type = "macos"
    elif legacy_ps2 or any(p.suffix.lower()==".evt" for p in root.rglob("*")) or names & {"source_status.csv","ntfs_trace_changes.csv","netstat_delta.csv","timeline.csv","process_tree.csv", "tasklist.csv", "security_key_events.csv", "local_users.csv",
                  "sysmon_events.csv", "evtx_events.csv", "white_black_history_alerts.csv",
                  "services_detail.csv"} or any(root.rglob("*.evtx")):
        a.source_type = "windows"
    elif "linux" in str(m.get("os","")).lower() or "Linux" in system or any(Path(f).name.lower() in HOST_LOGS | {"passwd.txt"} for f in a.txt_contents):
        a.source_type = "linux"
    else:
        a.source_type = "unknown"
    if a.source_type=="unknown":
        if any(Path(f).name.lower() in {"ps_ef.txt","processes.txt","bashrc_profile.txt","ps_aux.txt"} for f in a.txt_contents):
            a.source_type="linux"
        elif any(Path(f).name.lower().startswith(("run_hk","tasklist","winlogon","schtasks","runonce","run.txt")) for f in a.txt_contents):
            a.source_type="windows"
    if m.get("modules_failed") or m.get("modules_partial"):
        a.warnings.append("采集清单记录了失败或部分完成的模块，请核对 collection_manifest.json。")
    raw = field(m, "collection_time")
    if not raw:
        for f, text in a.txt_contents.items():
            name = Path(f).name.casefold()
            if name == "ir_metadata.txt" or (name == "metadata.txt" and legacy_mac):
                capture = re.search(r"(?m)^(?:EndUTC|结束 UTC|采集时间):[ \t]*(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)\s*$", text)
                if capture:
                    raw = capture[1]
                    break
    stamp, _ = normalize_time(raw)
    if str(m.get("script_version", "")).startswith("5.4") and raw.endswith("Z") and "time_basis" not in m:
        a.warnings.append("旧版采集清单的 Z 可能标在本地时间后，未按 UTC 使用，请核对主机时区。")
        stamp = None
    modules = [r for r in (m.get("modules") or []) if isinstance(r, dict)] if isinstance(m.get("modules"), list) else []
    addresses=m.get("ip_addresses",[])
    if isinstance(addresses,str): addresses=addresses.split(",")
    if not isinstance(addresses,list):addresses=[]
    for fn,body in a.txt_contents.items():
        key=Path(fn).name.casefold()
        if key=="ir_metadata.txt" or (key=="metadata.txt" and legacy_mac):
            addr=re.search(r"(?mi)^IP(?:\(s\)|地址)?:[ \t]*([^\r\n]+)",body)
            if addr: addresses.extend(re.split(r"[,\s]+",addr[1]))
        if key=="ipconfig.txt" and legacy_ps2:
            addresses.extend(re.findall(r"(?mi)^\s*IPv4[^:\r\n]*:[ \t]*([\d.]+)",body))
    return {"hostname": host, "source_type": a.source_type, "os": field(m, "os") or a.source_type,
            "integrity": getattr(a, "integrity", {}), "collection_mode": field(m, "mode"),
            "collection_status": field(m, "status"), "collection_start": field(m, "collection_start"),
            "collection_modules": modules, "window_hours": m.get("window_hours"),
            "collection_time": stamp, "collection_time_raw": raw, "analysis_time": datetime.now(timezone.utc).isoformat(),
            "ip_addresses": sorted({x.strip() for x in addresses if isinstance(x,str) and x.strip()})}


def collect_events(a):
    host = a.meta["hostname"]
    from trace_inputs import extras, title
    from trace_review import initial
    if not hasattr(a, "trace"):
        a.trace=initial()
    events, seen = [], {}

    def append(row, source, num):
        code = field(row, "event_id", "eventid", "id")
        if not code:
            return
        channel = field(row, "channel", "logname") or ("Security" if "security" in source.lower() else "")
        rid = field(row, "record_id", "recordid", "eventrecordid")
        computer = field(row, "computer", "hostname", "host") or host
        raw = field(row, "timeutc", "timecreatedutc", "timestamp", "timecreated", "event_time", "utctime")
        stamp, basis = normalize_time(raw)
        if host and computer and computer.casefold()!=host.casefold():
            if "." not in host and computer.casefold().split(".")[0]==host.casefold():
                computer=host
            else:
                a.trace["invalid"]["foreign-host"]+=1
                return
        key = (computer.casefold(), channel.casefold(), rid, code, stamp)
        if rid and channel and stamp:
            if key in seen:
                e=seen[key]
                e.setdefault("also_observed",[]).append([str(source),num])
                a.trace["duplicates"]+=1
                for dst,cols in {"guid":["processguid","process_guid"],"parent_guid":["parentprocessguid","parent_guid"],
                                 "remote_port":["remoteport","remote_port","destinationport","destport"],"logon_type":["logontype","logon_type"],
                                 "target":["destinationip","destaddress","destination","remoteip","ip","ipaddress","artifact"],
                                 "source_ip":["sourceip","source_ip","sourceaddress"],"initiated":["initiated"],"direction":["direction"],"user":["user","targetusername"],
                                 "process":["image","process"],"pid":["pid","processid"]}.items():
                    if not e.get(dst): e[dst]=field(row,*cols)
                return
        eid = "E" + str(len(events) + 1).zfill(6)
        process = field(row, "process", "newprocessname", "image", "processname", "application")
        ref = field(row, "source_file","sourcefile") or source
        target = field(row, "destinationip", "destaddress", "destination", "targetfilename",
                       "targetobject", "queryname", "service", "ip","ipaddress","remoteip","artifact")
        session = label(field(row, "logon_id", "logonid", "session_id", "targetlogonid", "subjectlogonid"))
        if channel == "auditd" and session:
            session = "audit:" + session if session != "4294967295" else ""
        if session in ("0x3e7", "0x3e4", "0x3e5", "999", "996", "997", "4294967295"):
            session = ""
        ev = dict(id=eid, timestamp=stamp, time_raw=raw, time_basis=basis, host=computer,
                  event_id=code, event=title(channel,code) or field(row,"event") or EVENTS.get(code) or "事件 " + code,
                  source=ref, row=num, table=source, record_id=rid, channel=channel,
                  user=field(row, "user", "targetusername", "subjectusername"), session=session,
                  guid=label(field(row, "process_guid", "processguid")),
                  parent_guid=label(field(row, "parent_guid", "parentprocessguid")),
                  pid=field(row, "pid", "newprocessid", "processid"), process=process,
                  parent_pid=field(row, "parent_pid", "parentprocessid"), target=target)
        for k in ("request_id","approval_id","outcome","file_ref","reason","byte_offset","provider","scope","local_endpoint","direction","initiated"):
            if k in row:ev[k]=row[k]
        ev["remote_port"]=field(row,"remoteport","remote_port","destinationport","destport")
        ev["source_ip"]=field(row,"source_ip","sourceip","sourceaddress")
        ev["logon_type"]=field(row,"logon_type","logontype")
        ev["activity_id"]=label(field(row,"activityid","activity_id"))
        if rid and channel and stamp: seen[key]=ev
        events.append(ev)
        return ev

    for name in SOURCES:
        for n, row in enumerate(a._csv(name), 2):
            r = dict(row)
            if name in ("sysmon_1.csv", "sysmon_7.csv", "security_4688.csv"):
                r.setdefault("event_id", name.split("_")[1].split(".")[0])
            append(r, r.get("_source", name), r.get("_row", n))
    for n,row in enumerate(a._csv("timeline.csv"),2):
        if "timeutc" in row and "channel" in row and "eventid" in row:
            append(row,row["_source"],row.get("_row",n))
    if hasattr(a, "extracted_path"):
        extras(a,append)
    for n, row in enumerate(a._csv("prefetch.csv"), 2):
        # 原始目录清单 Name / Length / LastWriteTime 不能代表运行事件。
        if not field(row, "executable") or not field(row, "last_run"):
            continue
        append(dict(timestamp=row.get("last_run"), process=row.get("executable"),
                    event_id="prefetch", event="Prefetch 末次运行痕迹", channel="Prefetch",
                    source_file=row.get("file")), row.get("_source", "prefetch.csv"), n)
    for path, text in a.txt_contents.items():
        if Path(path).name.lower() not in HOST_LOGS:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if "type=SYSCALL" in line and "audit(" in line:
                match = re.search(r"audit\(([\d.]+):(\d+)\)", line)
                if not match:
                    continue
                args = dict(re.findall(r'\b(\w+)=("[^"]*"|\S+)', line))
                try:
                    t = datetime.fromtimestamp(float(match[1]), timezone.utc).isoformat()
                except (ValueError, OverflowError, OSError):
                    t = ""
                append(dict(timestamp=t, event_id="audit_syscall", event="审计系统调用", record_id=match[2],
                            user=args.get("auid"), session_id=args.get("ses"), pid=args.get("pid"),
                            process=args.get("exe", "").strip('"'), channel="auditd"), path, n)
    return sorted(events, key=time_key)


def correlate(events):
    """仅显式进程 GUID / 会话 ID 建边。60 秒窗口是排查提示，不代表入侵。"""
    groups = defaultdict(list)
    for e in events:
        if not e["timestamp"]:
            continue
        for kind in ("guid", "session"):
            if e[kind]:
                key = (e["host"].casefold(), e["time_basis"], kind, e[kind])
                groups[key].append(e)
    links, lifetimes, bursts = [], [], []
    for (host, basis, kind, ident), rows in groups.items():
        start, previous, window, last_flag = None, None, deque(), None
        for e in rows:
            dt = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
            reset = (kind == "session" and e["event_id"] == "4624") or (kind == "guid" and e["event_id"] == "1")
            if reset or (previous and (dt - previous[0]).total_seconds() > 300):
                previous, last_flag = None, None
                window.clear()
            if previous:
                links.append({"from": previous[1]["id"], "to": e["id"], "basis": kind,
                              "seconds": (dt - previous[0]).total_seconds()})
            previous = dt, e
            if kind == "guid" and e["event_id"] == "1":
                start = dt, e
            if kind == "guid" and e["event_id"] == "5" and start:
                elapsed = (dt - start[0]).total_seconds()
                lifetimes.append({"start": start[1]["id"], "end": e["id"], "seconds": elapsed,
                                  "process": start[1]["process"], "short": elapsed <= 30})
                start = None
            while window and (dt - window[0][0]).total_seconds() > 60:
                window.popleft()
            window.append((dt, e))
            if len(window) >= 6 and (not last_flag or (dt - last_flag).total_seconds() > 60):
                if len({ev["event_id"] for _, ev in window}) >= 3:
                    bursts.append({"basis": kind, "events": [ev["id"] for _, ev in window],
                                   "seconds": (dt - window[0][0]).total_seconds()})
                    last_flag = dt
            if e["event_id"] in ("4634", "4647", "5") and (kind == "guid") == (e["event_id"] == "5"):
                window.clear()
                previous, last_flag = None, None
    for e in events:
        if e["parent_guid"] and e["event_id"] == "1" and e["timestamp"]:
            group = groups.get((e["host"].casefold(), e["time_basis"], "guid", e["parent_guid"]), [])
            parents = [p for p in group if p["event_id"] == "1" and time_key(p) <= time_key(e)]
            if len(parents) == 1 and parents[0]["id"] != e["id"]:
                links.append({"from": parents[0]["id"], "to": e["id"], "basis": "parent_guid"})
    # Security 没有 GUID 时，仅接受同主机、PID、会话与映像名都相符的短时配对。
    pending = {}
    for e in events:
        if not e["timestamp"] or not e["pid"] or e["event_id"] not in ("4688", "4689"):
            continue
        pid = e["pid"].casefold()
        try:
            pid = str(int(pid, 16 if pid.startswith("0x") else 10))
        except ValueError:
            continue
        key = (e["host"].casefold(), e["time_basis"], pid)
        prev = pending.pop(key, None)
        if e["event_id"] == "4688":
            pending[key] = e
        elif (prev and e["session"] and prev["session"] == e["session"] and e["process"]
              and e["process"].casefold() == prev["process"].casefold()):
            def moment(r):
                return datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00"))
            seconds = (moment(e) - moment(prev)).total_seconds()
            if 0 <= seconds <= 300:
                lifetimes.append(dict(start=prev["id"], end=e["id"], process=e["process"],
                                      seconds=seconds, short=seconds <= 30, basis="pid_session_image"))
    return dict(links=links, lifetimes=lifetimes, bursts=bursts)


def snapshot(a):
    """刻意不把密码、完整命令行、易变 PID 或上次登录时间写进基线。"""
    tables = {}
    layouts = {
        "services_detail.csv": (("name",), ("pathname", "startmode", "startname")),
        "local_users.csv": (("name",), ("enabled",)),
        "process_tree.csv": (("executablepath", "name"), ("name",)),
        "process_authenticode.csv": (("filepath", "path", "executablepath", "processpath"), ("sha256", "signaturestatus")),
        "schtasks.csv": (("taskname", "任务名", "任务名称"), ("task to run", "要运行的任务", "run as user", "运行用户身份")),
    }
    for name, (names, fields) in layouts.items():
        table = {}
        for r in a._csv(name):
            obj = field(r, *names).casefold()
            if obj:
                table[obj] = {k: hashlib.sha256(field(r, k).encode()).hexdigest() for k in fields if field(r, k)}
        if table:
            tables[name] = table
    for path, text in a.txt_contents.items():
        if Path(path).name.lower() == "passwd.txt":
            for line in text.splitlines():
                parts = line.split(":")
                if len(parts) == 7 and parts[2].isdecimal():
                    tables.setdefault("passwd.txt", {})[parts[0]] = {"uid": parts[2], "shell": parts[6]}
    return dict(schema="ir-baseline-v1", host=a.meta["hostname"], collection_time=a.meta["collection_time"],
                tables=tables)


def compare(current, path):
    result = dict(status="not_requested", changes=[], missing=[], compared=[])
    if not path:
        return result
    file = Path(path)
    baseline = read_json(file / "baseline.json" if file.is_dir() else file)
    if baseline.get("schema") != current["schema"] or not isinstance(baseline.get("tables"), dict):
        raise ValueError("请指定试用版生成的 baseline.json 或其报告目录。")
    if not current["host"] or not baseline.get("host"):
        raise ValueError("缺少主机名，拒绝自动对比。请使用 --host 指定并核对同一主机。")
    if current["host"].casefold() != baseline["host"].casefold():
        raise ValueError("基线主机与当前主机不一致，已停止对比。")
    old, new = baseline["tables"], current["tables"]
    result["missing"] = sorted(old.keys() ^ new.keys())
    result["compared"] = sorted(old.keys() & new.keys())
    result["status"] = "compared" if result["compared"] else "no_common_tables"
    for table in result["compared"]:
        before, after = old[table], new[table]
        for obj in sorted(before.keys() | after.keys()):
            if before.get(obj) == after.get(obj):
                continue
            status = "新增" if obj not in before else "本次未见" if obj not in after else "变化"
            a, b = before.get(obj, {}), after.get(obj, {})
            result["changes"].append({"table": table, "object": obj, "change": status,
                                      "fields": sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))})
    return result

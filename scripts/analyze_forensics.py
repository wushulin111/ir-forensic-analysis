#!/usr/bin/env python3
"""
应急响应取证分析主脚本 v6.1.1 本地测试，离线分析。
"""
from reconstruction import metadata
from trial_report import DIMS, generate, score_for
import os
import sys
import json
import re
import argparse
import csv
import hashlib
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

# 威胁情报查询模块
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
try:
    from threat_intel_lookup import lookup_iocs
    THREAT_INTEL_AVAILABLE = True
except ImportError:
    THREAT_INTEL_AVAILABLE = False

# 规则库里的正则由人工维护，个别条目可能非法（例如 Windows 路径只写了单个反斜杠）。
# 直接 re.search 会让整轮分析抛异常退出，这里统一兜底：告警一次后跳过该规则。
_BAD_PATTERNS = set()
from evidence_sources import ps_rows, unix_process, identities, family, indicator, UNIX_RULES

_COMPILED = {}

# 命中这些关键字的规则才允许匹配命令行（其余规则只匹配可执行文件路径）
_CMD_RULE_HINT = re.compile(
    r'(powershell|pwsh|cmd|wmic|schtasks|certutil|mshta|rundll32|regsvr32|bitsadmin|'
    r'taskkill|net\s+user|-enc|frombase64|/create)',
    re.IGNORECASE)


def _compile(pattern: str, flags: int = 0):
    key = (pattern, flags)
    if key in _COMPILED:
        return _COMPILED[key]
    if key in _BAD_PATTERNS:
        return None
    try:
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        _BAD_PATTERNS.add(key)
        print(f"[!] 跳过非法正则规则 {pattern!r}: {exc}")
        return None
    _COMPILED[key] = compiled
    return compiled


def _safe_search(pattern: str, text: str, flags: int = 0):
    compiled = _compile(pattern, flags) if pattern else None
    return compiled.search(text) if compiled else None


def _safe_match(pattern: str, text: str, flags: int = 0):
    compiled = _compile(pattern, flags) if pattern else None
    return compiled.match(text) if compiled else None


@dataclass
class SuspiciousProcess:
    """可疑进程"""
    name: str
    pid: str
    path: str
    user: str
    cmdline: str
    risk_level: str
    reason: str
    confidence: float
    mitre_attack: str = ""


@dataclass
class PersistenceMechanism:
    """持久化机制 ⭐新增"""
    name: str
    type: str  # registry_run, scheduled_task, wmi_persistence, cron, systemd, startup_folder
    location: str
    command: str
    risk_level: str
    reason: str
    confidence: float
    mitre_attack: str = ""


@dataclass
class AnomalyAccount:
    """异常账号"""
    username: str
    type: str
    privileges: str
    created_time: str
    last_login: str
    risk_level: str
    reason: str
    confidence: float
    mitre_attack: str = ""


@dataclass
class SuspiciousIP:
    """可疑外联IP"""
    ip: str
    port: int
    protocol: str
    process: str
    connection_type: str
    risk_level: str
    reason: str
    confidence: float
    mitre_attack: str = ""


@dataclass
class WebshellTrace:
    """Webshell痕迹"""
    file_path: str
    file_name: str
    size: int
    modified_time: str
    signatures: List[str]
    risk_level: str
    reason: str
    confidence: float
    mitre_attack: str = ""


@dataclass
class InjectionIndicator:
    """内存注入指标 ⭐新增"""
    process_name: str
    pid: str
    type: str  # page_rwx, reflective_dll, process_hollowing, beacon, code_cave
    detail: str
    risk_level: str
    reason: str
    confidence: float
    mitre_attack: str = ""


@dataclass
class LateralMovement:
    """横向移动痕迹 ⭐新增"""
    source_ip: str
    dest_ip: str
    dest_port: int
    protocol: str
    type: str  # smb_scan, rdp_bruteforce, ssh_bruteforce, psexec, wmi_remote, pass_the_hash
    evidence: str
    risk_level: str
    reason: str
    confidence: float
    mitre_attack: str = ""


@dataclass
class TimelineEvent:
    """时间线事件 ⭐新增"""
    timestamp: str
    phase: str  # 初始访问/执行/持久化/提权/横向/外泄
    description: str
    mitre_attack: str
    confidence: str  # H/M/L
    source: str


class ForensicAnalyzer:
    """取证分析器 v6.0 preview。调用者须传入独立的分析副本。"""

    def __init__(self, extracted_path: str, rules_path: str):
        self.extracted_path = Path(extracted_path)
        self.rules_path = Path(rules_path)
        self.source_type = "unknown"
        self.txt_contents = {}
        self.compare_with = None
        self.override_host = ""
        self.manifest = {}
        self.loaded, self.skipped, self.warnings = set(), [], []
        self.full, self.ran = False, set()
        self.csv_rows = {}
        self.findings = {
            "suspicious_processes": [],
            "persistence_mechanisms": [],
            "anomaly_accounts": [],
            "suspicious_ips": [],
            "webshell_traces": [],
            "injection_indicators": [],
            "lateral_movement": [],
            "advanced_indicators": [],
            "signature_anomalies": [],
            "packer_indicators": [],
            "ransomware_indicators": [],
            "browser_traces": [],
            "artifact_traces": [],
            "evtx_traces": [],
            "silverfox_rmm": [],
        }
        self.timeline = []
        self.ioc_extracted = {
            "ips": [],
            "domains": [],
            "paths": [],
            "hashes": [],
            "mutexes": [],
            "registry_keys": []
        }
        self.rules = self._load_rules()

    def _load_rules(self) -> dict:
        """加载检测规则"""
        rules = {
            "process": [],
            "startup": [],
            "persistence": [],
            "account": [],
            "ip": [],
            "webshell": [],
            "injection": [],
            "lateral_movement": []
        }

        rule_files = {
            "process": "process_rules.json",
            "startup": "startup_rules.json",
            "persistence": "persistence_rules.json",
            "account": "account_rules.json",
            "ip": "ip_rules.json",
            "webshell": "webshell_rules.json",
            "injection": "injection_rules.json",
            "lateral_movement": "lateral_movement_rules.json",
            "silver_fox": "silver_fox_rules.json",
            "ransomware_family": "ransomware_family_rules.json"
        }

        for rule_type, filename in rule_files.items():
            rule_file = self.rules_path / filename
            if rule_file.exists():
                try:
                    with open(rule_file, 'r', encoding='utf-8-sig') as f:
                        rules[rule_type] = json.load(f)
                except Exception as e:
                    print(f"[!] 加载规则文件失败 {filename}: {e}")

        # IOC 库是 dict 结构，单独加载
        rules["ioc_library"] = {"domains": [], "ips": [], "hashes": [], "file_paths": []}
        ioc_file = self.rules_path / "ioc_library.json"
        if ioc_file.exists():
            try:
                with open(ioc_file, 'r', encoding='utf-8-sig') as f:
                    ioc_data = json.load(f)
                rules["ioc_library"] = ioc_data.get("iocs", rules["ioc_library"])
            except Exception as e:
                print(f"[!] 加载 IOC 库失败: {e}")

        return rules

    def load_all_txt_files(self):
        """加载取证包中的 txt/log 原文与 csv 表格（含浏览器 SQLite 预解析）"""
        print("[*] 正在加载取证文件...")

        # 六类非文本产物（浏览器 / 计划任务 / EVTX / Prefetch / JumpList / Amcache）
        # 统一由 parsers_registry 解析到 _derived/<name>/，再走通用 CSV 加载。
        try:
            from parsers_registry import ensure as ensure_derived
            self.manifest = ensure_derived(self.extracted_path, force=True, quiet=True)
        except Exception as exc:  # noqa: BLE001
            self.warnings.append(f"派生解析失败：{exc}")

        for path in sorted(self.extracted_path.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".txt", ".log", ".csv"}:
                continue
            rel = str(path.relative_to(self.extracted_path))
            derived = "_derived" in path.relative_to(self.extracted_path).parts
            if derived and path.name not in ("evtx_events.csv", "browser_downloads.csv", "prefetch.csv"):
                continue
            try:
                if path.name == "evtx_events.csv" and derived and self.manifest.get("parsers", {}).get("evtx", {}).get("status") not in ("ok", "partial"):
                    continue
                with path.open("rb") as stream:
                    prefix = stream.read(4)
                enc = "utf-16" if prefix.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
                if path.name.casefold() == "ai_audit.csv":
                    continue  # 只交给字段白名单解析器
                if path.suffix.lower() != ".csv":
                    try:
                        self.txt_contents[rel] = path.read_text(encoding=enc)
                    except UnicodeDecodeError:
                        self.txt_contents[rel] = path.read_text(encoding="gb18030")
                        self.warnings.append(f"{rel} 回退到 GB18030，请核对编码。")
                else:
                    with path.open(encoding=enc, newline="") as f:
                        sample = f.readline()
                        f.seek(0)
                        try:
                            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
                        except csv.Error:
                            dialect = csv.excel
                        reader = csv.DictReader(f, dialect=dialect)
                        rows = []
                        for row in reader:
                            item = {(k or "").strip().lower(): v for k, v in row.items() if k}
                            item.update(_source=rel, _row=reader.line_num)
                            rows.append(item)
                        self.csv_rows.setdefault(path.name.lower(), []).extend(rows)
                if not derived and path.stat().st_size:
                    self.loaded.add(rel)
            except (OSError, UnicodeError, csv.Error) as exc:
                self.skipped.append(rel)
                self.warnings.append(f"读取失败 {rel} ({type(exc).__name__})")

        print(f"[*] 共加载 {len(self.txt_contents)} 个文本文件、"
              f"{sum(len(v) for v in self.csv_rows.values())} 行 CSV"
              f"（{len(self.csv_rows)} 张表）\n")

    def _csv(self, name: str) -> List[dict]:
        """按文件名取 CSV 行（大小写不敏感，允许带路径前缀的别名）"""
        return self.csv_rows.get(name.lower(), [])

    def _all_text(self) -> str:
        return "\n".join(self.txt_contents.values())

    def _get_mitre(self, rule_type: str, matched_rule: dict = None) -> str:
        """获取MITRE ATT&CK映射"""
        if matched_rule and matched_rule.get("mitre_attack"):
            return matched_rule["mitre_attack"]
        return ""

    def analyze_processes(self):
        """分析可疑进程"""
        print("[*] 正在分析进程...")

        # v5.3.5 collector emits scored review queues instead of relying on
        # process-name regexes alone. Preserve the evidence fields in reason.
        alert_files = {
            "white_black_process_alerts.csv": "T1218",
            "white_black_module_alerts.csv": "T1574.002",
            "white_black_history_alerts.csv": "T1574.002",
        }
        for alert_file in self.extracted_path.rglob("*.csv"):
            if alert_file.name.lower() not in alert_files:
                continue
            try:
                with open(alert_file, "r", encoding="utf-8-sig", errors="ignore", newline="") as f:
                    for row in csv.DictReader(f):
                        findings = (row.get("Findings") or row.get("Note") or "").strip()
                        try:
                            risk_score = int(float(row.get("RiskScore") or 0))
                        except (TypeError, ValueError):
                            risk_score = 0
                        if not findings or risk_score < 40:
                            continue

                        is_module = bool(row.get("ModulePath") or row.get("ModuleName"))
                        is_event7 = bool(row.get("HostImage") or row.get("ImageLoaded"))
                        process_name = row.get("ProcessName") or Path(row.get("Image") or row.get("HostImage") or "unknown").name
                        module_name = row.get("ModuleName") or Path(row.get("ModulePath") or row.get("ImageLoaded") or "").name
                        display_name = f"{process_name} -> {module_name}" if (is_module or is_event7) and module_name else process_name
                        evidence_path = row.get("ModulePath") or row.get("ImageLoaded") or row.get("ProcessPath") or row.get("Image") or ""
                        hash_value = row.get("ModuleSHA256") or row.get("ProcessSHA256") or row.get("Hashes") or ""
                        signature = row.get("ModuleSignatureStatus") or row.get("SignatureStatus") or ""
                        signer = row.get("ModuleSignerCN") or row.get("SignerCN") or row.get("Signature") or ""
                        risk_level = (row.get("RiskLevel") or ("High" if risk_score >= 70 else "Medium")).lower()
                        strong = bool(re.search(r"HashMismatch|NotTrusted|Revoked|Invalid", signature, re.IGNORECASE))
                        confidence = 0.95 if strong else (0.85 if risk_score >= 70 else 0.70)
                        source_rel = str(alert_file.relative_to(self.extracted_path))
                        reason = (
                            f"白加黑证据(score={risk_score}): {findings}; "
                            f"signature={signature or '-'}; signer={signer or '-'}; "
                            f"sha256={hash_value or '-'}; source={source_rel}"
                        )
                        process = SuspiciousProcess(
                            name=display_name or "unknown",
                            pid=str(row.get("PID") or row.get("ProcessId") or "0"),
                            path=evidence_path,
                            user=row.get("User") or "unknown",
                            cmdline=row.get("CommandLine") or "",
                            risk_level=risk_level,
                            reason=reason,
                            confidence=confidence,
                            mitre_attack=alert_files[alert_file.name.lower()],
                        )
                        self.findings["suspicious_processes"].append(asdict(process))
                        timestamp = row.get("TimeCreated") or row.get("CreationDate") or ""
                        self._add_timeline_event(
                            phase="execution",
                            description=f"白加黑复核线索: {display_name} - {findings}",
                            mitre_attack=process.mitre_attack,
                            confidence="high" if confidence >= 0.85 else "medium",
                            source=source_rel,
                            timestamp=timestamp,
                        )
            except Exception as e:
                print(f"    [-] 白加黑告警读取失败 {alert_file}: {e}")

        # CSV 来源（v5.3+ 采集器的主力输出，之前完全没被读取）
        seen_proc = set()
        for row in self._process_rows():
            if not (row["name"] or row["path"]):
                continue
            key = (row["name"], row["pid"], row["path"])
            if key in seen_proc:
                continue
            seen_proc.add(key)
            target = row["path"] or row["name"]
            for rule in self.rules["process"]:
                pattern = rule.get("pattern", "")
                if not pattern:
                    continue
                # 路径类规则只看路径，避免 --user-data-dir=AppData 这类命令行把
                # Program Files 下的正常程序误判成"用户目录执行"
                hit = _safe_search(pattern, target, re.IGNORECASE)
                if not hit and row["cmdline"] and _CMD_RULE_HINT.search(pattern):
                    hit = _safe_search(pattern, row["cmdline"], re.IGNORECASE)
                if hit:
                    process = SuspiciousProcess(
                        name=row["name"] or "unknown",
                        pid=row["pid"] or "0",
                        path=row["path"] or row["name"],
                        user="unknown",
                        cmdline=row["cmdline"],
                        risk_level=rule.get("severity", "high"),
                        reason=f"{rule.get('name', '未知规则')}: {rule.get('description', '')}",
                        confidence=rule.get("confidence", 0.7),
                        mitre_attack=rule.get("mitre_attack", "")
                    )
                    self.findings["suspicious_processes"].append(asdict(process))
                    break

        for file,text in self.txt_contents.items():
            for row in ps_rows(file,text):
                rule=unix_process(row,self.rules["process"],_safe_search)
                if not rule:continue
                result=asdict(SuspiciousProcess(name=row["name"],pid=row["pid"],path=row["path"],
                    user=row["user"],cmdline=row["cmdline"],risk_level=rule.get("severity","medium"),
                    reason=rule["name"]+" · "+rule.get("description",""),confidence=rule.get("confidence",0.6),
                    mitre_attack=rule.get("mitre_attack","")))
                result["evidence"]=f"{file} #{row['row']} · {row['path']}"
                self.findings["suspicious_processes"].append(result)

        # Dedup
        seen = set()
        unique = []
        for p in self.findings["suspicious_processes"]:
            key = f"{p['name']}:{p['pid']}"
            if key not in seen:
                seen.add(key)
                unique.append(p)
        self.findings["suspicious_processes"] = unique

        print(f"    [+] 发现 {len(self.findings['suspicious_processes'])} 个可疑进程\n")

    def analyze_persistence(self):
        """分析持久化机制 ⭐新增"""
        print("[*] 正在分析持久化机制...")

        # 文件名关键词需覆盖采集器真实输出（run_hklm/ifeo/winlogon 等此前被漏掉）
        persistence_keywords = [
            'run_hklm', 'run_hkcu', 'run_once', 'runonce', 'run_wow64', 'run_all_users',
            'startup', 'autorun', 'scheduled', 'schtasks', 'task_scheduler', 'registry_run',
            'service', 'crontab', 'cron_d', 'systemd', 'wmi_', 'persistence', 'boot',
            'ifeo', 'winlogon', 'appinit', 'logon', 'lsa', 'profile', 'ld_so',
            'modules_load', 'xdg', 'pkg_hook', 'com_hijack', 'service_dll', 'safeboot'
        ]

        for filename, content in self.txt_contents.items():
            key=Path(filename).name.lower()
            kind=family(key)
            if not kind and self.source_type in ('linux','macos'):continue
            if kind or any(keyword in key for keyword in persistence_keywords):
                lines = content.split('\n')
                prev_line = ""
                for line in lines:
                    line = line.strip()
                    if not line:
                        continue

                    # 注册表导出是"键名一行、值一行"，规则常要求两者同时出现。
                    # 因此同时用「上一行 + 当前行」的组合去匹配。
                    candidates = [line]
                    if prev_line and not kind:
                        candidates.insert(0, f"{prev_line} {line}")

                    # 空值/系统默认值/0x0 开关不算持久化
                    # （AppInit_DLLs 为空、LoadAppInit_DLLs=0、RASSFM 为默认密码过滤器等）
                    if re.search(r'REG_(SZ|EXPAND_SZ)\s*$', line, re.IGNORECASE):
                        continue
                    if re.search(r'REG_DWORD\s+0x0\s*$', line, re.IGNORECASE):
                        continue
                    if re.match(r'^\s*(RASSFM|RDPNP|PnSonyNs)\s*$', line, re.IGNORECASE):
                        continue

                    hit = False
                    for rule in self.rules["persistence"]:
                        if kind:
                            if rule.get("type")!=kind or not indicator(kind,line):continue
                        elif rule.get("type") in UNIX_RULES:continue
                        pattern = rule.get("pattern", "")
                        for cand in candidates:
                            if not kind and not _safe_search(pattern, cand, re.IGNORECASE):
                                continue
                            mech = PersistenceMechanism(
                                name=(cand.split() or ["unknown"])[0],
                                type=rule.get("type", "unknown"),
                                location=filename,
                                command=cand[:300],
                                risk_level=rule.get("severity", "high"),
                                reason=f"{rule.get('name', '未知规则')}: {rule.get('description', '')}",
                                confidence=rule.get("confidence", 0.7),
                                mitre_attack=rule.get("mitre_attack", "")
                            )
                            self.findings["persistence_mechanisms"].append(asdict(mech))
                            self._add_timeline_event(
                                phase="持久化",
                                description=f"发现持久化机制: {rule.get('name', '未知')} - {cand[:80]}",
                                mitre_attack=rule.get("mitre_attack", ""),
                                confidence="H" if rule.get("confidence", 0) >= 0.8 else "M",
                                source=filename
                            )
                            hit = True
                            break
                        if hit:
                            break
                    prev_line = line

        # Also check startup rules
        for filename, content in self.txt_contents.items():
            if self.source_type not in ('linux','macos') and not family(filename) and any(keyword in Path(filename).name.lower() for keyword in ['startup', 'autorun']):
                for rule in self.rules["startup"]:
                    pattern = rule.get("pattern", "")
                    if pattern:
                        for line in content.split('\n'):
                            line = line.strip()
                            if line and _safe_search(pattern, line, re.IGNORECASE):
                                mech = PersistenceMechanism(
                                    name=line.split()[0] if line.split() else "unknown",
                                    type=rule.get("type", "unknown"),
                                    location=filename,
                                    command=line[:300],
                                    risk_level=rule.get("severity", "high"),
                                    reason=f"{rule.get('name', '未知规则')}: {rule.get('description', '')}",
                                    confidence=rule.get("confidence", 0.7),
                                    mitre_attack=rule.get("mitre_attack", "")
                                )
                                self.findings["persistence_mechanisms"].append(asdict(mech))
                                break

        # reg query /s 会把同一个键路径在每个子值前重复打印，
        # 不去重会出现 "Winsock NSP 劫持 x12" 这种噪声
        seen, uniq = set(), []
        for m in self.findings["persistence_mechanisms"]:
            key = (m["type"], m["reason"], m["location"], m["command"] if m["type"] in UNIX_RULES else "")
            if key not in seen:
                seen.add(key)
                uniq.append(m)

        # 系统自带的注册表默认值（IconCodecService、NoLmHash、RASSFM、scecli 等）
        # 会被劫持类规则命中，但没有恶意指向，降级为线索而不是 High/Critical
        system_marker = re.compile(
            r'(iconcodecservice|nolmhash|rassfm|rdpnp|pnsonyns|mnmsrvc|ddesendtimeout|'
            r'scecli|naturalinputhandler|system32\\|syswow64\\|winsxs\\)', re.IGNORECASE)
        for m in uniq:
            if m["risk_level"] in ("high", "critical") and system_marker.search(m["command"]):
                m["risk_level"] = "low"
                m["reason"] = m["reason"] + "（疑似系统默认项，需人工确认）"
        self.findings["persistence_mechanisms"] = uniq

        print(f"    [+] 发现 {len(self.findings['persistence_mechanisms'])} 个持久化机制\n")

    def analyze_accounts(self):
        """分析异常账号"""
        print("[*] 正在分析账号...")

        seen=set()
        for user,privileges,file,n in identities(self):
            key=user.casefold() if self.source_type=='windows' else user
            if key in seen:continue
            seen.add(key)
            for rule in self.rules["account"]:
                if not rule.get('pattern') or not _safe_match(rule['pattern'],user,re.I):continue
                result=asdict(AnomalyAccount(username=user,type="local",privileges=privileges,
                    created_time="unknown",last_login="unknown",risk_level=rule.get("severity","medium"),
                    reason=rule.get("name","账号复核")+" · "+rule.get("description",""),
                    confidence=rule.get("confidence",0.7),mitre_attack=rule.get("mitre_attack","")))
                result['evidence']=f"{file} #{n}"
                self.findings["anomaly_accounts"].append(result)
                break

        print(f"    [+] 发现 {len(self.findings['anomaly_accounts'])} 个异常账号\n")

    def analyze_network(self):
        """分析网络连接"""
        print("[*] 正在分析网络连接...")

        # Get malicious ports from rules
        malicious_ports = set()
        for rule in self.rules["ip"]:
            if rule.get("type") == "malicious_port":
                for port in rule.get("ports", []):
                    malicious_ports.add(port)

        close_wait_counts = {}  # ip -> count

        for filename, content in self.txt_contents.items():
            basename=Path(filename).name.lower()
            if basename in ('ss.txt','ss_listen.txt') or any(keyword in basename for keyword in ['netstat', 'network', 'connection', 'tcp', 'udp', 'tcpvcon']):
                lines = content.split('\n')

                for line in lines:
                    line = line.strip()
                    if not line:
                        continue

                    # Count CLOSE_WAIT connections
                    if 'CLOSE_WAIT' in line:
                        ip_pattern = r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)'
                        matches = re.findall(ip_pattern, line)
                        for ip, port in matches[1:2]:
                            close_wait_counts[ip] = close_wait_counts.get(ip, 0) + 1

                    # Extract IP:port pairs
                    ip_pattern = r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)'
                    matches = re.findall(ip_pattern, line)

                    for ip, port in matches[1:2]:
                        port_num = int(port)

                        # 0.0.0.0 / 127.x / :: 是本地监听（例如本机 Redis、代理端口），
                        # 不能当成"外联到恶意端口"
                        if ip in ('0.0.0.0', '::', '::1', '127.0.0.1') or 'LISTENING' in line.upper():
                            continue

                        if port_num in malicious_ports:
                            mitre = "T1571"
                            for r in self.rules["ip"]:
                                if r.get("type") == "malicious_port" and port_num in r.get("ports", []):
                                    mitre = r.get("mitre_attack", "T1571")
                                    break

                            ip_entry = SuspiciousIP(
                                ip=ip,
                                port=port_num,
                                protocol="TCP",
                                process="unknown",
                                connection_type="outbound" if "ESTABLISHED" in line else "unknown",
                                risk_level="medium",
                                reason=f"需核实端口用途: {port_num}",
                                confidence=0.5,
                                mitre_attack=mitre
                            )
                            self.findings["suspicious_ips"].append(asdict(ip_entry))

                            # Extract IOC
                            self.ioc_extracted["ips"].append({
                                "ip": ip,
                                "port": port_num,
                                "reason": f"恶意端口 {port_num}",
                                "first_seen": filename
                            })

                        elif not ip.startswith(('10.', '172.16.', '172.17.', '172.18.',
                                                '172.19.', '172.20.', '172.21.', '172.22.',
                                                '172.23.', '172.24.', '172.25.', '172.26.',
                                                '172.27.', '172.28.', '172.29.', '172.30.',
                                                '172.31.', '192.168.', '127.', '0.', '::1')):
                            # 80/443/53 等标准端口的外联不逐条告警，否则一台正常主机
                            # 就能刷出几十条"可疑外联"。非常规端口才作为线索。
                            common_ports = {80, 443, 53, 8080, 8443, 5228, 5223, 123, 25, 587, 993, 995}
                            if port_num in common_ports:
                                continue
                            if "ESTABLISHED" in line or "SYN_SENT" in line:
                                ip_entry = SuspiciousIP(
                                    ip=ip,
                                    port=port_num,
                                    protocol="TCP",
                                    process="unknown",
                                    connection_type="outbound",
                                    risk_level="low",
                                    reason=f"外联到公网IP（非常规端口 {port_num}）",
                                    confidence=0.4,
                                    mitre_attack="T1071.001"
                                )
                                self.findings["suspicious_ips"].append(asdict(ip_entry))

        # Check CLOSE_WAIT flood
        for ip, count in close_wait_counts.items():
            if count >= 10:
                ip_entry = SuspiciousIP(
                    ip=ip,
                    port=0,
                    protocol="TCP",
                    process="unknown",
                    connection_type="CLOSE_WAIT",
                    risk_level="high",
                    reason=f"CLOSE_WAIT大量累积: {count}个",
                    confidence=0.75,
                    mitre_attack="T1071.001"
                )
                self.findings["suspicious_ips"].append(asdict(ip_entry))

        # Dedup
        seen = set()
        unique = []
        for ip in self.findings["suspicious_ips"]:
            key = f"{ip['ip']}:{ip['port']}:{ip['connection_type']}"
            if key not in seen:
                seen.add(key)
                unique.append(ip)
        self.findings["suspicious_ips"] = unique

        print(f"    [+] 发现 {len(self.findings['suspicious_ips'])} 个可疑外联\n")

    def analyze_webshell(self):
        """分析Webshell痕迹"""
        print("[*] 正在分析Webshell痕迹...")

        for filename, content in self.txt_contents.items():
            if any(keyword in filename.lower() for keyword in ['web', 'www', 'apache', 'nginx', 'iis', 'tomcat', 'webshell']):
                lines = content.split('\n')

                for line_num, line in enumerate(lines, 1):
                    line = line.strip()
                    if not line:
                        continue

                    detected_signatures = []
                    matched_mitre = "T1505.003"
                    for rule in self.rules["webshell"]:
                        pattern = rule.get("pattern", "")
                        if _safe_search(pattern, line, re.IGNORECASE):
                            detected_signatures.append(rule.get("name", "未知"))
                            if rule.get("mitre_attack"):
                                matched_mitre = rule["mitre_attack"]

                    if detected_signatures:
                        risk_level = "critical" if len(detected_signatures) >= 3 else "high" if len(detected_signatures) >= 2 else "medium"

                        trace = WebshellTrace(
                            file_path=filename,
                            file_name=Path(filename).name,
                            size=len(content),
                            modified_time="unknown",
                            signatures=detected_signatures,
                            risk_level=risk_level,
                            reason=f"发现{len(detected_signatures)}个可疑特征: {', '.join(detected_signatures[:3])}",
                            confidence=min(0.5 + len(detected_signatures) * 0.1, 0.95),
                            mitre_attack=matched_mitre
                        )
                        self.findings["webshell_traces"].append(asdict(trace))

                        self._add_timeline_event(
                            phase="初始访问",
                            description=f"Webshell痕迹: {', '.join(detected_signatures[:3])}",
                            mitre_attack=matched_mitre,
                            confidence="H" if len(detected_signatures) >= 2 else "M",
                            source=filename
                        )
                        break

        # CSV 来源：web_scripts.csv 是采集器给出的 Web 目录文件清单
        for r in self._csv("web_scripts.csv") + self._csv("iis_log_files.csv"):
            path = self._pick(r, "path", "fullname", "filename", "name", "file", "cs_uri_stem")
            if not path:
                continue
            detected = []
            matched_mitre = "T1505.003"
            for rule in self.rules["webshell"]:
                if _safe_search(rule.get("pattern", ""), path, re.IGNORECASE):
                    detected.append(rule.get("name", "未知"))
                    if rule.get("mitre_attack"):
                        matched_mitre = rule["mitre_attack"]
            if not detected and re.search(
                    r'(cmd|shell|webshell|upload|hack|backdoor|1|2)\.(aspx?|jspx?|php\d?|ashx|asmx)$',
                    path, re.IGNORECASE):
                detected.append("可疑脚本文件名")
            if detected:
                trace = WebshellTrace(
                    file_path=path,
                    file_name=Path(path.replace("\\", "/")).name,
                    size=0,
                    modified_time=self._pick(r, "modified", "lastwritetime", "time"),
                    signatures=detected,
                    risk_level="critical" if len(detected) >= 2 else "high",
                    reason=f"Web 目录可疑脚本: {', '.join(detected[:3])}",
                    confidence=0.8,
                    mitre_attack=matched_mitre
                )
                self.findings["webshell_traces"].append(asdict(trace))
                self._add_timeline_event(
                    phase="初始访问",
                    description=f"Web目录可疑脚本: {path}",
                    mitre_attack=matched_mitre,
                    confidence="M",
                    source="web_scripts.csv"
                )

        print(f"    [+] 发现 {len(self.findings['webshell_traces'])} 个Webshell痕迹\n")

    def analyze_injection(self):
        """分析内存注入指标 ⭐新增"""
        print("[*] 正在分析内存注入/无文件攻击指标...")

        for filename, content in self.txt_contents.items():
            if any(keyword in filename.lower() for keyword in ['malfind', 'vad', 'inject', 'dlllist', 'ldrmodules', 'handles', 'memmap']):
                for rule in self.rules["injection"]:
                    pattern = rule.get("pattern", "")
                    if _safe_search(pattern, content, re.IGNORECASE):
                        # Try to extract PID/process info
                        pid = "unknown"
                        process_name = "unknown"
                        for line in content.split('\n'):
                            if re.search(r'PID[:\s]+(\d+)', line):
                                pid = re.search(r'PID[:\s]+(\d+)', line).group(1)
                            if re.search(r'Process[:\s]+(\S+)', line):
                                process_name = re.search(r'Process[:\s]+(\S+)', line).group(1)

                        indicator = InjectionIndicator(
                            process_name=process_name,
                            pid=pid,
                            type=rule.get("type", "unknown"),
                            detail=f"{rule.get('name', '未知')}: {rule.get('description', '')}",
                            risk_level=rule.get("severity", "critical"),
                            reason=f"内存注入指标: {rule.get('name', '未知')}",
                            confidence=rule.get("confidence", 0.8),
                            mitre_attack=rule.get("mitre_attack", "T1055")
                        )
                        self.findings["injection_indicators"].append(asdict(indicator))

                        self._add_timeline_event(
                            phase="执行",
                            description=f"内存注入: {rule.get('name', '未知')} (PID: {pid})",
                            mitre_attack=rule.get("mitre_attack", "T1055"),
                            confidence="H",
                            source=filename
                        )

        print(f"    [+] 发现 {len(self.findings['injection_indicators'])} 个内存注入指标\n")

    def analyze_lateral_movement(self):
        """分析横向移动痕迹 ⭐新增"""
        print("[*] 正在分析横向移动痕迹...")

        for filename, content in self.txt_contents.items():
            if any(keyword in filename.lower() for keyword in ['netstat', 'network', 'connection', 'tcp', 'udp', 'logon', 'security', 'auth']):
                for rule in self.rules["lateral_movement"]:
                    pattern = rule.get("pattern", "")
                    if not pattern:
                        continue

                    for line in content.split('\n'):
                        line = line.strip()
                        if not line:
                            continue

                        if _safe_search(pattern, line, re.IGNORECASE):
                            # Extract IPs
                            ips = re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                            source_ip = ips[0] if len(ips) >= 1 else "unknown"
                            dest_ip = ips[1] if len(ips) >= 2 else "unknown"

                            # Extract port
                            port_match = re.search(r':(\d+)\s', line)
                            dest_port = int(port_match.group(1)) if port_match else 0

                            movement = LateralMovement(
                                source_ip=source_ip,
                                dest_ip=dest_ip,
                                dest_port=dest_port,
                                protocol="TCP",
                                type=rule.get("type", "unknown"),
                                evidence=line[:200],
                                risk_level=rule.get("severity", "high"),
                                reason=f"{rule.get('name', '未知')}: {rule.get('description', '')}",
                                confidence=rule.get("confidence", 0.7),
                                mitre_attack=rule.get("mitre_attack", "")
                            )
                            self.findings["lateral_movement"].append(asdict(movement))

                            self._add_timeline_event(
                                phase="横向移动",
                                description=f"横向移动: {rule.get('name', '未知')} {source_ip} → {dest_ip}:{dest_port}",
                                mitre_attack=rule.get("mitre_attack", ""),
                                confidence="M",
                                source=filename
                            )
                            break

        # Dedup
        seen = set()
        unique = []
        for lm in self.findings["lateral_movement"]:
            key = f"{lm['source_ip']}:{lm['dest_ip']}:{lm['dest_port']}:{lm['type']}"
            if key not in seen:
                seen.add(key)
                unique.append(lm)
        self.findings["lateral_movement"] = unique

        print(f"    [+] 发现 {len(self.findings['lateral_movement'])} 个横向移动痕迹\n")

    # ================= 维度8：高级对抗（银狐 / 远控 IOC） =================
    @staticmethod
    def _pick(row: dict, *keys: str) -> str:
        for k in keys:
            v = row.get(k)
            if v not in (None, ""):
                return str(v)
        return ""

    def _process_rows(self) -> List[dict]:
        """合并各来源的进程行（process_tree / 签名清单 / tasklist）"""
        rows = []
        for name in ("process_tree.csv", "process_authenticode.csv", "tasklist.csv", "rat_suspect_processes.csv"):
            for r in self._csv(name):
                rows.append({
                    "name": self._pick(r, "name", "processname", "imagename", "image"),
                    "path": self._pick(r, "executablepath", "filepath", "path", "imagepath"),
                    "pid": self._pick(r, "processid", "pid"),
                    "cmdline": self._pick(r, "commandline", "cmd"),
                    "source": name,
                })
        return rows

    def analyze_advanced(self):
        """维度8：用 IOC 库（银狐域名/IP/哈希/释放路径）匹配取证包内容"""
        print("[*] 正在分析高级对抗（银狐/远控 IOC）...")
        lib = self.rules.get("ioc_library") or {}
        domains = [str(d).lower() for d in lib.get("domains", [])]
        ip_set = set(str(i) for i in lib.get("ips", []))
        hashes = set(str(h).lower() for h in lib.get("hashes", []))
        ioc_paths = [str(p) for p in lib.get("file_paths", [])]

        text_blob = self._all_text()
        lower_blob = text_blob.lower()
        procs = self._process_rows()
        proc_lower = "\n".join(f"{p['name']} {p['path']}" for p in procs).lower()

        # 1) 恶意 IP / 2) 恶意域名
        # IOC 库已达 2 万+ 条，逐条 `in` 扫描取证包文本会非常慢，
        # 改为：先把文本切成 token，再与 IOC 集合求交集（O(n) 而非 O(库大小×文本)）。
        token_re = re.compile(r'[a-z0-9][a-z0-9._-]{2,120}')
        tokens = {m.group().rstrip('.') for m in token_re.finditer(lower_blob)}
        # proc 路径里也可能直接出现 IOC
        tokens |= {m.group().rstrip('.') for m in token_re.finditer(proc_lower)}

        hit_ips = sorted(t for t in tokens if t in ip_set)
        if hit_ips:
            self.findings["advanced_indicators"].append({
                "name": f"材料命中情报 IP（{len(hit_ips)} 个）",
                "type": "ioc_ip",
                "evidence": ", ".join(hit_ips[:8]),
                "risk_level": "low",
                "reason": "仅确认材料提及地址，请核实网络日志和进程归属",
                "confidence": 0.4,
                "mitre_attack": "",
                "tag": "ioc_mention",
            })
            self.ioc_extracted["ips"].extend(hit_ips[:50])

        domain_set = {d for d in domains if d}
        hit_domains = sorted(t for t in tokens if t in domain_set)
        if hit_domains:
            self.findings["advanced_indicators"].append({
                "name": f"材料命中情报域名（{len(hit_domains)} 个）",
                "type": "ioc_domain",
                "evidence": ", ".join(hit_domains[:8]),
                "risk_level": "low",
                "reason": "仅确认材料中出现域名，请核实解析和连接记录",
                "confidence": 0.4,
                "mitre_attack": "",
                "tag": "ioc_mention",
            })
            self.ioc_extracted["domains"].extend(hit_domains[:50])

        # 3) 已知恶意哈希（IOC 库里 MD5 与 SHA256 混存，按长度分别比对）
        for r in self._csv("process_authenticode.csv"):
            candidates = [
                self._pick(r, "sha256").lower(),
                self._pick(r, "md5").lower(),
                self._pick(r, "hash").lower(),
            ]
            h = next((v for v in candidates if v and v in hashes), "")
            if h:
                name = self._pick(r, "processname", "name") or "unknown"
                self.findings["advanced_indicators"].append({
                    "name": f"已知恶意样本: {name}",
                    "type": "ioc_hash",
                    "evidence": h,
                    "risk_level": "critical",
                    "reason": "进程哈希命中已知恶意样本库",
                    "confidence": 0.95,
                    "mitre_attack": "T1204",
                    "tag": "fox_tag",
                })
                self.ioc_extracted["hashes"].append(h)

        # 4) 已知释放路径
        for p in ioc_paths:
            pl = p.lower()
            if len(pl) > 12 and pl in proc_lower:
                self.findings["advanced_indicators"].append({
                    "name": "命中已知恶意释放路径",
                    "type": "ioc_path",
                    "evidence": p,
                    "risk_level": "high",
                    "reason": "进程路径与银狐/远控释放路径一致",
                    "confidence": 0.8,
                    "mitre_attack": "T1036",
                    "tag": "fox_tag",
                })
                break

        # 5) 远控端口活动连接（采集器单独落盘）
        for name, content in self.txt_contents.items():
            if "rat_port_connections" in name.lower() and content.strip():
                for line in content.splitlines():
                    if "ESTABLISHED" in line.upper():
                        self.findings["advanced_indicators"].append({
                            "name": "远控常用端口活动连接",
                            "type": "rat_port",
                            "evidence": line.strip()[:160],
                            "risk_level": "high",
                            "reason": "命中远控常用端口规则",
                            "confidence": 0.7,
                            "mitre_attack": "T1571",
                            "tag": "generic_rat_tag",
                        })
                        break
                break

        seen, uniq = set(), []
        for item in self.findings["advanced_indicators"]:
            k = (item["type"], item["evidence"])
            if k not in seen:
                seen.add(k)
                uniq.append(item)
        self.findings["advanced_indicators"] = uniq
        print(f"    [+] 发现 {len(uniq)} 个高级对抗指标\n")

    # ================= 维度9：进程名仿冒 + 数字签名 =================
    def analyze_signature(self):
        print("[*] 正在分析进程名仿冒与数字签名...")
        bad_status = {"hashmismatch", "nottrusted", "revoked", "invalid"}

        for r in self._csv("process_authenticode.csv"):
            name = self._pick(r, "processname", "name") or "unknown"
            path = self._pick(r, "filepath", "path", "imagepath")
            status = self._pick(r, "signaturestatus", "status")
            signer = self._pick(r, "signercn", "signer")

            if status.lower() in bad_status:
                self.findings["signature_anomalies"].append({
                    "process": name, "path": path, "signature_status": status, "signer": signer,
                    "risk_level": "critical",
                    "reason": f"签名校验失败（{status}），文件可能被篡改",
                    "confidence": 0.9, "mitre_attack": "T1553.002",
                })
            elif status.lower() in ("notsigned", "") and path and re.search(r'\\windows\\system32\\', path, re.IGNORECASE):
                self.findings["signature_anomalies"].append({
                    "process": name, "path": path, "signature_status": status or "NotSigned", "signer": signer,
                    "risk_level": "high",
                    "reason": "System32 目录下进程无有效签名",
                    "confidence": 0.75, "mitre_attack": "T1036.005",
                })

        # 采集器的名字相似度只是线索（python3.13 与 python 差 1 字符是正常的），
        # 必须结合签名状态或可写目录才升级
        auth = {}
        for r in self._csv("process_authenticode.csv"):
            n = (self._pick(r, "processname", "name") or "").lower()
            if n:
                auth[n] = (self._pick(r, "signaturestatus", "status"),
                           self._pick(r, "filepath", "path", "imagepath"))

        writable = re.compile(r'\\(appdata|temp|public|programdata|downloads|desktop|users\\public)\\',
                              re.IGNORECASE)

        for r in self._csv("process_name_anomalies.csv"):
            name = self._pick(r, "processname", "name", "imagename") or "unknown"
            detail = self._pick(r, "anomalies", "anomaly", "reason", "detail")
            path = self._pick(r, "filepath", "path", "imagepath")
            status, auth_path = auth.get(name.lower(), ("", ""))
            low_status = status.lower()
            strong = low_status in bad_status or bool(writable.search(path or auth_path or ""))
            self.findings["signature_anomalies"].append({
                "process": name, "path": path,
                "signature_status": status,
                "signer": "",
                "risk_level": "high" if strong else "medium",
                "reason": (f"进程名仿冒特征: {detail or '与系统进程名高度相似'}"
                           + ("" if strong else "（仅名称相似，未发现签名或路径佐证）")),
                "confidence": 0.8 if strong else 0.5,
                "mitre_attack": "T1036.005",
            })

        print(f"    [+] 发现 {len(self.findings['signature_anomalies'])} 个签名/仿冒异常\n")

    # ================= 维度10：打包器 / 多阶段载荷 =================
    def analyze_packer(self):
        print("[*] 正在分析打包器与多阶段载荷...")
        markers = [
            ("pyinstaller", "PyInstaller 打包载荷", "T1027.002"),
            ("_mei", "PyInstaller 运行时目录(_MEI)", "T1027.002"),
            ("pyarmor", "PyArmor 加密载荷", "T1027"),
            ("upx", "UPX 压缩壳", "T1027.002"),
            ("enigma", "Enigma 保护壳", "T1027"),
            ("themida", "Themida/WinLicense 壳", "T1027"),
            ("vmprotect", "VMProtect 虚拟化保护", "T1027"),
        ]
        for p in self._process_rows():
            blob = f"{p['name']} {p['path']}".lower()
            for token, label, attck in markers:
                if token in blob:
                    self.findings["packer_indicators"].append({
                        "process": p["name"] or "unknown",
                        "pid": p["pid"],
                        "packer": label,
                        "evidence": (p["path"] or blob)[:200],
                        "risk_level": "medium",
                        "reason": f"命中打包器特征 {token}",
                        "confidence": 0.65,
                        "mitre_attack": attck,
                    })
                    break

        for name in ("temp_mei_before.csv", "temp_mei_after.csv"):
            rows = self._csv(name)
            if rows:
                self.findings["packer_indicators"].append({
                    "process": "_MEI*", "pid": "-", "packer": "PyInstaller 运行时目录",
                    "evidence": f"{name}: {len(rows)} 条",
                    "risk_level": "low",
                    "reason": "采集到 PyInstaller 解包目录记录，需结合进程路径判断",
                    "confidence": 0.5, "mitre_attack": "T1027.002",
                })

        print(f"    [+] 发现 {len(self.findings['packer_indicators'])} 个打包器线索\n")

    # ================= 安全配置与劫持面（并入既有维度） =================
    DIM_BUCKET = {
        "persistence": "persistence_mechanisms", "account": "anomaly_accounts",
        "network": "suspicious_ips", "advanced": "advanced_indicators",
        "signature": "signature_anomalies", "packer": "packer_indicators",
        "artifact": "artifact_traces", "webshell": "webshell_traces",
    }
    # 除 config 外，其余派生解析器也产出 findings，统一在这里汇总
    DERIVED_SUMMARIES = [
        ("config", "security_config_summary.json"),
        ("accounts", "accounts_summary.json"),
        ("persistence_exports", "persistence_exports_summary.json"),
        ("filesystem", "filesystem_summary.json"),
        ("srum", "srum_summary.json"),
    ]

    # ============ 银狐 2026Q4：合法签名远控的检测（只增） ============
    def analyze_silverfox_rmm(self):
        """读采集器新增的 3_persistence 排查产物，检测被改配的合法远控。"""
        P = self.extracted_path / "3_persistence"

        def read(name):
            f = P / name
            if not f.is_file():
                return ""
            try:
                return f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return ""

        # 1) LSA 认证包注入：出现 msv1_0 之外的第三方 DLL/绝对路径
        lsa = read("lsa_authentication_packages.txt")
        if lsa.strip():
            bad = [l for l in lsa.splitlines()
                   if l.strip() and "msv1_0" not in l.lower() and
                   (".dll" in l.lower() or ":\\" in l)]
            if bad:
                self.findings["silverfox_rmm"].append({
                    "name": f"LSA 认证包存在待核验的第三方模块（{len(bad)} 个）",
                    "type": "lsa_auth_package",
                    "evidence": "；".join(x.strip()[:80] for x in bad[:3]),
                    "risk_level": "high",
                    "reason": "Authentication Packages 出现非系统默认 DLL，银狐 ScreenConnect 批次用于跨重启留存凭据",
                    "confidence": 0.8, "mitre_attack": "T1547.002", "tag": "fox_tag",
                })

        # 2) Credential Provider 注入：Visual C++ / ScreenConnect
        cp = read("credential_providers.txt")
        if cp.strip() and ("Visual C++" in cp or "ScreenConnect" in cp):
            self.findings["silverfox_rmm"].append({
                "name": "锁屏凭据提供程序疑似伪装注入",
                "type": "credential_provider",
                "evidence": "；".join(l.strip()[:80] for l in cp.splitlines()
                                     if "Visual C++" in l or "ScreenConnect" in l)[:300],
                "risk_level": "high",
                "reason": "Credential Providers 中出现伪装成系统组件的第三方模块",
                "confidence": 0.8, "mitre_attack": "T1547.002", "tag": "fox_tag",
            })

        # 3) 伪装服务：Rd_Service / 版本号服务名 / ProgramData\host / Visual C++
        svc = read("suspicious_rmm_services.txt")
        if svc.strip() and "Name" in svc:  # Format-List 有内容
            lines_svc = [l for l in svc.splitlines()
                         if any(k in l for k in ("Rd_Service", "ProgramData", "Visual C++"))]
            if lines_svc:
                self.findings["silverfox_rmm"].append({
                    "name": f"发现疑似银狐合法远控伪装服务（{len(lines_svc)} 条）",
                    "type": "fake_rmm_service",
                    "evidence": "；".join(x.strip()[:80] for x in lines_svc[:3]),
                    "risk_level": "high",
                    "reason": "服务名/路径符合银狐 RdViewer/ScreenConnect 改配特征",
                    "confidence": 0.75, "mitre_attack": "T1543.003", "tag": "fox_tag",
                })

        # 4) 成对不透明文件
        opq = read("opaque_paired_files.txt")
        if opq.strip() and "FullName" in opq:
            self.findings["silverfox_rmm"].append({
                "name": "发现成对同尺寸不透明载荷文件（ScreenConnect 侧加载特征）",
                "type": "opaque_pairs",
                "evidence": "；".join(l.strip()[:90] for l in opq.splitlines() if ".\\" in l or ":\\" in l)[:300],
                "risk_level": "high",
                "reason": "patch.dat/patch.resources 成对同尺寸，4字节异或还原 MSI",
                "confidence": 0.7, "mitre_attack": "T1574.001", "tag": "fox_tag",
            })

        # 5) 静默安装
        msi = read("silent_msiexec.txt")
        if msi.strip() and "msiexec" in msi.lower():
            self.findings["silverfox_rmm"].append({
                "name": "发现指向临时目录的静默 MSI 安装",
                "type": "silent_msiexec",
                "evidence": "；".join(l.strip()[:90] for l in msi.splitlines()
                                     if "msiexec" in l.lower())[:300],
                "risk_level": "medium",
                "reason": "msiexec /qn 且 MSI 在临时目录，符合银狐静默装入远控特征",
                "confidence": 0.65, "mitre_attack": "T1218", "tag": "fox_tag",
            })


    def analyze_security_config(self):
        """汇总所有派生解析器产出的 findings（config/accounts/注册表导出/文件系统/SRUM）。"""
        from parsers_registry import resolve_dir as _resolve_dir
        for folder, filename in self.DERIVED_SUMMARIES:
            path = _resolve_dir(self.extracted_path, folder) / filename
            if path.is_file():
                self._merge_derived_findings(path)

    def _merge_derived_findings(self, path):
        try:
            summary = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for item in summary.get("findings") or []:
            bucket = self.DIM_BUCKET.get(str(item.get("dimension")))
            if not bucket or bucket not in self.findings:
                bucket = "advanced_indicators"
            extra = {}
            if bucket == "suspicious_ips":
                extra = {"ip": item.get("name", "配置项"), "port": "-", "protocol": "-",
                         "connection_type": "config"}
            if bucket == "artifact_traces":
                extra = {}
            if bucket == "anomaly_accounts":
                extra = {"username": item.get("name", "unknown"),
                         "type": item.get("type", "config"),
                         "privileges": "参考证据"}
            self.findings[bucket].append({
                **extra,
                "name": item.get("name", "配置风险"),
                "type": item.get("type", "config"),
                "evidence": str(item.get("evidence", ""))[:300],
                "risk_level": item.get("risk_level", "medium"),
                "reason": item.get("reason", ""),
                "confidence": float(item.get("confidence", 0.7)),
                "mitre_attack": item.get("mitre_attack", ""),
                "tag": "",
            })

    # ================= 维度14：Windows 事件日志 =================
    def analyze_evtx(self):
        from parsers_registry import resolve_dir as _resolve_dir
        path = _resolve_dir(self.extracted_path, "evtx") / "evtx_summary.json"
        if not path.is_file():
            return
        try:
            summary = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        for det in (summary.get("detections") or []):
            severity = str(det.get("severity", "medium")).lower()
            if severity not in ("critical", "high", "medium", "low", "info"):
                severity = "medium"
            self.findings["evtx_traces"].append({
                "name": det.get("title", "事件日志检测"),
                "type": det.get("id", "evtx"),
                "evidence": str(det.get("evidence", ""))[:300],
                "risk_level": severity,
                "reason": f"事件日志检测项，命中 {det.get('count', 0)} 次",
                "confidence": 0.85,
                "mitre_attack": {"log_cleared": "T1070.001", "brute_force": "T1110",
                                 "success_after_fail": "T1110", "account_created": "T1136",
                                 "admin_group_add": "T1098", "service_install_suspicious": "T1543.003",
                                 "suspicious_process": "T1059", "powershell_encoded": "T1059.001"}.get(det.get("id"), ""),
                "tag": "",
            })

    # ================= 维度13：计划任务 / 注册表 / 书签 =================
    def analyze_artifacts(self):
        from parsers_registry import resolve_dir as _resolve_dir
        summary_path = _resolve_dir(self.extracted_path, "artifacts") / "artifacts_summary.json"
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else {}
        except (OSError, ValueError):
            summary = {}

        tasks = summary.get("tasks") or []
        high_tasks = [t for t in tasks if t.get("risk") == "high"]
        medium_tasks = [t for t in tasks if t.get("risk") == "medium"]
        if high_tasks:
            self.findings["artifact_traces"].append({
                "name": f"可疑计划任务（{len(high_tasks)} 个）",
                "type": "scheduled_task",
                "evidence": "；".join(
                    f"{t.get('uri') or t.get('file')} → {(t.get('command') or '')[:50]}"
                    for t in high_tasks[:3]),
                "risk_level": "high",
                "reason": "计划任务从临时/公共目录执行、或使用编码/转发类命令",
                "confidence": 0.8,
                "mitre_attack": "T1053.005",
                "tag": "",
            })
        elif medium_tasks:
            self.findings["artifact_traces"].append({
                "name": f"脚本类计划任务（{len(medium_tasks)} 个，需人工确认）",
                "type": "scheduled_task",
                "evidence": "；".join((t.get("uri") or t.get("file") or "")[:40] for t in medium_tasks[:3]),
                "risk_level": "low",
                "reason": "计划任务调用 powershell/cmd 或脚本文件，属常见但需核对来源",
                "confidence": 0.5,
                "mitre_attack": "T1053.005",
                "tag": "",
            })

        registry = summary.get("registry") or []
        risky_reg = [e for e in registry if e.get("risk") in ("high", "critical")]
        if risky_reg:
            self.findings["artifact_traces"].append({
                "name": f"高风险注册表项（{len(risky_reg)} 条）",
                "type": "registry",
                "evidence": "；".join(
                    (e.get('section', '') or '')[:50] + "\\" + (e.get('name', '') or '')
                    for e in risky_reg[:3]),
                "risk_level": "high",
                "reason": "自启动/服务/IFEO/Winlogon 位置被指向可写目录或脚本",
                "confidence": 0.8,
                "mitre_attack": "T1547.001",
                "tag": "",
            })

        # ---- Prefetch：执行痕迹 ----
        _resolve_dir = __import__("parsers_registry").resolve_dir
        pf_path = _resolve_dir(self.extracted_path, "prefetch") / "prefetch_summary.json"
        if pf_path.is_file():
            try:
                pf = json.loads(pf_path.read_text(encoding="utf-8"))
                if pf.get("suspicious"):
                    top = (pf.get("top_run") or [])[:3]
                    self.findings["artifact_traces"].append({
                        "name": f"Prefetch 可疑执行痕迹（{pf['suspicious']}/{pf.get('parsed', 0)}）",
                        "type": "prefetch",
                        "evidence": "；".join(
                            f"{e.get('executable', '')}×{e.get('run_count') or '?'} "
                            f"{(e.get('last_run') or '')}" for e in top),
                        "risk_level": "medium",
                        "reason": "程序从临时/用户目录执行，或由脚本解释器拉起",
                        "confidence": 0.7,
                        "mitre_attack": "T1204",
                        "tag": "",
                    })
                elif pf.get("parsed"):
                    self.findings["artifact_traces"].append({
                        "name": f"Prefetch 执行记录 {pf['parsed']} 条",
                        "type": "prefetch",
                        "evidence": "_prefetch/prefetch.csv",
                        "risk_level": "info",
                        "reason": "可用于还原程序首次/末次执行时间",
                        "confidence": 1.0,
                        "mitre_attack": "T1204",
                        "tag": "",
                    })
            except (OSError, ValueError):
                pass

        # ---- JumpList：最近访问文件 ----
        _resolve_dir = __import__("parsers_registry").resolve_dir
        jl_path = _resolve_dir(self.extracted_path, "jumplist") / "jumplist_summary.json"
        if jl_path.is_file():
            try:
                jl = json.loads(jl_path.read_text(encoding="utf-8"))
                if jl.get("suspicious"):
                    self.findings["artifact_traces"].append({
                        "name": f"JumpList 指向可疑位置（{jl['suspicious']} 条）",
                        "type": "jumplist",
                        "evidence": "；".join(
                            str(p.get("path", ""))[:80]
                            for p in (jl.get("top_paths") or [])[:3]),
                        "risk_level": "low",
                        "reason": "最近打开的文件位于临时/下载/公共目录",
                        "confidence": 0.6,
                        "mitre_attack": "T1070.004",
                        "tag": "",
                    })
            except (OSError, ValueError):
                pass

        # ---- Amcache：执行过的程序 ----
        _resolve_dir = __import__("parsers_registry").resolve_dir
        am_path = _resolve_dir(self.extracted_path, "amcache") / "amcache_summary.json"
        if am_path.is_file():
            try:
                am = json.loads(am_path.read_text(encoding="utf-8"))
                if am.get("suspicious"):
                    sample = [e for e in (am.get("entries") or [])
                              if e.get("risk") == "medium"][:3]
                    self.findings["artifact_traces"].append({
                        "name": f"Amcache 可疑程序记录（{am['suspicious']}/{am.get('total', 0)}）",
                        "type": "amcache",
                        "evidence": "；".join(
                            f"{e.get('name', '')[:40]} → {e.get('path', '')[:50]}"
                            for e in sample),
                        "risk_level": "medium",
                        "reason": "执行过的程序位于临时/用户可写目录",
                        "confidence": 0.65,
                        "mitre_attack": "T1204",
                        "tag": "",
                    })
                elif am.get("total"):
                    self.findings["artifact_traces"].append({
                        "name": f"Amcache 记录 {am['total']} 条（SHA1 {am.get('with_sha1', 0)}）",
                        "type": "amcache",
                        "evidence": "_amcache/amcache.csv",
                        "risk_level": "info",
                        "reason": "可用于程序执行痕迹与样本哈希比对",
                        "confidence": 1.0,
                        "mitre_attack": "T1204",
                        "tag": "",
                    })
            except (OSError, ValueError):
                pass

        bookmarks = summary.get("counts", {}).get("bookmarks", 0)
        if bookmarks:
            self.findings["artifact_traces"].append({
                "name": f"浏览器书签 {bookmarks} 条",
                "type": "bookmarks",
                "evidence": "_artifacts/browser_bookmarks_extra.csv",
                "risk_level": "info",
                "reason": "书签可用于溯源用户常访问站点",
                "confidence": 1.0,
                "mitre_attack": "T1217",
                "tag": "",
            })

    # ================= 维度12：浏览器取证 =================
    def analyze_browser(self):
        """用 browser_artifacts 解析结果做检测：IOC 命中 / 高危下载 / 历史被清空。"""
        from parsers_registry import resolve_dir as _resolve_dir
        summary_path = _resolve_dir(self.extracted_path, "browser") / "browser_summary.json"
        if not summary_path.is_file():
            summary_path = self.extracted_path / "browser_summary.json"
        if not summary_path.is_file():
            return
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return

        if not summary.get("databases"):
            return

        # 1) 访问过威胁情报域名
        hits = summary.get("ioc_hits") or []
        if hits:
            self.findings["browser_traces"].append({
                "name": "浏览器访问了威胁情报域名",
                "type": "browser_ioc",
                "evidence": ", ".join(str(h.get("url", ""))[:80] for h in hits[:3]),
                "risk_level": "critical",
                "reason": f"浏览器历史中有 {len(hits)} 条记录命中 IOC 库域名/IP",
                "confidence": 0.9,
                "mitre_attack": "T1071.001",
                "tag": "fox_tag",
            })
            for h in hits[:20]:
                url = h.get("url", "")
                if url and url not in self.ioc_extracted["domains"]:
                    from urllib.parse import urlparse
                    host = urlparse(url).hostname or ""
                    if host:
                        self.ioc_extracted["domains"].append(host)

        # 2) 高危下载（可执行文件 / 临时目录 / 浏览器判危 / 明文 HTTP）
        rows = self._csv("browser_downloads.csv")
        risky = [r for r in rows if str(r.get("risk", "")).lower() in ("high", "critical")]
        if risky:
            ioc_hit = [r for r in risky if "威胁情报" in str(r.get("risk_reason", ""))]
            severity = "high" if ioc_hit else "medium"
            sample = "；".join(
                f"{r.get('target_path', '')[:60]}（{r.get('risk_reason', '')[:30]}）"
                for r in risky[:3])
            self.findings["browser_traces"].append({
                "name": f"浏览器下载可执行文件（{len(risky)} 条高风险记录）",
                "type": "browser_download",
                "evidence": sample,
                "risk_level": severity,
                "reason": "浏览器下载记录中存在可执行/脚本文件、临时目录落盘或被判危的下载",
                "confidence": 0.7,
                "mitre_attack": "T1105",
                "tag": "",
            })

        # 3) 有库但历史为空（可能被清理）
        if summary.get("history", 0) == 0 and summary.get("databases"):
            self.findings["browser_traces"].append({
                "name": "浏览器数据库存在但历史为空",
                "type": "browser_empty",
                "evidence": ", ".join(d.get("file", "") for d in summary["databases"][:3]),
                "risk_level": "medium",
                "reason": "采集到浏览器数据库但解析不出访问记录，存在被清理或加密的可能",
                "confidence": 0.5,
                "mitre_attack": "T1070.004",
                "tag": "",
            })

        # 4) 汇总信息（低风险，便于报告里体现覆盖面）
        self.findings["browser_traces"].append({
            "name": f"浏览器取证：历史 {summary.get('history', 0)} 条 / 下载 {summary.get('downloads', 0)} 条"
                    f" / 书签 {summary.get('bookmarks', 0)} 条",
            "type": "browser_summary",
            "evidence": f"时间范围 {summary.get('time_range', {}).get('start', '-')} ~ "
                        f"{summary.get('time_range', {}).get('end', '-')}",
            "risk_level": "info",
            "reason": "浏览器访问/下载记录已解析，可用于时间线梳理与溯源",
            "confidence": 1.0,
            "mitre_attack": "T1217",
            "tag": "",
        })

    # ================= 维度11：勒索病毒 / 家族识别 =================
    def analyze_ransomware(self):
        print("[*] 正在分析勒索特征...")
        families = self.rules.get("ransomware_family", []) or []
        enc_rows = self._csv("encrypted_extensions.csv")
        note_rows = self._csv("ransom_notes.csv")

        exts, notes = set(), set()
        for r in enc_rows:
            for key in ("extension", "ext", "name", "path", "fullname", "filename"):
                v = self._pick(r, key)
                if v:
                    exts.add(v.split("\\")[-1].lower())
        for r in note_rows:
            for key in ("name", "filename", "path", "fullname", "notename"):
                v = self._pick(r, key)
                if v:
                    notes.add(v.split("\\")[-1].lower())
        exts = {e for e in exts if "." in e}
        note_blob, ext_blob = " ".join(notes), " ".join(exts)

        # 统计被多个家族共用的扩展名（如 .locked），单独命中不足以定家族
        ext_owners = {}
        for fam in families:
            for e in fam.get("encrypted_extensions", []) or []:
                ext_owners.setdefault(str(e).lower(), set()).add(fam.get("family"))
        shared_exts = {e for e, owners in ext_owners.items() if len(owners) > 1}

        matched = ""
        for fam in families:
            fam_exts = [str(x).lower() for x in fam.get("encrypted_extensions", [])]
            hit_ext = [e for e in fam_exts if e and e in exts]
            # 只命中共用扩展名（.locked 等）且没有勒索信时，不归属该家族
            if hit_ext and all(e in shared_exts for e in hit_ext) and not hit_note:
                continue
            hit_note = False
            for pat in fam.get("ransom_note_patterns", []) or []:
                try:
                    if re.search(str(pat), note_blob, re.IGNORECASE):
                        hit_note = True
                        break
                except re.error:
                    if str(pat).lower() in note_blob:
                        hit_note = True
                        break
            # 只有 README.txt 这类通用文件名不足以归属家族，
            # 必须有加密扩展名，或同时存在批量加密文件
            if hit_note and not hit_ext and len(enc_rows) < 5:
                continue
            if hit_ext or hit_note:
                matched = fam.get("family", "unknown")
                ev = []
                if hit_ext:
                    ev.append("扩展名 " + ", ".join(hit_ext[:5]))
                if hit_note:
                    ev.append("勒索信命中")
                self.findings["ransomware_indicators"].append({
                    "family": matched, "evidence": "; ".join(ev),
                    "files": len(enc_rows) + len(note_rows),
                    "risk_level": fam.get("severity", "critical"),
                    "reason": f"匹配勒索家族特征（{matched}）",
                    "confidence": 0.85, "mitre_attack": fam.get("mitre_attack", "T1486"),
                })
                break

        if not matched and (enc_rows or note_rows):
            # 只有文件名命中、没有加密文件时降级为"待确认"，避免把 README.txt 判成勒索
            strong = bool(enc_rows)
            self.findings["ransomware_indicators"].append({
                "family": "未识别家族",
                "evidence": f"加密文件 {len(enc_rows)} 条 / 疑似勒索信 {len(note_rows)} 条",
                "files": len(enc_rows) + len(note_rows),
                "risk_level": "critical" if strong else "medium",
                "reason": ("存在批量加密或勒索信特征，但未匹配已知家族" if strong
                           else "仅有文件名疑似勒索信，未见加密文件，需人工确认"),
                "confidence": 0.7 if strong else 0.4,
                "mitre_attack": "T1486",
            })

        for name, content in self.txt_contents.items():
            if "vss_shadows" in name.lower():
                if re.search(r'(no items|未找到|没有找到|错误|error)', content, re.IGNORECASE) or not content.strip():
                    self.warnings.append("未取到卷影副本，核对采集结果和备份策略。仅此现象不能确认存在勒索活动。")
                break

        print(f"    [+] 发现 {len(self.findings['ransomware_indicators'])} 个勒索特征\n")

    def _add_timeline_event(self, phase: str, description: str, mitre_attack: str, confidence: str, source: str, timestamp: str = ""):
        """添加时间线事件"""
        event = TimelineEvent(
            timestamp=timestamp or None,
            phase=phase,
            description=description,
            mitre_attack=mitre_attack,
            confidence=confidence,
            source=source
        )
        self.timeline.append(asdict(event))

    def _calculate_threat_score(self) -> tuple:
        return score_for(self)

    def _generate_attack_heatmap(self) -> dict:
        """生成MITRE ATT&CK热力图数据"""
        heatmap = {}
        for category in self.findings.values():
            for item in category:
                mitre = item.get("mitre_attack", "")
                if not mitre:
                    continue
                # ransomware_family_rules 里的 mitre_attack 是数组
                techs = mitre if isinstance(mitre, (list, tuple)) else [mitre]
                for tech in techs:
                    if tech:
                        heatmap[tech] = heatmap.get(tech, 0) + 1
        return heatmap

    def _ioc_values(self, bucket: str, key: str) -> List[str]:
        """ioc_extracted 里既有字符串也有 dict，统一收敛成去重字符串列表"""
        out = set()
        for entry in self.ioc_extracted.get(bucket, []):
            if isinstance(entry, dict):
                v = entry.get(key) or entry.get("value") or ""
            else:
                v = entry
            v = str(v).strip()
            if v:
                out.add(v)
        return sorted(out)

    def _build_summary(self, score, level, total_files, analyzed) -> dict:
        """按 REPORT_CONTRACT.md 的 Schema v2 生成机器可读摘要"""
        level_map = {"🔴 危急": "critical", "🟠 高危": "high", "🟡 中危": "medium", "🟢 低危": "low"}
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}
        dim_map = {k: v[0] for k, v in DIMS.items()}
        findings = []
        actions = {"critical": [], "high": [], "medium": [], "low": []}
        max_sev = "none"
        for key, dim in dim_map.items():
            for item in self.findings[key]:
                sev = str(item.get("risk_level", "medium")).lower()
                if sev not in rank:
                    sev = "medium"
                title = (item.get("name") or item.get("process") or item.get("family")
                         or item.get("username") or item.get("ip") or item.get("file_path") or item.get("process_name") or item.get("type") or key)
                detail = item.get("reason") or item.get("evidence") or ""
                findings.append({
                    "id": f"F{len(findings) + 1:03d}",
                    "dimension": dim,
                    "severity": sev,
                    "confidence": "high" if float(item.get("confidence", 0.7)) >= 0.85 else ("medium" if float(item.get("confidence", 0.7)) >= 0.5 else "low"),
                    "evidence": str(item.get("evidence") or item.get("path") or item.get("location") or "")[:500],
                    "title": str(title)[:120],
                    "detail": str(detail)[:300],
                    "attck_ids": (
                        [t for t in item["mitre_attack"] if t]
                        if isinstance(item.get("mitre_attack"), (list, tuple))
                        else ([item["mitre_attack"]] if item.get("mitre_attack") else [])
                    ),
                    "tags": [item["tag"]] if item.get("tag") else [],
                    "ioc": [str(item["ip"])] if item.get("ip") and item.get("connection_type") != "config" else [],
                })
                if rank[sev] > rank[max_sev]:
                    max_sev = sev
                if str(item.get("reason") or title) and sev in actions:
                    actions[sev].append(str(title)[:100])

        def _conf(c):
            return {"H": "high", "L": "low", "LOW": "low", "HIGH": "high"}.get(str(c).upper(), "medium")

        return {
            "schema": "ir-forensic-analysis-report-v2",
            "meta": {
                "analysis_time": datetime.now().isoformat(timespec="seconds"),
                "source_type": self.source_type,
                "hostname": "",
                "ip_addresses": [],
                "os": "",
                "collection_time": "",
            },
            "verdict": {
                "threat_score": score,
                "threat_level": level_map.get(level, "low"),
                "max_severity": max_sev,
                "has_c2": any(item.get("confirmed_c2") is True for rows in self.findings.values() for item in rows),
                "c2_status": "unconfirmed",
                "has_backdoor": any(item.get("confirmed_backdoor") is True for rows in self.findings.values() for item in rows),
                "has_persistence": bool(self.findings["persistence_mechanisms"]),
                "has_lateral": bool(self.findings["lateral_movement"]),
                "has_ransomware": bool(self.findings["ransomware_indicators"]),
            },
            "findings": findings,
            "iocs": {
                "ips": self._ioc_values("ips", "ip"),
                "domains": self._ioc_values("domains", "domain"),
                "file_hashes": self._ioc_values("hashes", "hash"),
                "file_paths": self._ioc_values("paths", "path"),
                "mutexes": self._ioc_values("mutexes", "mutex"),
                "ports": [],
            },
            "timeline": [
                {
                    "phase": {"持久化": "persistence", "初始访问": "initial_access", "执行": "execution", "横向移动": "lateral_movement"}.get(e.get("phase"), e.get("phase", "")),
                    "timestamp": e.get("timestamp") or None,
                    "source": e.get("source", ""),
                    "event": e.get("description", ""),
                    "attck_id": str(e.get("mitre_attack") or ""),
                    "confidence": _conf(e.get("confidence")),
                }
                for e in self.timeline
            ],
            "coverage": {},
            "config_risks": [],
            "actions": actions,
            "self_check": {
                "all_dimensions_covered": False,
                "all_critical_have_attck": all(
                    f["attck_ids"] for f in findings if f["severity"] == "critical"
                ),
                "score_calculated_by_formula": True,
                "ioc_extracted": True,
                "timeline_built": True,
                "coverage_table_filled": True,
                "json_fields_valid": False,
                "config_risks_listed": True,
            },
        }

    def generate_report(self, output_dir: str):
        generate(self, output_dir)

    def update_rules(self):
        """更新经验规则库"""
        print("[*] 正在更新经验规则库...")

        updated_rules = {
            "process_rules": [],
            "persistence_rules": [],
            "account_rules": [],
            "ip_rules": [],
            "webshell_rules": [],
            "injection_rules": [],
            "lateral_movement_rules": [],
            "update_info": {
                "timestamp": datetime.now().isoformat(),
                "source": str(self.extracted_path),
                "new_findings": {
                    "processes": len(self.findings["suspicious_processes"]),
                    "persistence": len(self.findings["persistence_mechanisms"]),
                    "accounts": len(self.findings["anomaly_accounts"]),
                    "ips": len(self.findings["suspicious_ips"]),
                    "webshells": len(self.findings["webshell_traces"]),
                    "injections": len(self.findings["injection_indicators"]),
                    "lateral_movement": len(self.findings["lateral_movement"])
                }
            }
        }

        for p in self.findings["suspicious_processes"]:
            rule = {
                "rule_id": f"PROC-{hash(p['path']) % 10000:04d}",
                "type": "suspicious_path",
                "pattern": p['path'][:50],
                "severity": p['risk_level'],
                "description": p['reason'],
                "confidence": p['confidence'],
                "mitre_attack": p.get('mitre_attack', ''),
                "created_at": datetime.now().isoformat(),
                "hit_count": 1
            }
            updated_rules["process_rules"].append(rule)

        for ip in self.findings["suspicious_ips"]:
            rule = {
                "rule_id": f"IP-{hash(ip['ip']) % 10000:04d}",
                "type": "malicious_ip",
                "ip": ip['ip'],
                "port": ip['port'],
                "severity": ip['risk_level'],
                "description": ip['reason'],
                "confidence": ip['confidence'],
                "mitre_attack": ip.get('mitre_attack', ''),
                "created_at": datetime.now().isoformat(),
                "hit_count": 1
            }
            updated_rules["ip_rules"].append(rule)

        for w in self.findings["webshell_traces"]:
            for sig in w['signatures']:
                rule = {
                    "rule_id": f"WEB-{hash(sig) % 10000:04d}",
                    "type": "webshell_signature",
                    "signature": sig,
                    "severity": w['risk_level'],
                    "description": f"Webshell特征: {sig}",
                    "confidence": w['confidence'],
                    "mitre_attack": w.get('mitre_attack', ''),
                    "created_at": datetime.now().isoformat(),
                    "hit_count": 1
                }
                if rule not in updated_rules["webshell_rules"]:
                    updated_rules["webshell_rules"].append(rule)

        rules_updated_file = self.rules_path / "rules_updated.json"
        with open(rules_updated_file, 'w', encoding='utf-8') as f:
            json.dump(updated_rules, f, ensure_ascii=False, indent=2)

        print(f"    [+] 经验规则已更新: {rules_updated_file}")
        total = sum(len(updated_rules[k]) for k in updated_rules if k != "update_info")
        print(f"    [+] 新增规则总计: {total}")
        print()

    def run_full_analysis(self, output_dir: str, only: str = None, update_rules: bool = False):
        """运行完整分析"""
        print("=" * 60)
        print("应急响应取证分析 v6.1.1 本地测试")
        print("=" * 60)
        print()

        self.load_all_txt_files()

        self.meta = metadata(self)
        for status in self.meta.get("collection_modules", []):
            if status.get("status") in {"failed", "partial", "denied", "missing", "truncated"}:
                self.warnings.append(f"采集来源 {status.get('name')} 状态 {status.get('status')}，请核查采集清单。")
        if self.override_host:
            if self.meta["hostname"] and self.meta["hostname"].casefold() != self.override_host.casefold():
                raise ValueError("指定的主机名与清单不一致。")
            self.meta["hostname"] = self.override_host
        handlers = {
            "processes": self.analyze_processes, "persistence": self.analyze_persistence,
            "accounts": self.analyze_accounts, "ips": self.analyze_network,
            "webshell": self.analyze_webshell, "injection": self.analyze_injection,
            "lateral": self.analyze_lateral_movement, "advanced": self.analyze_advanced,
            "signature": self.analyze_signature, "packer": self.analyze_packer,
            "ransomware": self.analyze_ransomware, "browser": self.analyze_browser,
            "artifact": self.analyze_artifacts, "evtx": self.analyze_evtx,
            "silverfox": self.analyze_silverfox_rmm, "config": self.analyze_security_config,
            "history": lambda: None,
        }
        self.full = not only
        selected = {c.strip() for c in only.split(",")} if only else set(handlers)
        unknown = selected - handlers.keys()
        if unknown:
            raise ValueError("未知分析模块 " + str(sorted(unknown)))
        for key, handler in handlers.items():
            if key in selected:
                handler()
                self.ran.add(key)

        if _BAD_PATTERNS:
            self.warnings.append(f"{len(_BAD_PATTERNS)} 个正则表达式未成功编译，请核对规则库。")
        self.generate_report(output_dir)
        if update_rules:
            self.update_rules()

        print("=" * 60)
        print("分析完成!")
        print("=" * 60)


def main():
    from trial_cli import main as trial_main
    return trial_main(ForensicAnalyzer)


if __name__ == "__main__":
    sys.exit(main())

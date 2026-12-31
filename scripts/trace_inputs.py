"""Offline collector 5.4.0.5 and PS2 1.1 inputs. Never follow paths found in evidence."""
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import csv
import hashlib
import ipaddress
import json
import re
import struct
from urllib.parse import urlsplit
from reconstruction import field

GAPS = {'failed_or_partial','limited','timeout','partial','denied','unsupported','unavailable','truncated','disabled','failed',
        'locked','skipped','timeout_or_killed','budget_skipped','quick_skipped','nonzero','pipe_closed',
        'missing','error','not_found','access_denied'}
OLD = {'528':'登录成功','529':'登录失败','540':'网络登录','538':'注销','592':'进程创建',
       '593':'进程退出','601':'服务安装','517':'安全日志清除','576':'分配特权'}
NAMES = {'4103':'PowerShell 模块事件','7036':'服务状态改变','7040':'服务启动类型改变',
         '4697':'服务安装','4699':'任务删除','4700':'启用任务','4701':'停用任务','4702':'任务更新',
         '4660':'对象删除','4657':'注册表值修改','4648':'显式凭据登录','4722':'启用账户'}

def verify_csv(root, inventory):
    file = root / 'file_manifest.csv'
    if not file.is_file():
        return '未提供成员清单'
    side = root / 'file_manifest.csv.sha256'
    if side.is_file():
        content = side.read_text(encoding='utf-8-sig').strip().split()
        if not content or content[0].lower() != hashlib.sha256(file.read_bytes()).hexdigest():
            raise ValueError('旧版清单 SHA-256 不匹配')
    with file.open(encoding='utf-8-sig', newline='') as stream:
        rows = csv.DictReader(stream)
        if not {'RelativePath','SHA256','Length'} <= set(rows.fieldnames or []):
            if side.is_file():
                raise ValueError('清单缺少摘要字段')
            return '旧清单仅含文件信息，未校验成员摘要'
        expected = {}
        for r in rows:
            key = (r.get('RelativePath') or '').replace('\\','/').casefold()
            if not key or key in expected or not re.fullmatch('[0-9A-Fa-f]{64}', r.get('SHA256') or ''):
                raise ValueError('文件清单含空值、重复或无效摘要')
            expected[key] = (int(r.get('Length') or '-1'),r['SHA256'].lower())
    actual = {f['file'].casefold():(f['bytes'],f['sha256']) for f in inventory['files']
              if f['file'] not in (file.name,side.name)}
    if not expected or actual != expected or inventory['ignored']:
        raise ValueError('逐项核对失败，存在缺失、额外或变更的取证文件')
    return f'CSV 清单逐项一致，共 {len(expected)} 个成员' + ('，清单摘要一致' if side.is_file() else '')

def classic_evt(path):
    """Read complete classic EVT records in declared order, including an end-to-start wrap."""
    size = path.stat().st_size
    with path.open('rb') as f:
        header=f.read(48)
        if len(header)!=48 or header[:8]!=b'\x30\0\0\0LfLe' or header[-4:]!=b'\x30\0\0\0':
            raise ValueError('EVT 头无效')
        start,end=struct.unpack_from('<II',header,16)
        if not 48 <= start <= size or not 48 <= end <= size:
            raise ValueError('EVT 偏移无效')
        off=start
        remaining = end-start if end>=start else size-start+end-48
        def read_wrap(pos,n):
            f.seek(pos)
            data=f.read(n)
            if len(data)<n:
                f.seek(48)
                data+=f.read(n-len(data))
            if len(data)!=n:
                raise ValueError('EVT 数据截断')
            return data
        while remaining:
            if off>=size:
                off=48
            hdr=read_wrap(off,8)
            if hdr[:4]==b'\x27'*4 and end<start and off>=start:
                remaining-=size-off
                off=48
                continue
            n=struct.unpack_from('<I',hdr)[0]
            if n<60 or n%4 or n>min(remaining,1024*1024) or hdr[4:]!=b'LfLe':
                raise ValueError(f'EVT 记录不完整，偏移 {off}')
            data=read_wrap(off,n)
            if struct.unpack_from('<I',data,n-4)[0]!=n:
                raise ValueError('EVT 长度校验失败')
            rid,t,_,eid=struct.unpack_from('<IIII',data,8)
            names=data[56:n-4].decode('utf-16-le','replace').split('\x00',2)
            if len(names)<3:
                raise ValueError('EVT 来源字段不完整')
            yield dict(recordid=str(rid),eventid=str(eid & 65535),channel=path.stem,provider=names[0],
                       computer=names[1],timestamp=datetime.fromtimestamp(t,timezone.utc).isoformat() if t else '',
                       byte_offset=off)
            off+=n
            if off>=size:
                off=48+off-size
            remaining-=n

def title(channel,code):
    c=channel.casefold()
    if 'taskscheduler' in c:
        return '计划任务 '+{'106':'注册','140':'更新','141':'删除','100':'启动','102':'结束','200':'操作启动','201':'操作结束'}.get(code,code)
    if 'terminalservices' in c:
        return '终端服务 '+{'21':'登录','22':'Shell 启动','23':'注销','24':'断开','25':'重新连接','1149':'身份验证'}.get(code,code)
    if 'wmi-activity' in c:
        return 'WMI 活动 '+code
    if 'sysmon' in c:
        return {'19':'WMI 过滤器','20':'WMI 消费者','21':'WMI 绑定','23':'文件删除并归档','26':'文件删除','12':'注册表对象变更','14':'注册表重命名'}.get(code,'')
    return NAMES.get(code,'')

def extras(a, append):
    root=a.extracted_path
    stats=a.trace
    def add(row, path, n):
        return append(row,str(path),n)
    for path in sorted(root.rglob('*')):
        if not path.is_file() or '_derived' in path.relative_to(root).parts:
            continue
        rel=path.relative_to(root).as_posix()
        key=path.name.lower()
        if key.endswith('.evt'):
            total=0
            try:
                for row in classic_evt(path):
                    if total>=200000:
                        raise ValueError('EVT 超过 20 万条解析上限')
                    code=row['eventid']
                    row['event']='经典日志 · '+(OLD.get(code,code) if key.startswith('security') else code)
                    add(row,rel,total+1)
                    total+=1
                stats['classic'][rel]={'records':total,'status':'ok' if total else 'empty'}
            except (OSError,ValueError,struct.error,OverflowError) as exc:
                stats['classic'][rel]={'records':total,'status':'partial' if total else 'failed'}
                a.warnings.append(f'{rel} 已读 {total} 条，{exc}')
        if key.endswith('_classic_summary.csv'):
            for row in a._csv(key):
                if Path(row['_source']).as_posix()!=rel: continue
                code=field(row,'eventid')
                add(dict(eventid=code,channel=path.name.split('_')[0],computer=row.get('machinename'),
                         recordid=row.get('index'),timestamp=row.get('timegenerated'),provider=row.get('source'),
                         event='经典摘要 · '+(OLD.get(code,code) if key.startswith('security') else code)),rel,row['_row'])
            a.warnings.append(f'{rel} 为经典事件摘要，可能只含最近 2000 条。')
        if key in ('ai_audit.jsonl','ai_audit.csv','gateway_audit.jsonl','agent_audit.jsonl'):
            read_ai(path,rel,a,add)
        if key=='manifest.txt' and a.source_type=='macos':
            with path.open(encoding="utf-8-sig",errors="replace") as stream:
                for line in stream:
                    values=line.strip().split(" | ",3)
                    if len(values)==4 and values[2] in ("ok","partial","failed_or_partial","failed"):
                        status(a,values[1],values[2],None,None,rel)
        if key=='collection_timing.tsv':
            with path.open(encoding='utf-8-sig',errors='replace',newline='') as f:
                for row in csv.DictReader(f,delimiter='\t'):
                    status(a,row.get('step'),row.get('status'),None,row.get('elapsed_s'),rel)
    for row in a._csv('source_status.csv'):
        status(a,row.get('source'),row.get('status'),row.get('records'),row.get('elapsedms'),row['_source'])
    for row in a._csv('ntfs_trace_changes.csv'):
        fileid=field(row,'filereference')
        reason=field(row,'reason')
        if not reason or not field(row,'filename'):
            stats['invalid']['USN']+=1
            continue
        add(dict(timestamp=row.get('timeutc'),eventid='ntfs',channel='NTFS',event='文件变更 · '+reason,
                 recordid=field(row,'usn'),targetfilename=field(row,'traceroot').rstrip('\\')+'\\'+field(row,'filename'),
                 file_ref=fileid,reason=reason),row['_source'],row['_row'])
    for row in a._csv('netstat_delta.csv'):
        after=field(row,'after').upper()
        peer=field(row,'remote')
        if not after or not peer:
            stats['invalid']['TCP']+=1
            continue
        try:
            addr=ipaddress.ip_address(peer.rsplit(':',1)[0].strip('[]'))
            scope='回环' if addr.is_loopback else ('公网' if addr.is_global else '本地或特殊地址')
        except ValueError:
            scope='未知地址'
        kind=field(row,'kind').lower()
        if kind=='new endpoint' and after=='ESTABLISHED' and scope!='回环':
            stats['tcp_new'][scope]+=1
        stats['tcp'][f'{scope} · {kind} · {after}']+=1
        add(dict(eventid='tcp_delta',channel='TCP',event='快照差异 · '+kind+' · '+after,
                 timestamp=row.get('observedutc'),pid=row.get('processid'),destination=peer,
                 local_endpoint=row.get('local'),scope=scope),row['_source'],row['_row'])
    for row in a._csv('event_bursts.csv'):
        if not field(row,'events').isdigit():
            stats['invalid']['burst']+=1
            continue
        stats['collector_bursts'].append({k:row.get(k,'') for k in ('secondutc','processid','channel','events','firstrecord','lastrecord','_source','_row')})
    if getattr(a,'audit_path',None):
        read_ai(a.audit_path,'supplement/'+a.audit_path.name,a,add)
    unix(a,add)

def status(a,name,code,count,elapsed,source):
    state=str(code or 'unknown').strip().lower()
    a.trace['states'][state]+=1
    item=dict(source=name or '?',status=state,records=count,elapsed=elapsed,table=source)
    a.trace['sources'].append(item)
    if state in GAPS or state=='unknown':
        a.trace['gaps'].append(item)

def read_ai(path,rel,a,add):
    # Strict schema. Do not serialize raw prompts, responses, arbitrary arguments or headers.
    def iterator():
        with path.open('r',encoding='utf-8-sig',newline='') as stream:
            if path.suffix.lower()=='.csv':
                yield from csv.DictReader(stream)
            else:
                for line in stream:
                    try: yield json.loads(line) if len(line)<=1048576 else None
                    except ValueError: yield None
    try:
        for n,r in enumerate(iterator(),2 if path.suffix.lower()=='.csv' else 1):
            if n>100000:
                a.warnings.append(f'{rel} 达到 AI 审计上限，未读取余下记录。')
                break
            if not isinstance(r,dict):
                a.trace['invalid']['AI']+=1
                continue
            r={str(k).lower():v for k,v in r.items() if isinstance(v,(str,int))}
            uid=field(r,'request_id','trace_id')
            action=field(r,'action','event_type').lower()
            if not uid or len(uid)>160 or action not in ('request','approval','tool_call','tool_result','response','deny','error'):
                a.trace['invalid']['AI']+=1
                continue
            host=field(r,'hostname','host') or a.meta['hostname']
            if rel.startswith('supplement/') and (not field(r,'hostname','host') or not a.meta['hostname']):
                a.trace['invalid']['AI-host']+=1
                continue
            if a.meta['hostname'] and host.casefold()!=a.meta['hostname'].casefold():
                a.trace['invalid']['AI-host']+=1
                continue
            add(dict(timestamp=field(r,'timestamp','timeutc','time'),eventid='ai_'+action,event='AI 审计 · '+action,
                     channel='AI audit',computer=host,request_id=uid,user=field(r,'actor','user')[:128],
                     destination=field(r,'tool','tool_name','model')[:128],approval_id=field(r,'approval_id')[:128],
                     outcome=field(r,'status','decision')[:64],processguid=field(r,'process_guid','processguid')),rel,n)
    except (csv.Error,OSError,UnicodeError):
        a.warnings.append(f'{rel} 存在不能解码的审计记录，结果不完整。')

def unix(a,add):
    # Pair observations one-for-one across known duplicate sources only.
    # Preserve repeated identical lines in one original, even within the same second.
    seen={}
    occurrences=Counter()
    sources={'auth_log.txt':'auth','auth.log':'auth','secure_log.txt':'secure','secure':'secure'}
    for path,text in sorted(a.txt_contents.items(),key=lambda item:Path(item[0]).name.lower() not in ('auth.log','secure')):
        key=Path(path).name.lower()
        if key not in ('auth_log.txt','secure_log.txt','auth.log','secure','audit.log','audit_log.txt',
                       'sudo_logs.txt','ssh_connections.txt','system.log','install_log.txt','journalctl.txt',
                       'quarantine_events.txt','tcc_database.txt',
                       'launch_agents_system.txt','launch_agents_library.txt','launch_agents_users.txt','launch_daemons_analysis.txt'):
            continue
        for num,line in enumerate(text.splitlines(),1):
            if key in ('quarantine_events.txt','tcc_database.txt'):
                if not line.strip() or line.startswith('=== '):continue
                parts=line.split('|')
                if len(parts)!=3:
                    a.trace['invalid']['mac_snapshot']+=1
                    continue
                if key=='tcc_database.txt':
                    if parts[0].startswith('kTCCService') and parts[2].isdigit():
                        a.trace['tcc'].append(dict(service=parts[0][:128],client=parts[1][:240],
                                                   value=parts[2],source=path,row=num))
                    else:a.trace['invalid']['mac_snapshot']+=1
                    continue
                try:
                    stamp=datetime.strptime(parts[0],'%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
                    origin=urlsplit(parts[1])
                    domain=origin.hostname if origin.scheme in ('http','https') else ''
                except ValueError:
                    a.trace['invalid']['mac_snapshot']+=1
                    continue
                add(dict(eventid='mac_quarantine',channel='QuarantineEventsV2',event='下载隔离记录',
                         timestamp=stamp.isoformat(),process=parts[2][:128],destination=domain or ''),path,num)
                continue
            if key.startswith('launch_'):
                match=re.search(r'^---\s+(.+?\.plist)(?:\s+\(user:[^)]*\))?(?:\s+---)?\s*$',line)
                if match:
                    a.trace['launch_items'].append(dict(path=match[1],source=path,row=num))
                continue
            if 'type=SYSCALL' in line: continue
            date=re.match(r'(\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)',line)
            if not date: date=re.match(r'([A-Za-z]{3}\s+\d+\s+\d\d:\d\d:\d\d)',line)
            data={'timestamp':date[1] if date else ''}
            audit=re.search(r'\btype=(USER_LOGIN|USER_AUTH|USER_CMD|EXECVE|SERVICE_START|SERVICE_STOP)\b.*?audit\(([\d.]+):(\d+)\)',line)
            login=re.search(r'\bsshd(?:-session)?(?:\[\d+\])?:?\s+(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+)',line)
            if audit:
                try:data['timestamp']=datetime.fromtimestamp(float(audit[2]),timezone.utc).isoformat()
                except (ValueError,OSError,OverflowError):data['timestamp']=''
                data.update(eventid='audit_'+audit[1],channel='auditd',event='auditd · '+audit[1],recordid=audit[3])
                who=re.search(r'\b(?:acct|auid)="?([^" ]+)',line)
                if who:data['user']=who[1]
                ses=re.search(r'\bses=(\d+)',line)
                if ses:data['session_id']=ses[1]
            elif login:
                data.update(eventid='ssh_'+login[1],channel='sshd',event='SSH 登录'+('成功' if login[1]=='Accepted' else '失败'),user=login[2],ip=login[3])
            elif re.search(r'\bsudo(?:\[\d+\])?\s*:',line) and ('COMMAND=' in line or 'session opened' in line):
                data.update(eventid='sudo',channel='sudo',event='sudo 执行记录' if 'COMMAND=' in line else 'sudo 会话开启')
                cmd=re.search(r'COMMAND=(?:\S+/)?([^\s/]+)',line)
                user=re.search(r'\bsudo(?:\[\d+\])?:\s*(\S+)\s*:',line)
                if cmd:data['process']=cmd[1]
                if user:data['user']=user[1]
            elif key=='install_log.txt' and 'installer' in line.lower():
                data.update(eventid='mac_install',channel='installer',event='安装器日志记录')
            else: continue
            if key not in sources:
                add(data,path,num)
                continue
            parent=Path(path).parent
            if parent.name.casefold()=='raw_auth':parent=parent.parent
            digest=hashlib.sha256(line.encode('utf8')).digest()
            occurrences[path,digest]+=1
            token=(str(parent).casefold(),sources[key],digest,occurrences[path,digest])
            first=seen.get(token)
            if first and first[0]!=key and first[1] is not None:
                first[1].setdefault("also_observed",[]).append([path,num])
                a.trace['unix_duplicates']=a.trace.get('unix_duplicates',0)+1
                a.trace['duplicates']+=1
                continue
            seen[token]=(key,add(data,path,num))

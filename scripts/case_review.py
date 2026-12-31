"""Combine independent local reports. No network queries or device changes."""
import argparse
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path
import json
import subprocess
import sys
import tempfile
from reconstruction import read_json, put
from trial_report import clean
from report_view import render

def address(text):
    try:
        a=ip_address(str(text).strip('[] '))
        a=getattr(a,'ipv4_mapped',None) or a
        return '' if a.is_loopback or a.is_multicast or a.is_unspecified or a.is_link_local else str(a)
    except ValueError:
        return ''

def epoch(e):
    if e.get('time_basis')!='utc':return None
    try:
        d=datetime.fromisoformat(e['timestamp'].replace('Z','+00:00'))
        return d.timestamp() if d.tzinfo else None
    except (ValueError,TypeError,OverflowError,OSError,AttributeError):return None

def correlate_case(reports,window=60):
    if not 1<=window<=300:raise ValueError('时间窗必须在 1 到 300 秒之间')
    owners=defaultdict(set)
    seen=set()
    hosts=[]
    audit=defaultdict(list)
    logins=defaultdict(list)
    starts=[]
    flow=[]
    omitted=0
    for doc in reports:
        name=doc['host'].strip()
        key=name.casefold()
        if not key or key in seen:raise ValueError('主机名缺失或重复，请按唯一主机分别整理证据')
        seen.add(key)
        ips=sorted({address(v) for v in doc['ips']}-{''})
        for v in ips: owners[v].add(key)
        hosts.append(dict(host=name,ips=ips,manual_ips=doc.get('manual_ips',[]),report=doc['report'],events=len(doc['events']),gaps=doc['gaps']))
        for e in doc['events']:
            if e.get('host','').casefold()!=key:
                omitted+=1
                continue
            ts=epoch(e)
            if ts is None:
                omitted+=1
                continue
            code=e.get('event_id','')
            ref=dict(host=name,id=e['id'],time=e['timestamp'],event=e['event'],source=e['source'],
                     record=e.get('record_id') or e.get('row'))
            flow.append(ref)
            if code.startswith('ai_') and e.get('request_id'):
                audit[e['request_id']].append(ref)
            if (code=='ssh_Accepted' and e.get('channel')=='sshd') or (code=='4624' and e.get('channel','').casefold()=='security' and e.get('logon_type') in ('10','3')):
                src=address(e.get('target'))
                if not src:continue
                transport='SSH' if code=='ssh_Accepted' else ('RDP' if e['logon_type']=='10' else 'network')
                logins[(key,src,transport)].append((ts,ref))
            channel=e.get('channel','').casefold()
            outbound=(code=='3' and 'sysmon' in channel and str(e.get('initiated','')).casefold() in ('true','1','yes'))
            outbound |= (code=='5156' and channel=='security' and e.get('direction','').casefold() in ('outbound','%%14593'))
            if outbound:
                port=e.get('remote_port')
                transport={'22':'SSH','3389':'RDP','445':'network','5985':'network','5986':'network'}.get(port)
                if transport and address(e.get('target')):
                    starts.append((ts,key,address(e.get('target')),transport,ref,port,address(e.get('source_ip'))))
    if len(hosts)<2:raise ValueError('请至少选择两台不同主机')
    buckets={}
    for k,group in logins.items():
        group.sort(key=lambda r:r[0])
        buckets[k]=([r[0] for r in group],group)
    edges=[]
    for stamp,src,dest,proto,start,port,bind in starts:
        if len(owners[dest])!=1 or src in owners[dest]:continue
        target=next(iter(owners[dest]))
        allowed=[bind] if bind else [ip for ip,keys in owners.items() if keys=={src}]
        matches=[]
        for ip in allowed:
            if owners[ip]!={src}:continue
            times,group=buckets.get((target,ip,proto),([],[]))
            lo,hi=bisect_left(times,stamp),bisect_right(times,stamp+window)
            matches.extend((t,end,ip) for t,end in group[lo:min(hi,lo+2)])
        if len(matches)==1:
            t,end,ip=matches[0]
            edges.append(dict(source=start,destination=end,source_ip=ip,destination_ip=dest,
                              port=port,seconds=round(t-stamp,6),basis='outbound + matching source IP + successful logon'))
    use=defaultdict(int)
    for edge in edges:
        dest=edge['destination']
        use[(dest['host'],dest['id'])]+=1
    edges=[e for e in edges if use[(e['destination']['host'],e['destination']['id'])]==1]
    edges.sort(key=lambda e:datetime.fromisoformat(e['source']['time'].replace('Z','+00:00')))
    req=[]
    for uid,group in audit.items():
        if len({r['host'] for r in group})>1:
            req.append(dict(request_id=uid,events=sorted(group,key=lambda r:datetime.fromisoformat(r['time'].replace('Z','+00:00')))))
    flow.sort(key=lambda r:datetime.fromisoformat(r['time'].replace('Z','+00:00')))
    return dict(schema='ir-case-1',hosts=hosts,window_seconds=window,connections=edges,ai_requests=req,
                excluded=omitted,ambiguous_ips=[ip for ip,names in owners.items() if len(names)>1],timeline=flow)

def make_case(docs,dest):
    case=correlate_case(docs)
    timeline=case.pop('timeline')
    with (dest/'case_timeline.jsonl').open('w',encoding='utf-8') as f:
        for e in timeline:f.write(json.dumps(e,ensure_ascii=False)+'\n')
    put(dest/'case_summary.json',case)
    lines=['# 多主机联合复核 · 6.1.1','',
           f"主机 {len(docs)} 台　UTC 事件 {len(timeline)} 条　跨机候选 {len(case['connections'])} 组　跨机请求编号 {len(case['ai_requests'])} 个",
           '> 双端记录说明存在可核对的关联。请先排除跳板机、NAT、时钟偏差和授权运维，不据此认定横向入侵。','',
           '## 证据包与缺口','|主机|登记地址|历史事件|缺口提示数|报告目录|','|---|---|---|---|---|']
    if any(d.get('demo') for d in docs):
        lines.insert(1,'> 含合成演示数据，仅用于验证流程，不能作为真实案件结论。')
    for h in case['hosts']:
        label=', '.join(ip+('（人工补充）' if ip in h['manual_ips'] else '') for ip in h['ips'])
        lines.append('|'+ '|'.join(map(clean,[h['host'],label,str(h['events']),str(h['gaps']),h['report']]))+'|')
    lines.extend([f"未纳入 UTC 关联的记录 {case['excluded']} 条。地址不唯一时不推断主机。重复地址 {clean(', '.join(case['ambiguous_ips']))}。",
                  '## 跨主机连接与成功登录候选','按源端明确出站、目标 IP、目标端登录来源 IP 和登录类型配对。时间窗 0 至 60 秒，双向有歧义时不配对。只核对 SSH、RDP、445 和 WinRM 常用端口。网络登录不证明使用了具体协议。'])
    if not case['connections']: lines.append('没有满足全部条件的候选。请核对两端连接审计、认证日志、时区和地址对应关系。')
    for e in case['connections'][:100]:
        a,b=e['source'],e['destination']
        lines.append(f"- {clean(a['time'])}　{clean(a['host'])} / {a['id']} → {clean(b['host'])} / {b['id']}　端口 {e['port']}　间隔 {e['seconds']} 秒")
    lines.extend(['## 跨主机 AI 请求复核','仅显示相同请求编号的记录。还须核对网关租户、审批和调用主体。'])
    for req in case['ai_requests'][:50]:
        lines.append('- '+clean(req['request_id'])+'　'+' → '.join(clean(r['host'])+' / '+r['id'] for r in req['events'][:12]))
    lines.extend(['## 联合时间线摘录','每个 E 编号仅在对应主机的报告中有效。完整时间线见 case_timeline.jsonl。','|UTC|主机|事件|来源|编号|','|---|---|---|---|---|'])
    for e in timeline[:120]:
        lines.append('|'+'|'.join(map(clean,[e['time'],e['host'],e['event'],e['source'],e['id']]))+'|')
    md='\n'.join(lines)+'\n'
    (dest/'case_report.md').write_text(md,encoding='utf-8')
    links='　'.join(f'<a href="host-{i:02d}/incident_report.html">host-{i:02d}</a>' for i in range(1,len(docs)+1))
    page=render(md).replace('离线分析　·　单主机','离线分析　·　多主机',1)
    (dest/'case_report.html').write_text(page.replace('<main>','<main><nav>打开单机报告　'+links+'</nav>',1),encoding='utf-8')

def run_case(inputs,output,host_ips=()):
    supplied=defaultdict(set)
    for value in host_ips:
        host,_,raw=value.partition('=')
        ip=address(raw)
        if not ip or not host.strip():raise ValueError('补充地址格式为主机名=IP')
        supplied[host.strip().casefold()].add(ip)
    paths=[Path(p).resolve(strict=True) for p in inputs]
    out=Path(output).resolve()
    if len(paths)<2 or len(paths)!=len(set(paths)) or any(out.is_relative_to(p) for p in paths):
        raise ValueError('请选择两份以上不同主机的输入和独立输出位置')
    if out.exists():raise ValueError('联合报告请使用新的目录')
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent,prefix='.ir-case-') as tmp:
        d=Path(tmp)/'reports'
        d.mkdir()
        docs=[]
        for i,p in enumerate(paths,1):
            folder=d/f'host-{i:02d}'
            cmd=[sys.executable,'-B',str(Path(__file__).with_name('analyze_forensics.py')),str(p),'-o',str(folder)]
            subprocess.run(cmd,check=True)
            data=read_json(folder/'report_summary.json')
            manual=sorted(supplied.pop(data['meta']['hostname'].strip().casefold(),set()))
            with (folder/'history.jsonl').open(encoding='utf-8') as f:
                docs.append(dict(demo=data['meta'].get('collection_mode')=='demo',host=data['meta']['hostname'],ips=data['meta']['ip_addresses']+manual,manual_ips=manual,report=folder.name,
                                 events=[json.loads(line) for line in f],gaps=len(data['reconstruction']['gaps'])))
        if supplied:raise ValueError('人工补充地址未匹配输入主机，请核对主机名')
        make_case(docs,d)
        d.rename(out)
    return out/'case_report.html'

if __name__=='__main__':
    parser=argparse.ArgumentParser(description='离线联合分析多个原始主机包')
    parser.add_argument('hosts',nargs='+')
    parser.add_argument('-o','--output',required=True)
    parser.add_argument('--host-ip',action='append',default=[],help='按案发时段核实的 主机名=IP，可多次指定')
    args=parser.parse_args()
    try:print(run_case(args.hosts,args.output,args.host_ip))
    except (ValueError,OSError,subprocess.CalledProcessError) as exc:parser.error(str(exc))

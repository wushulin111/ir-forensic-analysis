"""Explainable, non-scoring evidence correlations."""
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import PureWindowsPath

def initial():
    return dict(invalid=Counter(), states=Counter(), sources=[], gaps=[], classic={}, tcp=Counter(),
                tcp_new=Counter(),collector_bursts=[],launch_items=[],tcc=[],duplicates=0,renames=[],
                requests=[],chains=[],actions=Counter(),ntfs=Counter(),platform=Counter())

def finalize(a,events,rec):
    t=a.trace
    pending={}
    requests=defaultdict(list)
    index={r['id']:r for r in events}
    for row in events:
        code=row['event_id']
        if code.startswith('ai_') and row.get('request_id'):
            requests[(row['host'].casefold(),row['request_id'])].append(row)
        if code=='ntfs':
            t['ntfs'][row['reason']]+=1
            key=(row['host'].casefold(),row.get('file_ref'),row['time_basis'],PureWindowsPath(row['target']).drive.casefold())
            if not key[1] or not row['timestamp']: continue
            reasons=row['reason'].split()
            if reasons==['rename_old']:
                pending[key]=row
            elif reasons==['rename_new']:
                p=pending.pop(key,None)
                if p:
                    dt=(datetime.fromisoformat(row['timestamp'].replace('Z','+00:00'))-datetime.fromisoformat(p['timestamp'].replace('Z','+00:00'))).total_seconds()
                    if 0<=dt<=5 and p['record_id'].isdigit() and row['record_id'].isdigit() and int(row['record_id'])>int(p['record_id']):
                        t['renames'].append([p['id'],row['id']])
                        rec['links'].append({'from':p['id'],'to':row['id'],'basis':'NTFS 同文件引用及连续改名候选','seconds':dt})
            else: pending.pop(key,None)
        if code.startswith(('ssh_','audit_','mac_')) or code=='sudo':
            t['platform'][row['event']]+=1
    for (host,uid),group in requests.items():
        approvals={}
        calls=unmatched=0
        for r in group:
            t['actions'][r['event_id']]+=1
            key=(r['approval_id'],r['time_basis'])
            if r['event_id']=='ai_approval' and r['timestamp'] and key[0] and r['outcome'].casefold() in ('approved','allow','allowed','granted'):
                approvals.setdefault(key,r['timestamp'])
            elif r['event_id'] in ('ai_approval','ai_deny') and key[0]:
                approvals.pop(key,None)
            if r['event_id']=='ai_tool_call':
                calls+=1
                if not r['timestamp'] or key not in approvals or approvals[key]==r['timestamp']: unmatched+=1
        t['requests'].append(dict(host=host,request_id=uid,events=[r['id'] for r in group],
                                  calls=calls,unmatched_approval=unmatched))
    # Connect explicit evidence edges; a time-only neighbour is never an edge.
    parents={}
    def find(k):
        while k!=parents.setdefault(k,k):
            parents[k]=parents[parents[k]]
            k=parents[k]
        return k
    for link in rec['links']:
        x,y=link['from'],link['to']
        if index[x]['host'].casefold()==index[y]['host'].casefold():
            parents[find(y)]=find(x)
    components=defaultdict(list)
    for e in events:
        if e['id'] in parents: components[find(e['id'])].append(e)
    for rows in components.values():
        t['chains'].append({'events':[r['id'] for r in rows],'host':rows[0]['host'],
                            'types':list(dict.fromkeys(r['event'] for r in rows))})
    t['chains'].sort(key=lambda x:(-len(x['types']),-len(x['events'])))
    if t['gaps']:
        rec['gaps'].insert(0,f"采集端记录 {len(t['gaps'])} 条受限、跳过或失败状态。请查看来源表，不能用缺失项排除风险。")
    if t['invalid']:rec['gaps'].insert(0,'部分输入无法安全关联，已跳过 '+str(dict(t['invalid'])))
    if any(item['unmatched_approval'] for item in t['requests']):
        rec['gaps'].append('存在未匹配到同一请求下先前批准记录的工具调用，需补审批审计和策略，不据此认定越权。')
    if t['ntfs']:
        rec['gaps'].append('USN 只覆盖采集时选定的目录及窗口。改名配对为候选，不能据此确认操作人或恢复原文。')
    rec['trace']=t

def sections(rec,clean):
    t=rec.get('trace') or {}
    if not t:return []
    lines=['','## 采集覆盖与新增证据','']
    events={e['id']:e for e in rec['events']}
    def table(headers,rows,limit=12):
        lines.extend(['','|'+'|'.join(headers)+'|','|'+'---|'*len(headers)])
        for r in rows[:limit]:
            lines.append('|'+'|'.join(clean(str(v) if v is not None else '') for v in r)+'|')
        if len(rows)>limit: lines.append(f'仅列前 {limit} 项，完整结果见 trace_review.json。')
    def counts(d):
        return '，'.join(clean(k)+' '+str(v) for k,v in d.items()) or '没有对应记录'
    if t['states']: lines.append('来源状态　'+counts(t['states']))
    if t['gaps']:
        table(['来源','状态','计数','原始表'],[(r['source'],r['status'],r['records'],r['table']) for r in t['gaps']])
    timed=[r for r in t['sources'] if r['table'].endswith('collection_timing.tsv') and str(r['elapsed']).isdigit()]
    if timed:
        timed.sort(key=lambda r:-int(r['elapsed']))
        lines.append('采集耗时最长的 5 个步骤，单位为秒。')
        table(['采集步骤','秒','结果'],[(r['source'],r['elapsed'],r['status']) for r in timed[:5]])
    if t['classic']:table(['经典 EVT','记录数','状态'],[(k,v['records'],v['status']) for k,v in t['classic'].items()])
    if t['duplicates']:lines.append(f"按事件标识或同一认证日志的逐行副本合并 {t['duplicates']} 条重复观测，其中认证日志副本 {t.get('unix_duplicates',0)} 条。")
    if t['tcp']:
        lines.append(f"新建立的非回环 TCP 快照记录 {sum(t['tcp_new'].values())} 条。快照差异不证明连接方向、实际传输或控制关系。")
        table(['地址范围、变化与状态','行数'],list(t['tcp'].items()))
    if t['collector_bursts']:
        lines.append(f"采集器标记 {len(t['collector_bursts'])} 个按秒聚合窗口，与分析器的多事件窗口分开计算。")
        table(['UTC 秒','PID','通道','条数'],[(e['secondutc'],e['processid'],e['channel'],e['events']) for e in t['collector_bursts']])
    if t['ntfs']:
        lines.extend(['','## NTFS 变更线索',counts(t['ntfs'])])
        if t['renames']:table(['记录编号','原名','新名'],[(x+' → '+y,events[x]['target'],events[y]['target']) for x,y in t['renames']])
    if t['platform']:lines.append('系统审计　'+counts(t['platform']))
    if t['launch_items']:
        table(['macOS 自启动配置痕迹','原始位置'],[(r['path'],r['source']+' #'+str(r['row'])) for r in t['launch_items']])
    if t.get('tcc'):
        lines.append('macOS 隐私权限快照仅表示导出时数据库内的配置，不能证明访问发生。请结合系统版本解释原始值。')
        table(['服务','客户端','原值','来源'],[(r['service'],r['client'],r['value'],r['source']+' #'+str(r['row'])) for r in t['tcc']])
    if t['platform'].get('下载隔离记录'):
        lines.append('下载隔离记录来自采集器导出的 QuarantineEventsV2。仅保留来源域名与代理标识，不能单凭此记录证明文件已执行。')
    if t['requests']:
        lines.extend(['','## AI 网关和工具调用审计',counts(t['actions']),'按主机和请求编号归组。未匹配审批可能是记录缺失或策略无需审批，不能单凭此项定性。'])
        table(['请求','调用数','未配对审批','证据编号'],[(r['request_id'],r['calls'],r['unmatched_approval'],', '.join(r['events'][:8])) for r in t['requests']])
    if t['chains']:
        lines.extend(['','## 关联事件组','分组依据见下方关联记录。组内可以有分支，按时间展示，不推定因果或攻击归属。'])
        table(['组内事件数','类型','证据编号摘录'],[(len(c['events']),'、'.join(c['types'][:7]),', '.join(c['events'][:10])) for c in t['chains']])
    return lines

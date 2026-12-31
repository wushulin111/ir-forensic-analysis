"""Recognize collector records by basename and shape, not parent directory."""
from pathlib import Path
import re

PS_NAMES={'processes.txt','ps_aux.txt','ps_ef.txt','ps_all.txt','ps_tree.txt','ps.txt','tasklist.txt'}
UNIX_RULES={'cron_persistence','systemd_persistence','shell_config_hijack','user_systemd_service',
            'kernel_module_persist','xdg_autostart','pkg_hook_hijack'}
def ps_rows(name, text):
    key=Path(name).name.lower()
    if key not in PS_NAMES:return
    header=None
    for n,line in enumerate(text.splitlines(),1):
        parts=line.split()
        if not parts or line.lstrip().startswith(('#','===')):continue
        if 'PID' in parts and parts[-1] in ('CMD','COMMAND','ARGS'):
            header=parts
            continue
        if key=='tasklist.txt':
            m=re.match(r'^\s*(.+?\.exe)\s+(\d+)\s+',line,re.I)
            if not m:continue
            pid,cmd,owner=m[2],m[1],'unknown'
        elif header:
            cols=line.split(None,len(header)-1)
            if len(cols)!=len(header):continue
            fields=dict(zip(header,cols))
            pid,cmd,owner=fields['PID'],cols[-1],fields.get('USER') or fields.get('UID','unknown')
        elif key=='ps_tree.txt' and len(parts)>=3 and parts[0].isdigit() and parts[1].isdigit():
            pid,cmd,owner=parts[0],line.split(None,2)[2],'unknown'
        else:continue
        if not pid.isdigit() or not cmd.strip():continue
        exe=cmd.split()[0].strip('"\'')
        if not exe:continue
        yield dict(pid=pid,user=owner,name=exe.rsplit('/',1)[-1],path=exe,cmdline=cmd,source=name,row=n)

def unix_process(row,rules,search):
    path=row['path']
    # A path exception cannot suppress a stronger name or behavior finding.
    hits=[]
    for rule in rules:
        pattern=rule.get('pattern')
        if not pattern or not search(pattern,path,re.I):continue
        rule=dict(rule)
        if rule.get('type')=='hidden_directory' and re.search(r'/(?:\.nvm|\.local|\.config|\.cache|\.git)/',path):
            rule.update(severity='info',confidence=0.35,description='常见用户工具目录，未仅凭该路径计分')
        if rule.get('type')=='suspicious_path' and path.startswith('/run/systemd/'):
            rule.update(severity='info',confidence=0.35,description='systemd 运行目录，需另核实进程来源')
        hits.append(rule)
    if hits:return max(hits,key=lambda r:{'none':0,'info':1,'low':2,'medium':3,'high':4,'critical':5}.get(r.get('severity'),3))

def identities(a):
    for file,text in a.txt_contents.items():
        name=Path(file).name.lower()
        if name not in ('passwd.txt','passwd','account_status.txt'):continue
        for n,line in enumerate(text.splitlines(),1):
            if name=='account_status.txt':
                m=re.fullmatch(r'===\s+([^\s:]+)\s+===',line.strip())
                if m:yield m[1],'unknown',file,n
                continue
            parts=line.split(':')
            if len(parts)==7 and re.fullmatch(r'[^\s:]+',parts[0]) and parts[2].isdigit() and parts[3].isdigit():
                yield parts[0],'uid='+parts[2],file,n
    for name in ('local_users.csv','wmi_users.csv'):
        for r in a._csv(name):
            user=a._pick(r,'name','username','accountname')
            if user and str(r.get('localaccount','')).lower()!='false':
                yield user,'unknown',r.get('_source',name),r.get('_row',0)

def family(filename):
    name=Path(filename).name.lower()
    if name in ('bashrc_profile.txt','shell_startup_extra.txt','shell_profiles.txt','profile_d.txt',
                '.bashrc','.profile','.zshrc','profile','bashrc.txt','etc_profile.txt','zshrc.txt','bash_profile.txt'):return 'shell_config_hijack'
    if name in ('pkg_hooks.txt','package_hook_contents.txt'):return 'pkg_hook_hijack'
    if name in ('systemd_unit_contents.txt','user_systemd_contents.txt','systemd_units.txt') or name.endswith('.service'):
        return 'user_systemd_service' if name.startswith('user_') else 'systemd_persistence'
    if name.startswith(('crontab','var_spool_cron','anacrontab','cron_','rc_local','initd_contents')):return 'cron_persistence'
    if name=='xdg_autostart.txt':return 'xdg_autostart'
    if name in ('modules_load.txt','modprobe_config.txt'):return 'kernel_module_persist'
    return ''

def indicator(kind,line):
    if not kind or not line or line.startswith(('#',';','===','---','[')):return False
    if kind in ('systemd_persistence','user_systemd_service','xdg_autostart'):
        m=re.match(r'^Exec(?:Start(?:Pre|Post)?|Stop(?:Post)?|Reload|Condition)?\s*=\s*[-+!:@|]*\s*(.+)',line,re.I)
        if not m:return False
        line=m[1]
    delivery=re.search(r'\b(?:curl|wget)\b.*(?:\|\s*(?:/bin/)?(?:ba|z|da)?sh\b|&&\s*(?:ba)?sh\b)|\bbase64\s+(?:-[a-z]*d|--decode).*\|\s*(?:/bin/)?(?:ba)?sh\b',line,re.I)
    if delivery:return True
    temp=r'/(?:tmp|var/tmp|dev/shm)/'
    if kind=='shell_config_hijack':
        return bool(re.search(r'(?:^|\s)(?:export\s+)?PATH\s*=.*'+temp+r'|^alias\s+\S+=.*(?:'+temp+r'|(?:curl|wget)\s)',line))
    if kind=='pkg_hook_hijack':
        return bool(re.search(r'(?:Invoke|Pre-Install-Pkgs).*?(?:'+temp+r'|\b(?:curl|wget)\s)',line,re.I))
    if kind in ('systemd_persistence','user_systemd_service','xdg_autostart'):
        return bool(re.match(r"""['"]?(?:/(?:tmp|var/tmp|dev/shm)/|/(?:root|home/[^/]+)/\.[^/]+/)""",line)
                    or re.match(r'(?:/\S+/)?(?:ba)?sh\s+(?:-\w+\s+)?'+temp,line))
    return bool(re.search(r'(?:^|\s)'+temp+r'|/\.[^/]+/[^ ]*\.sh\b',line))

def coverage_basis(a):
    text={Path(p).name.lower() for p,s in a.txt_contents.items() if s.strip()}
    valid=set()
    if any(r['name'] or r['path'] for r in a._process_rows()) or any(
            next(ps_rows(p,s),None) for p,s in a.txt_contents.items()):valid.add('process')
    if next(identities(a),None):valid.add('account')
    if any(family(f) and any(line.strip() and not line.lstrip().startswith(('===','---','[','#',';')) for line in s.splitlines())
           for f,s in a.txt_contents.items()) or (a.source_type not in ('linux','macos') and
           any(re.match(r'^(run(?:once)?(?:_.*)?|schtasks|services|wmi_consumers|winlogon|ifeo|startup)\.txt$',f) for f in text)):
        valid.add('persistence')
    if any(re.match(r'^(?:netstat|tcp_connections|network_connections|ss(?:_listen)?\.txt)',Path(p).name.lower())
           and re.search(r'(?im)^\s*(?:tcp6?|udp6?|estab|listen)\s+.*:\d+',s) for p,s in a.txt_contents.items()):
        valid.add('network')
    return valid

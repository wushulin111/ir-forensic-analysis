"""Synthetic Linux regression tests. No server, accounts or real logs needed."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[1]

class LinuxRegression(unittest.TestCase):
    def evaluate(self,files):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base=Path(tmp.name)
        src=base/'src'
        out=base/'out'
        for rel,lines in files.items():
            p=src/rel
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_text(lines,encoding='utf8')
        subprocess.run([sys.executable,'-B',str(ROOT/'scripts/analyze_forensics.py'),'--offline',str(src),'-o',str(out)],
                       check=True,capture_output=True)
        result=json.loads((out/'report_summary.json').read_text('utf8'))
        self.assertFalse(result['validation_errors'])
        self.history=[json.loads(x) for x in (out/'history.jsonl').read_text('utf8').splitlines()]
        return result
    def test_normal_linux(self):
        d=self.evaluate({
            '1_volatile/proc_maps.txt':'aaa-bbb r-xp 0 1 2 /root/.nvm/test.so\n',
            '2_accounts/lastb.txt':'test2 ssh:notty 192.0.2.5 Fri Jan 3 00:00 - 00:00 (00:00)',
            '3_persistence/bashrc_profile.txt':'=== /etc/profile ===\nexport NVM_DIR="$HOME/.nvm"\n',
            '3_persistence/package_hook_contents.txt':'=== /etc/apt/apt.conf.d/50command-not-found ===',
            '3_persistence/systemd_unit_contents.txt':'[Service]\nType=simple\nExecStart=/usr/bin/app --user-data-dir=/home/demo/.config/x\n'})
        self.assertFalse(d['findings'])
        self.assertFalse(d['verdict']['score_applicable'])
        self.assertNotIn('account',d['coverage']['dimensions_complete'])
    def test_field_boundaries(self):
        d=self.evaluate({
            '1_volatile/processes.txt':'USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND\nroot 42 0 0 1 1 ? S 12:00 0:00 /root/.nvm/versions/node/bin/node\n',
            '1_volatile/ps_ef.txt':'UID PID PPID C STIME TTY TIME CMD\nalice 123 1 0 12:00 ? 00:00 /tmp/demo\n',
            '2_accounts/passwd.txt':'test2:x:1035:1035::/home/test2:/bin/sh\n',
            '3_persistence/systemd_unit_contents.txt':'[Service]\nExecStart=/tmp/demo\n',
            '3_persistence/bashrc_profile.txt':'=== /etc/profile ===\nexport PATH=/tmp/example:$PATH\n'})
        f=d['findings']
        self.assertTrue(any(x['title']=='node' and x['severity']=='info' for x in f))
        self.assertTrue(any(x['title']=='demo' and x['severity']=='high' for x in f))
        self.assertTrue(any(x['title']=='test2' for x in f))
        self.assertEqual(sum(x['dimension']=='persistence' for x in f),2)
        self.assertTrue(d['verdict']['score_applicable'])
    def test_overlap_preserves_multiplicity(self):
        a='2026-01-03T10:00:00Z lab sshd[9]: Failed password for user from 192.0.2.1 port 1234 ssh2\n'
        b=a.replace('1234','4567')
        c='Jan  3 10:00:02 lab sudo: operator : COMMAND=/usr/bin/example\n'
        d=self.evaluate({'6_logs/raw_auth/auth.log':a+a+c,'6_logs/auth_log.txt':a+a+b+c})
        self.assertEqual(len(self.history),4)
        self.assertEqual(d['trace_counts']['merged'],3)
        self.assertEqual(sum(bool(x.get('also_observed')) for x in self.history),3)
        self.assertEqual(sum(x['event_id']=='sudo' for x in self.history),1)
    def test_nginx_alone(self):
        d=self.evaluate({'7_web/nginx_config.txt':'worker_processes auto;\n'})
        for k in ('webshell','advanced'):
            self.assertEqual(d['coverage']['dimensions'][k],'limited')
        self.assertFalse(d['verdict']['score_applicable'])
        self.assertEqual(d['verdict']['threat_level'],'unknown')
    def test_ssh_alone(self):
        d=self.evaluate({'6_logs/auth_log.txt':'Jan  3 10:00:01 lab sshd[8]: Accepted publickey for user from 192.0.2.1 port 3456 ssh2\n'})
        self.assertEqual(d['coverage']['dimensions']['lateral'],'limited')
        self.assertEqual(d['verdict']['threat_level'],'unknown')
    def test_linux_timing(self):
        d=self.evaluate({'collection_timing.tsv':'phase\tstep\tstart_s\telapsed_s\tlimit_s\tstatus\texit_code\ncollect\tdpkg_verify\t0\t2\t8\tlimited\t0\ncollect\tjournal_auth\t2\t8\t8\ttimeout_or_killed\t124\n'})
        self.assertEqual(d['trace_counts']['gaps'],2)

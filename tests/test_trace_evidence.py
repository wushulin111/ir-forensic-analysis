"""Offline regression checks with synthetic records only."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from case_review import correlate_case
from trace_inputs import classic_evt,verify_csv
from trace_review import initial,finalize
from reconstruction import read_json

def samples():
    def record(host,ts,id,channel,**kw):
        return dict(host=host,timestamp='2026-01-01T00:00:'+ts+'Z',time_basis='utc',id='E1',
                    event_id=id,event='test',channel=channel,source='test',**kw)
    return [dict(host='A',ips=['192.0.2.1'],gaps=0,report='a',events=[
        record('A','10','3','Sysmon',initiated='true',target='192.0.2.2',remote_port='3389',source_ip='192.0.2.1')]),
        dict(host='B',ips=['192.0.2.2'],gaps=0,report='b',events=[
        record('B','20','4624','Security',logon_type='10',target='192.0.2.1')])]

class TraceTests(unittest.TestCase):
    def test_no_cross_host_on_ambiguity(self):
        self.assertEqual(len(correlate_case(samples())['connections']),1)
        for side,patch in [(0,dict(time_basis='local')),(0,dict(initiated='false')),(1,dict(logon_type='2')),
                           (1,dict(timestamp='2026-01-01T00:00:09Z')),(1,dict(channel='Application')),
                           (1,dict(timestamp='2026-01-01T00:01:11Z')),(0,dict(source_ip='192.0.2.3'))]:
            docs=samples()
            docs[side]['events'][0].update(patch)
            self.assertFalse(correlate_case(docs)['connections'])
        for i in (0,1):
            docs=samples()
            docs[i]['events'].append(dict(docs[i]['events'][0],id='E2'))
            self.assertFalse(correlate_case(docs)['connections'])
            docs=samples()
            docs.append(dict(docs[i],host='C',events=[]))
            self.assertFalse(correlate_case(docs)['connections'])
        with self.assertRaises(ValueError):correlate_case(samples()+samples())
    def test_classic_record(self):
        names=('Audit\0LEGACY\0').encode('utf-16-le')
        n=(56+len(names)+4+3)&~3
        r=bytearray(n)
        struct.pack_into('<I4sIIII',r,0,n,b'LfLe',17,1700000000,1700000001,592)
        r[56:56+len(names)]=names
        struct.pack_into('<I',r,n-4,n)
        head=bytearray(48)
        struct.pack_into('<I4sIIII',head,0,48,b'LfLe',1,1,48,48+n)
        struct.pack_into('<I',head,44,48)
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/'Security.evt'
            f.write_bytes(head+r)
            item,=list(classic_evt(f))
            self.assertEqual((item['computer'],item['eventid'],item['recordid']),('LEGACY','592','17'))
            f.write_bytes(head+r[:-1]+b'x')
            with self.assertRaises(ValueError):list(classic_evt(f))
            struct.pack_into('<II',head,16,48+n-20,48+n-40)
            f.write_bytes(head+r[40:]+bytes(20)+r[:40])
            self.assertEqual(list(classic_evt(f))[0]['recordid'],'17')
    def test_member_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            p=d/'file_manifest.csv'
            value=hashlib.sha256(b'x').hexdigest()
            p.write_text('RelativePath,Length,SHA256\na\\b,1,'+value+'\n',encoding='utf8')
            sig=d/'file_manifest.csv.sha256'
            sig.write_text(hashlib.sha256(p.read_bytes()).hexdigest())
            inv={'ignored':[],'files':[dict(file='a/b',bytes=1,sha256=value)]}
            self.assertIn('逐项一致',verify_csv(d,inv))
            inv['files'][0]['bytes']=2
            with self.assertRaises(ValueError):verify_csv(d,inv)
            inv['files'][0]['bytes']=1
            sig.write_text('0'*64)
            with self.assertRaises(ValueError):verify_csv(d,inv)
    def test_external_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            out=root/'rpt'
            src=root/'host'
            src.mkdir()
            (src/'collection_manifest.json').write_text('{"hostname":"A","mode":"demo"}')
            audit=root/'audit.jsonl'
            marker='PRIVATE_STRING_MUST_NOT_APPEAR_ANYWHERE'
            audit.write_text('\n'.join(json.dumps(dict(host=h,request_id='r1',action='tool_call',
                    tool='<script>alert(1)</script>',prompt=marker,arguments=marker,headers=marker,
                    timestamp='2026-01-01T00:00:00Z')) for h in ('A','B',''))+'\ninvalid',encoding='utf8')
            subprocess.run([sys.executable,'-B',str(ROOT/'scripts/offline_review.py'),str(src),
                           '-o',str(out),'--ai-audit',str(audit)],check=True,capture_output=True)
            self.assertEqual(read_json(out/'input_hashes.json')['supplement']['sha256'],hashlib.sha256(audit.read_bytes()).hexdigest())
            s=read_json(out/'trace_review.json')
            self.assertEqual(s['invalid'],{'AI-host':2,'AI':1})
            self.assertEqual(s['requests'][0]['calls'],1)
            self.assertNotIn('<script>',(out/'incident_report.html').read_text('utf8'))
            for f in out.rglob('*'):
                if f.is_file():self.assertNotIn(marker.encode(),f.read_bytes())
    def test_same_time_and_revoked_approval(self):
        for actions in [('approval','tool_call'),('approval','deny','tool_call')]:
            a=SimpleNamespace(trace=initial())
            events=[dict(host='A',id=str(i),event_id='ai_'+v,request_id='r1',approval_id='ok',
                         outcome='approved',timestamp='2026-01-01T00:00:0'+str(i if len(actions)==3 else 0)+'Z',
                         time_basis='utc') for i,v in enumerate(actions)]
            finalize(a,events,dict(links=[],gaps=[]))
            self.assertEqual(a.trace['requests'][0]['unmatched_approval'],1)

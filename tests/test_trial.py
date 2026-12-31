"""只用合成材料。集成测试在独立临时目录生成报告。"""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import types

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from reconstruction import compare, collect_events, correlate, normalize_time, read_json
from analyze_evtx import parse_evtx


class TrialTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def cli(self, src, out, *extra, status=0):
        proc = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/analyze_forensics.py"),
                               str(src), "-o", str(out), *extra],
                              capture_output=True, encoding="utf-8", errors="replace", timeout=45)
        self.assertEqual(proc.returncode, status, proc.stdout + proc.stderr)

    def test_zip_baseline_and_preservation(self):
        before = self.tmp / "before"
        self.cli(ROOT / "demo/normal", before)
        self.assertFalse((ROOT / "demo/normal/_derived").exists())
        self.assertEqual(read_json(before / "report_summary.json")["verdict"]["threat_score"], 0)
        archive = self.tmp / "demo.zip"
        with zipfile.ZipFile(archive, "w") as z:
            src = ROOT / "demo/incident"
            for p in src.rglob("*"):
                if p.is_file():
                    z.write(p, "IR_DEMO/" + p.relative_to(src).as_posix())
            z.writestr("IR_DEMO/_derived/evtx/evtx_summary.json", '{"detections":[{"id":"log_cleared"}]}')
        original = archive.read_bytes()
        out = self.tmp / "after"
        self.cli(archive, out, "-c", before)
        self.assertEqual(original, archive.read_bytes())
        rec = read_json(out / "reconstruction.json")
        self.assertEqual(rec["lifetimes"][0]["seconds"], 7)
        self.assertEqual(len(rec["bursts"]), 1)
        self.assertIn("parent_guid", {link["basis"] for link in rec["links"]})
        self.assertEqual(len(rec["comparison"]["changes"]), 2)
        self.assertEqual(len(read_json(out / "input_hashes.json")["ignored"]), 1)
        self.assertEqual(read_json(out / "evtx_traces.json"), [])
        index = read_json(out / "ai_review_index.json")
        self.assertEqual(index["burst_examples"][0]["count"], 6)
        for item in ["operator", "Review.exe", "DEMO-01", "192.0.2.8", "example.invalid"]:
            self.assertNotIn(item, json.dumps(index))
        self.cli(archive, out, status=2)

    def test_linux_tar(self):
        p = self.tmp / "auth_log.txt"
        p.write_text("Jan  2 03:03:03 demo sshd[1]: Accepted publickey for TEST from 192.0.2.2 port 5313\n"
                     "2026-01-02T02:06:05+08:00 demo sshd[2]: Failed password for TEST from 192.0.2.2 port 5543\n")
        a = self.tmp / "linux.tar.gz"
        with tarfile.open(a, "w:gz") as t:
            t.add(p, arcname="6_logs/auth_log.txt")
        out = self.tmp / "case"
        self.cli(a, out)
        ev = [json.loads(x) for x in (out / "history.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(ev), 2)
        self.assertEqual(ev[0]["timestamp"], "2026-01-01T18:06:05Z")
        self.assertIsNone(ev[1]["timestamp"])

    def test_evtx_fields(self):
        src = self.tmp / "Sysmon.evtx"
        src.touch()
        records = []
        for rid, eid in enumerate([1, 3, 5], 1):
            data = {"Event": {"System": {"Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": "host-A", "EventID": eid, "EventRecordID": rid,
                    "TimeCreated": {"#attributes": {"SystemTime": f"2026-01-01T00:00:0{rid}Z"}}},
                    "EventData": {"ProcessGuid": "abc", "Image": "Demo.exe", "ProcessId": 8}}}
            records.append({"data": json.dumps(data)})
        reader = types.SimpleNamespace(records_json=lambda: iter(records))
        with patch.dict(sys.modules, {"evtx": types.SimpleNamespace(PyEvtxParser=lambda _: reader)}):
            parse_evtx(self.tmp, self.tmp / "out")
        with (self.tmp / "out/evtx_events.csv").open(encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([r["record_id"] for r in rows], ["1", "2", "3"])
        self.assertEqual(rows[0]["process_guid"], "abc")
        self.assertEqual(rows[-1]["source_file"], "Sysmon.evtx")

    def test_time(self):
        self.assertEqual(normalize_time("2026/12/1 12:00:00"), ("2026-12-01T12:00:00", "local"))
        self.assertEqual(normalize_time("2026-12-01 12:00:00")[1], "local")
        self.assertEqual(normalize_time("")[0], None)

    def test_pairing(self):
        x = dict(event_id="4688", process="Demo", logon_id="0x102", pid="0x28", computer="A",
                 timestamp="2026-01-01T00:00:00Z")
        y = dict(x, event_id="4689", timestamp="2026-01-01T00:00:02Z", pid="40")
        for change in ({"computer": "B"}, {"logon_id": "0x103"}, {"process": "other"},
                       {"timestamp": "2026-01-01T00:00:01"}, {"timestamp": ""}, {}):
            rows = [x, dict(y, **change)]
            fake = types.SimpleNamespace(meta={"hostname": "A"}, txt_contents={},
                                         _csv=lambda name: rows if name == "history_events.csv" else [])
            self.assertEqual(len(correlate(collect_events(fake))["lifetimes"]), int(not change))

    def test_different_host_or_missing_table(self):
        old = self.tmp / "baseline.json"
        old.write_text('{"schema":"ir-baseline-v1","host":"A","tables":{"example":{"old":{}}}}')
        current = dict(schema="ir-baseline-v1", host="B", tables={})
        with self.assertRaises(ValueError):
            compare(current, old)
        current["host"] = "A"
        self.assertEqual(compare(current, old)["changes"], [])
        self.assertEqual(compare(current, old)["missing"], ["example"])

    def test_no_real_evtx(self):
        x = self.tmp / "input"
        x.mkdir()
        (x / "Security.evtx").write_bytes(b"synthetic placeholder")
        out = self.tmp / "out"
        self.cli(x, out)
        data = read_json(out / "report_summary.json")
        self.assertIn(data["coverage"]["dimensions"]["evtx"], ["partial", "error", "missing_dep"])


if __name__ == "__main__":
    unittest.main()

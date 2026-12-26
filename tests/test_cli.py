import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "samples" / "acl-snapshot.json"
POLICY = ROOT / "samples" / "policy.json"


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "audit.py"), *map(str, args)],
                          capture_output=True, text=True)


class CliTests(unittest.TestCase):
    def test_sample_creates_two_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "reports"
            process = run(SNAPSHOT, POLICY, "--output-dir", output)
            self.assertEqual(process.returncode, 2)  # One unreadable folder in sample.
            self.assertIn("Folders: 6 | Pass: 2 | Review: 3 | Error: 1", process.stdout)
            rows = list(csv.DictReader((output / "audit.csv").read_text().splitlines()))
            self.assertEqual(len(rows), 6)
            self.assertEqual({r["Code"] for r in rows},
                             {"", "MISSING_ALLOW", "EXCESS_ALLOW", "DENY_OVERLAP", "UNREADABLE"})
            html = (output / "audit.html").read_text()
            self.assertIn("Folder permissions audit", html)
            self.assertIn("does not prove", html)

            original = (output / "audit.html").read_bytes()
            again = run(SNAPSHOT, POLICY, "--output-dir", output)
            self.assertEqual(again.returncode, 2)
            self.assertIn("already exists", again.stderr)
            self.assertEqual((output / "audit.html").read_bytes(), original)

    def test_clean_and_review_exit_codes(self):
        s = json.loads(SNAPSHOT.read_text())
        p = json.loads(POLICY.read_text())
        with tempfile.TemporaryDirectory() as directory:
            snap = Path(directory) / "snapshot.json"
            pol = Path(directory) / "policy.json"
            for name, status in [("Public", 0), ("Shared", 1)]:
                with self.subTest(folder=name):
                    snap.write_text(json.dumps({"schema": 1, "folders": [
                        f for f in s["folders"] if f["name"] == name]}))
                    pol.write_text(json.dumps({"schema": 1, "folders": [
                        f for f in p["folders"] if f["name"] == name]}))
                    result = run(snap, pol)
                    self.assertEqual(result.returncode, status)

    def test_malformed_json_no_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "bad.json"
            snapshot.write_text("{invalid")
            output = Path(directory) / "reports"
            result = run(snapshot, POLICY, "--output-dir", output)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Audit could not complete", result.stderr)
            self.assertFalse(output.exists())

    def test_utf8_bom_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "bom.json"
            snapshot.write_text(SNAPSHOT.read_text(), encoding="utf-8-sig")
            result = run(snapshot, POLICY)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Folders: 6 | Pass: 2 | Review: 3 | Error: 1", result.stdout)


if __name__ == "__main__":
    unittest.main()

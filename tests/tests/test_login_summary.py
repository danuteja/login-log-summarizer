"""Tests for login_summary. Run with: python3 -m unittest discover -s tests -v"""

import json
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import login_summary  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "login_attempts.csv"


def write_temp_csv(text: str) -> Path:
    handle = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8")
    handle.write(text)
    handle.close()
    return Path(handle.name)


class LoadAttemptsTests(unittest.TestCase):
    def test_sample_file_loads(self):
        attempts, skipped = login_summary.load_attempts(SAMPLE)
        self.assertEqual(len(attempts), 40)
        self.assertEqual(skipped, [])
        self.assertTrue(attempts[0].when <= attempts[-1].when)

    def test_bad_rows_are_skipped_not_fatal(self):
        path = write_temp_csv(
            "timestamp,user,source_ip,result\n"
            "2026-03-01T09:00:00Z,alice,192.0.2.1,success\n"
            "not-a-time,alice,192.0.2.1,failure\n"
            "2026-03-01T09:05:00Z,bob,192.0.2.2,maybe\n"
            "2026-03-01T09:06:00Z,,192.0.2.2,failure\n"
        )
        attempts, skipped = login_summary.load_attempts(path)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(len(skipped), 3)

    def test_missing_column_raises(self):
        path = write_temp_csv("timestamp,user,result\n2026-03-01T09:00:00Z,alice,success\n")
        with self.assertRaises(ValueError):
            login_summary.load_attempts(path)


class SignalTests(unittest.TestCase):
    def setUp(self):
        self.attempts, _ = login_summary.load_attempts(SAMPLE)
        self.window = timedelta(minutes=15)

    def test_burst_detects_repeated_failures(self):
        bursts = login_summary.find_bursts(self.attempts, self.window, 5)
        self.assertEqual([b["user"] for b in bursts], ["alice"])
        self.assertEqual(bursts[0]["failures"], 6)

    def test_spread_out_failures_are_not_a_burst(self):
        bursts = login_summary.find_bursts(self.attempts, self.window, 5)
        self.assertNotIn("carol", [b["user"] for b in bursts])

    def test_success_after_burst_is_flagged(self):
        found = login_summary.find_success_after_burst(self.attempts, self.window, 5)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["user"], "alice")
        self.assertEqual(found[0]["source_ip"], "192.0.2.10")
        self.assertEqual(found[0]["failures_before"], 6)

    def test_ip_spray_detects_one_ip_many_accounts(self):
        spray = login_summary.find_ip_spray(self.attempts, 3)
        self.assertEqual([row["source_ip"] for row in spray], ["203.0.113.5"])
        self.assertEqual(spray[0]["users"], 4)

    def test_quiet_log_has_no_signals(self):
        path = write_temp_csv(
            "timestamp,user,source_ip,result\n"
            "2026-03-01T09:00:00Z,alice,192.0.2.1,failure\n"
            "2026-03-01T09:01:00Z,alice,192.0.2.1,success\n"
        )
        attempts, skipped = login_summary.load_attempts(path)
        report = login_summary.build_report(path, attempts, skipped, 15, 5, 3, 5)
        self.assertEqual(report["alert_count"], 0)


class ReportTests(unittest.TestCase):
    def test_json_report_is_stable_and_complete(self):
        attempts, skipped = login_summary.load_attempts(SAMPLE)
        report = login_summary.build_report(SAMPLE, attempts, skipped, 15, 5, 3, 5)
        encoded = json.dumps(report, sort_keys=True)
        self.assertIn('"alert_count": 3', encoded)
        self.assertEqual(report["totals"]["attempts"], 40)
        self.assertEqual(report["totals"]["failure"], 23)
        self.assertEqual(report["top_failing_users"][0]["failures"], 6)

    def test_text_report_mentions_every_signal(self):
        attempts, skipped = login_summary.load_attempts(SAMPLE)
        report = login_summary.build_report(SAMPLE, attempts, skipped, 15, 5, 3, 5)
        text = login_summary.format_report(report)
        self.assertIn("Repeated failures inside 15 minutes", text)
        self.assertIn("Successful login soon after repeated failures", text)
        self.assertIn("One IP failing against several accounts", text)
        self.assertIn("Signals found: 3", text)

    def test_fail_on_alert_sets_exit_code(self):
        self.assertEqual(login_summary.main([str(SAMPLE), "--fail-on-alert"]), 1)
        self.assertEqual(login_summary.main([str(SAMPLE)]), 0)

    def test_missing_file_exits_two(self):
        self.assertEqual(login_summary.main(["/nonexistent/log.csv"]), 2)


if __name__ == "__main__":
    unittest.main()

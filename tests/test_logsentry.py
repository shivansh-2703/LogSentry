import sys
from pathlib import Path
import unittest
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from logsentry import analyze_logs, load_csv, make_sample_logs

class LogSentryTests(unittest.TestCase):
    def test_demo_dataset_generates_expected_alert_types(self):
        result = analyze_logs(make_sample_logs())
        rules = set(result.alerts["rule"])
        self.assertIn("Repeated authentication failures", rules)
        self.assertIn("Sensitive-path probing", rules)
        self.assertIn("High request burst", rules)

    def test_csv_loader_rejects_missing_columns(self):
        from io import StringIO
        with self.assertRaises(ValueError):
            load_csv(StringIO("timestamp,ip\n2026-01-01,127.0.0.1\n"))

    def test_empty_events_return_no_alerts(self):
        empty = pd.DataFrame(columns=["timestamp", "ip", "method", "path", "status"])
        result = analyze_logs(empty)
        self.assertTrue(result.alerts.empty)

if __name__ == "__main__":
    unittest.main()

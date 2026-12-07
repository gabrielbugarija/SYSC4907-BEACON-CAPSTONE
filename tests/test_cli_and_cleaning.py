"""Unit tests for the JSON-lines worker, CSV CLI scorer, and numeric sanitization."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier

from beacon.__main__ import MAX_FIELDS, MAX_RECORD_BYTES
from src.inference.score_cicflowmeter import score_flows
from src.preparation.clean_cicids2017 import sanitize_numeric_series


def _write_dummy_bundle(directory: Path, threshold: float = 0.4) -> Path:
    """Create a tiny pickleable scikit-learn bundle for fast CLI tests."""
    clf = DummyClassifier(strategy="constant", constant=1)
    X = pd.DataFrame({"protocol": [6.0, 17.0], "total_fwd_packets": [1.0, 2.0]})
    y = np.array([0, 1])
    clf.fit(X, y)
    path = directory / "model.joblib"
    joblib.dump(
        {"model": clf, "features": ["protocol", "total_fwd_packets"], "threshold": threshold},
        path,
    )
    return path


class WorkerAndCliTests(unittest.TestCase):
    def test_json_lines_worker_protocol_and_error_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            model_path = _write_dummy_bundle(Path(directory), threshold=0.5)
            valid = json.dumps({"protocol": 17, "total_fwd_packets": 1})
            requests = "\n".join([
                json.dumps({"Protocol": 6, "Total Fwd Packet": 3}),
                '{"Protocol": NaN, "Total Fwd Packet": 3}',
                "[]",
                "{}",
                '{"protocol": 6, "protocol": 17, "total_fwd_packets": 1}',
                json.dumps({str(i): i for i in range(MAX_FIELDS + 1)}),
                valid.ljust(MAX_RECORD_BYTES - 2),  # Exactly at limit with CRLF below.
                valid.ljust(MAX_RECORD_BYTES * 3),
                valid,
                valid.ljust(MAX_RECORD_BYTES + 1),  # Oversized final record at EOF.
            ])

            proc = subprocess.run(
                [sys.executable, "-m", "beacon", str(model_path),
                 "--model-sha256", hashlib.sha256(model_path.read_bytes()).hexdigest()],
                input=requests.replace("\n", "\r\n").encode(),
                capture_output=True,
                check=True,
            )
            replies = [json.loads(line) for line in proc.stdout.splitlines()]
            self.assertEqual(len(replies), 10)
            self.assertEqual(replies[0], {"score": 1.0, "flagged": True})
            self.assertIn("Invalid JSON number", replies[1]["error"])
            self.assertIn("Expected a flow object", replies[2]["error"])
            self.assertIn("Missing features", replies[3]["error"])
            self.assertIn("Duplicate JSON key", replies[4]["error"])
            self.assertIn("Too many flow fields", replies[5]["error"])
            self.assertEqual(replies[6], replies[0])
            self.assertIn("byte limit", replies[7]["error"])
            self.assertEqual(replies[8], replies[0])
            self.assertEqual(replies[9], replies[7])

    def test_json_lines_worker_startup_failure_exits_nonzero(self):
        proc = subprocess.run(
            [sys.executable, "-m", "beacon", "nonexistent_bundle.joblib"],
            input="",
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")
        self.assertIn("Failed to load model", proc.stderr)

    def test_score_flows_preserves_metadata_and_validates_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            model_path = _write_dummy_bundle(root, threshold=0.5)
            csv_path = root / "flows.csv"
            pd.DataFrame({
                "Flow ID": ["f-1", "f-2"],
                "Src IP": ["10.0.0.1", "10.0.0.2"],
                "Protocol": [6, 17],
                "Total Fwd Packet": [10, 20],
            }).to_csv(csv_path, index=False)

            scored = score_flows(model_path, csv_path, model_sha256=hashlib.sha256(model_path.read_bytes()).hexdigest())
            self.assertEqual(
                list(scored.columns),
                ["Flow ID", "Src IP", "attack_score", "threshold", "flagged"],
            )
            self.assertEqual(scored["Flow ID"].tolist(), ["f-1", "f-2"])
            self.assertEqual(scored["flagged"].tolist(), [True, True])

            empty_csv = root / "empty.csv"
            empty_csv.write_text("Protocol,Total Fwd Packet\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Input CSV is empty"):
                score_flows(model_path, empty_csv)
            with self.assertRaises(FileNotFoundError):
                score_flows(root / "missing.joblib", csv_path)
            with self.assertRaises(FileNotFoundError):
                score_flows(model_path, root / "missing.csv")


class CleaningSanitizationTests(unittest.TestCase):
    def test_sanitize_numeric_series_masks_and_counts(self):
        counts = {
            name: Counter()
            for name in (
                "original_missing",
                "infinite_to_missing",
                "window_sentinel_to_missing",
                "negative_to_missing",
                "out_of_range_to_missing",
                "cleaned_missing",
            )
        }

        win = sanitize_numeric_series(
            pd.Series([1024, -1, -5, np.inf, np.nan]),
            "init_win_bytes_forward",
            counts,
            allow_window_sentinel=True,
        )
        self.assertEqual(win.iloc[0], 1024.0)
        self.assertTrue(win.iloc[1:].isna().all())
        self.assertEqual(counts["original_missing"]["init_win_bytes_forward"], 1)
        self.assertEqual(counts["window_sentinel_to_missing"]["init_win_bytes_forward"], 1)
        self.assertEqual(counts["negative_to_missing"]["init_win_bytes_forward"], 1)
        self.assertEqual(counts["infinite_to_missing"]["init_win_bytes_forward"], 1)
        self.assertEqual(counts["cleaned_missing"]["init_win_bytes_forward"], 4)

        proto = sanitize_numeric_series(
            pd.Series([6, 256, 1.5, -1]),
            "protocol",
            counts,
            max_integer=255,
        )
        self.assertEqual(proto.iloc[0], 6.0)
        self.assertTrue(proto.iloc[1:].isna().all())
        self.assertEqual(counts["out_of_range_to_missing"]["protocol"], 2)
        self.assertEqual(counts["negative_to_missing"]["protocol"], 1)
        self.assertEqual(counts["cleaned_missing"]["protocol"], 3)

"""Exercise both capture formats through the shared development trainer."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest

import pandas as pd

from beacon import Beacon
from src.preparation.clean_cicids2017 import digest
from src.training.development import run_development_training
from src.training.train_cicids2017 import write_json
from src.training.train_cicids2017_development import CONFIG as CIC2017
from src.training.train_cicids2018_development import CONFIG as CIC2018


class DevelopmentTrainingTests(unittest.TestCase):
    def test_exports_reloadable_model_and_held_out_rows_for_each_format(self):
        frame = pd.DataFrame({
            "source_row": range(1, 9),
            "protocol": [6, 17] * 4,
            "flow_duration": range(8),
            "label": [0, 1] * 4,
            "attack_type": ["benign", "bot"] * 4,
        })
        for original in (CIC2017, CIC2018):
            with self.subTest(format=original.file_format), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                data = root / "cleaned"
                splits = root / "split"
                data.mkdir()
                splits.mkdir()
                config = replace(original, data_dir=data, splits_dir=splits,
                                 default_output_dir=root / "results", default_models_dir=root / "models")
                if config.file_format == "csv":
                    capture = data / "capture.csv.gz"
                    frame.to_csv(capture, index=False)
                else:
                    capture = data / "capture.parquet"
                    frame.to_parquet(capture, index=False)
                write_json(data / "manifest.json", {
                    "status": "complete",
                    "files": [{"source_file": "capture", "output_file": capture.name,
                               "output_sha256": digest(capture), "output_rows": len(frame)}],
                })
                assignments = frame[["source_row"]].assign(source_file="capture", partition=[
                    "train", "train", "development_validation", "development_validation",
                    "train", "train", "purged", "purged",
                ])
                ledger = splits / "assignments.csv.gz"
                assignments.to_csv(ledger, index=False)
                write_json(splits / "manifest.json", {
                    "status": "complete", "source_manifest_sha256": digest(data / "manifest.json"),
                    "assignments_sha256": digest(ledger), "features": ["protocol", "flow_duration"],
                    "partition_counts": {"train": 4, "development_validation": 2},
                    "missing_validation_classes": [],
                })
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    run_development_training(config, "Development fixture", argv=[])
                results = config.default_output_dir
                run = json.loads((results / "run.json").read_text())
                self.assertEqual((run["status"], run["train_rows"], run["validation_rows"]), ("complete", 4, 2))
                recorded = pd.read_csv(results / "development_validation_predictions.csv.gz")
                self.assertEqual(recorded.source_row.tolist(), [3, 4])
                model_path = config.default_models_dir / "balanced_random_forest.joblib"
                detector = Beacon.load(model_path, model_sha256=digest(model_path))
                replay = detector.score_batch(frame.iloc[2:4])
                self.assertEqual(replay.flagged.tolist(), recorded.validation_selected_prediction.astype(bool).tolist())

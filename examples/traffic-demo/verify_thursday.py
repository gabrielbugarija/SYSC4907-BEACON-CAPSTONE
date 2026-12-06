"""Check packet-derived BEACON inputs and decisions against the published 2017 rows."""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from beacon import Beacon
from beacon.features import model_inputs


def verify(run):
    source = Path(__file__).resolve().parents[2] / "datasets/cicids2017_cleaned"
    csv_path = source / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv.gz"
    reference = pd.read_csv(csv_path, low_memory=False).set_index("source_row", verify_integrity=True)
    reference = reference[reference.attack_type.str.startswith("web_")]
    records = [json.loads(line) for line in (run / "flows.jsonl").read_text().splitlines()]
    report = pd.DataFrame(json.loads((run / "report.json").read_text())).set_index("row", verify_integrity=True)
    excluded = json.loads((run / "excluded.json").read_text())
    all_ids = sorted([*report.index, *(r["row"] for r in excluded)])
    assert all_ids == sorted(reference.index), "Incomplete or duplicate labels"
    assert [r["row"] for r in records] == list(report.index), "Flow/report order differs"
    reference = reference.loc[report.index]
    assert list(reference.attack_type) == list(report.family), "Ground truth mismatch"
    packet_frame = pd.DataFrame([r["flow"] for r in records], index=report.index)
    detector = Beacon.load()
    expected = model_inputs(reference, detector.features)
    actual = model_inputs(packet_frame, detector.features)
    pd.testing.assert_frame_equal(actual, expected, check_exact=True)
    predictions = detector.score_batch(reference)
    np.testing.assert_allclose(report.score, predictions.attack_score, rtol=0, atol=1e-12)
    np.testing.assert_array_equal(report.flagged, predictions.flagged)
    print(f"Verified {len(actual)} rows × {len(actual.columns)} model inputs, scores and flags.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))

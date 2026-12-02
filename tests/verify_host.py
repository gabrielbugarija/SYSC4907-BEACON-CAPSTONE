"""Run with the installed Python and an absolute path to the selective trial02 bundle."""

import csv
import io
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile

import beacon
from beacon import Beacon


FIXTURES = Path(__file__).resolve().parent / "fixtures" / "host"


def main(model_path: Path) -> None:
    model_path = model_path.resolve()
    if Path(beacon.__file__).resolve().is_relative_to(FIXTURES.parents[2]):
        raise RuntimeError("Run this check with BEACON installed outside the checkout")
    with (FIXTURES / "flow.csv").open(newline="") as stream:
        flow = next(csv.DictReader(stream))
    with (FIXTURES / "scored.csv").open(newline="") as stream:
        reference = next(csv.DictReader(stream))
    score = float(reference["attack_score"])
    flagged = reference["flagged"] == "True"

    detector = Beacon.load(model_path)
    result = detector.score(flow)
    assert type(result.score) is float and math.isclose(result.score, score, rel_tol=0, abs_tol=1e-12)
    assert result.flagged is flagged
    assert detector.threshold == float(reference["threshold"])
    del detector

    with tempfile.TemporaryDirectory() as directory:
        startup = subprocess.run(
            [sys.executable, "-m", "beacon", "missing.joblib"], cwd=directory,
            capture_output=True, text=True,
        )
        assert startup.returncode != 0 and startup.stdout == ""
        assert "Model bundle not found" in startup.stderr

        command = [sys.executable, "-m", "src.inference.score_cicflowmeter", str(model_path)]
        run = subprocess.run(command + [str(FIXTURES / "flow.csv")], cwd=directory,
                             capture_output=True, text=True, check=True)
        rows = list(csv.DictReader(io.StringIO(run.stdout)))
        assert len(rows) == 1 and list(rows[0]) == list(reference)
        assert math.isclose(float(rows[0]["attack_score"]), score, rel_tol=0, abs_tol=1e-12)
        assert rows[0]["flagged"] == reference["flagged"] and rows[0]["threshold"] == reference["threshold"]

        inputs = Path(directory) / "ordered.csv"
        output = Path(directory) / "output.csv"
        with inputs.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=["Timestamp", "Flow ID", *flow])
            writer.writeheader()
            writer.writerow({**flow, "Timestamp": "second", "Flow ID": "B"})
            writer.writerow({**flow, "Timestamp": "first", "Flow ID": "A"})
        subprocess.run(command + [str(inputs), "-o", str(output)], cwd=directory, check=True)
        with output.open(newline="") as stream:
            reader = csv.DictReader(stream)
            assert reader.fieldnames == ["Timestamp", "Flow ID", *reference]
            assert [(r["Timestamp"], r["Flow ID"]) for r in reader] == [("second", "B"), ("first", "A")]

        subprocess.run(
            ["node", str(Path(__file__).with_name("verify_worker.mjs").resolve()), sys.executable, str(model_path)],
            input=json.dumps({"flow": flow, "score": score, "flagged": flagged}),
            text=True, cwd=directory, check=True,
        )
    print("Installed Python, CSV, and Node worker match the saved baseline.")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

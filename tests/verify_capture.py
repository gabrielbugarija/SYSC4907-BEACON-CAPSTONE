"""Replay completed flow records through an installed BEACON Python host."""

import argparse
import csv
from importlib.metadata import distribution
from math import isclose
from pathlib import Path
from statistics import median, quantiles
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

import beacon
from beacon import Beacon


def verify_capture(model_path: Path, capture_path: Path) -> None:
    installed = distribution("beacon-flow-scorer").locate_file("beacon/__init__.py")
    if Path(beacon.__file__).resolve() != installed.resolve():
        raise RuntimeError("Run with the installed BEACON package and Python -I")

    # Finish the CSV process before loading the host's copy of the model.
    with TemporaryDirectory() as directory:
        output = Path(directory) / "scored.csv"
        subprocess.run(
            [sys.executable, "-I", "-m", "src.inference.score_cicflowmeter",
             str(model_path.resolve()), str(capture_path.resolve()), "-o", str(output)],
            cwd=directory, check=True,
        )
        with output.open(newline="", encoding="utf-8") as stream:
            reference = list(csv.DictReader(stream))

    start = perf_counter()
    detector = Beacon.load(model_path)
    load_seconds = perf_counter() - start
    durations = []
    seen_ids = set()
    flagged = 0
    with capture_path.open(newline="", encoding="utf-8") as stream:
        for flow, expected in zip(csv.DictReader(stream), reference, strict=True):
            flow_id = flow["Flow ID"]
            if not flow_id or flow_id in seen_ids or flow_id != expected["Flow ID"]:
                raise AssertionError(f"Missing, repeated, or out-of-order flow ID: {flow_id!r}")
            seen_ids.add(flow_id)
            start = perf_counter()
            result = detector.score(flow)
            durations.append(perf_counter() - start)
            if not isclose(result.score, float(expected["attack_score"]), rel_tol=0, abs_tol=1e-12):
                raise AssertionError(f"{flow_id}: host score {result.score}, CSV {expected['attack_score']}")
            if str(result.flagged) != expected["flagged"]:
                raise AssertionError(f"{flow_id}: host flag {result.flagged}, CSV {expected['flagged']}")
            flagged += result.flagged

    count = len(durations)
    if not 0 < flagged < count:
        raise AssertionError(f"Replay requires both decisions, got {flagged} flagged out of {count}")
    p95 = quantiles(durations, n=100, method="inclusive")[94]
    print(f"Matched {count} flows in order: {flagged} flagged, {count - flagged} unflagged.")
    print(f"Bundle load: {load_seconds:.2f} s")
    print(f"Single-flow score: median {median(durations)*1000:.2f} ms, p95 {p95*1000:.2f} ms")
    print(f"Sequential scoring rate: {count / sum(durations):.2f} flows/s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("capture", type=Path, help="Recorded CSV with unique Flow IDs")
    args = parser.parse_args()
    verify_capture(args.model, args.capture)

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


def score_csv(model_path: Path | None, capture_path: Path) -> list[dict[str, str]]:
    """Collect batch predictions before loading the host's copy of the model."""
    with TemporaryDirectory() as directory:
        output = Path(directory) / "scored.csv"
        model_args = [str(model_path.resolve())] if model_path is not None else []
        subprocess.run(
            [
                sys.executable, "-I", "-m", "beacon.csv",
                *model_args, str(capture_path.resolve()), "-o", str(output),
            ],
            cwd=directory,
            check=True,
        )
        with output.open(newline="", encoding="utf-8") as stream:
            return list(csv.DictReader(stream))


def verify_capture(model_path: Path | None, capture_path: Path) -> None:
    """Compare decisions in capture order and time each single-flow scoring call."""
    installed = distribution("beacon-flow-scorer").locate_file("beacon/__init__.py")
    if Path(beacon.__file__).resolve() != installed.resolve():
        raise RuntimeError("Run with the installed BEACON package and Python -I")

    reference = score_csv(model_path, capture_path)
    start = perf_counter()
    detector = Beacon.load(model_path)
    load_seconds = perf_counter() - start
    score_seconds = []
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
            score_seconds.append(perf_counter() - start)
            if not isclose(result.score, float(expected["attack_score"]), rel_tol=0, abs_tol=1e-12):
                raise AssertionError(f"{flow_id}: host score {result.score}, CSV {expected['attack_score']}")
            if str(result.flagged) != expected["flagged"]:
                raise AssertionError(f"{flow_id}: host flag {result.flagged}, CSV {expected['flagged']}")
            flagged += result.flagged

    count = len(score_seconds)
    if not 0 < flagged < count:
        raise AssertionError(f"Replay requires both decisions, got {flagged} flagged out of {count}")
    median_ms = median(score_seconds) * 1000
    p95_ms = quantiles(score_seconds, n=100, method="inclusive")[94] * 1000
    print(f"Matched {count} flows in order: {flagged} flagged, {count - flagged} unflagged.")
    print(f"Bundle load: {load_seconds:.2f} s")
    print(f"Single-flow score: median {median_ms:.2f} ms, p95 {p95_ms:.2f} ms")
    print(f"Sequential scoring rate: {count / sum(score_seconds):.2f} flows/s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", nargs="?", type=Path)
    parser.add_argument("capture", type=Path, help="Recorded CSV with unique Flow IDs")
    args = parser.parse_args()
    verify_capture(args.model, args.capture)

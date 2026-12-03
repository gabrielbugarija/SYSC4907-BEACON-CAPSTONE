"""Score one JSON flow per line until stdin closes."""

import argparse
from contextlib import redirect_stdout
from dataclasses import asdict
import json
import sys

from . import Beacon


def reject_constant(value: str) -> None:
    """Reject non-standard JSON numeric constants such as NaN and Infinity."""
    raise ValueError(f"Invalid JSON number: {value}")


def main() -> None:
    """Run a persistent stdin/stdout JSON-lines flow scoring worker."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model_path")
    args = parser.parse_args()
    try:
        with redirect_stdout(sys.stderr):
            detector = Beacon.load(args.model_path)
    except Exception as exc:
        parser.exit(1, f"Failed to load model: {exc}\n")

    for line in sys.stdin.buffer:
        try:
            flow = json.loads(line, parse_constant=reject_constant)
            with redirect_stdout(sys.stderr):
                result = detector.score(flow)
            response = json.dumps(asdict(result), allow_nan=False)
        except Exception as exc:
            response = json.dumps({"error": str(exc)})
        print(response, flush=True)


if __name__ == "__main__":
    main()

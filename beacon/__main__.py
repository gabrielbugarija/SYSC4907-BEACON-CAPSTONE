"""Score one JSON flow per line until stdin closes."""

import argparse
from contextlib import redirect_stdout
from dataclasses import asdict
import json
import sys

from . import Beacon


MAX_RECORD_BYTES = 64 * 1024  # Includes the line ending, if present.
MAX_FIELDS = 256


def flow_object(pairs: list[tuple]) -> dict:
    if len(pairs) > MAX_FIELDS:
        raise ValueError("Too many flow fields")
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return fields


def reject_constant(value: str) -> None:
    """Reject non-standard JSON numeric constants such as NaN and Infinity."""
    raise ValueError(f"Invalid JSON number: {value}")


def main() -> None:
    """Run a persistent stdin/stdout JSON-lines flow scoring worker."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model_path", nargs="?", help="Optional trusted model override")
    digests = parser.add_mutually_exclusive_group()
    digests.add_argument("--model-sha256", help="Trusted digest for a standalone model override")
    digests.add_argument("--policy-sha256", help="Trusted digest for an override's decision policy")
    args = parser.parse_args()
    try:
        with redirect_stdout(sys.stderr):
            detector = Beacon.load(args.model_path, model_sha256=args.model_sha256, policy_sha256=args.policy_sha256)
    except Exception as exc:
        parser.exit(1, f"Failed to load model: {exc}\n")

    stream = sys.stdin.buffer
    while line := stream.readline(MAX_RECORD_BYTES + 1):
        if len(line) > MAX_RECORD_BYTES:
            print(json.dumps({"error": "Flow record exceeds byte limit"}), flush=True)
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_RECORD_BYTES)
            continue
        try:
            flow = json.loads(line, parse_constant=reject_constant, object_pairs_hook=flow_object)
            with redirect_stdout(sys.stderr):
                result = detector.score(flow)
            response = json.dumps(asdict(result), allow_nan=False)
        except Exception as exc:
            response = json.dumps({"error": str(exc)})
        print(response, flush=True)


if __name__ == "__main__":
    main()

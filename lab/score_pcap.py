"""Score a lab capture with BEACON and match each flow to the app's request log.

Run from the repo folder with the .venv Python (release wheel and Scapy installed):

    .venv\\Scripts\\python lab\\score_pcap.py lab\\captures\\smoke.pcap lab\\captures\\smoke_requests.jsonl

Steps:
    1. Gabriel's extractor (examples/traffic-demo/packet_stream.py) turns the
       pcap into completed TCP flows with the 77 BEACON features. This is the
       same extractor the Node monitor uses.
    2. The installed BEACON release model scores each flow.
    3. Each flow is matched to the NetShop request it carried, by source IP,
       source port and time. Flows with no request (scans, unfinished
       connections) are left unmatched.

Writes <pcap name>_scored.csv next to the pcap and prints a summary.
"""

import argparse
import csv
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import beacon

REPO = Path(__file__).resolve().parent.parent
EXTRACTOR = REPO / "examples" / "traffic-demo" / "packet_stream.py"

# A request is logged when the app finishes it, a little before the client
# closes the connection, so allow some slack around the flow's time span.
SLACK_US = 2_000_000

COLUMNS = [
    "source", "sourcePort", "destination", "destinationPort", "start_utc", "end_utc",
    "packets", "termination", "reason", "score", "flagged", "scanScore",
    "request_method", "request_path", "request_query", "request_status",
]


def extract_flows(pcap: Path) -> list[dict]:
    """Run Gabriel's extractor on the pcap; return its JSON records."""
    with pcap.open("rb") as stream:
        done = subprocess.run(
            [sys.executable, "-u", str(EXTRACTOR)],
            stdin=stream, capture_output=True, text=True, cwd=EXTRACTOR.parent,
        )
    if done.returncode != 0:
        sys.exit(f"Extractor failed:\n{done.stderr[-2000:]}")
    return [json.loads(line) for line in done.stdout.splitlines() if line.strip()]


def load_requests(log: Path | None) -> list[dict]:
    """Read the app's requests.jsonl, adding a microsecond UTC timestamp."""
    if log is None:
        return []
    requests = []
    for line in log.read_text(encoding="utf-8").splitlines():
        if line.strip():
            entry = json.loads(line)
            entry["ts_us"] = int(datetime.fromisoformat(entry["ts"]).timestamp() * 1_000_000)
            requests.append(entry)
    return requests


def match(record: dict, requests: list[dict], used: set[int]) -> dict | None:
    """Find the unused request with the same source IP and port closest in time."""
    best, best_gap = None, None
    for index, entry in enumerate(requests):
        if index in used:
            continue
        if entry["src_ip"] != record["source"] or entry["src_port"] != record["sourcePort"]:
            continue
        if entry["ts_us"] < record["startUs"]:
            gap = record["startUs"] - entry["ts_us"]
        elif entry["ts_us"] > record["endUs"]:
            gap = entry["ts_us"] - record["endUs"]
        else:
            gap = 0
        if gap <= SLACK_US and (best_gap is None or gap < best_gap):
            best, best_gap = index, gap
    if best is None:
        return None
    used.add(best)
    return requests[best]


def utc(us: int) -> str:
    return datetime.fromtimestamp(us / 1_000_000, timezone.utc).isoformat(timespec="milliseconds")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("pcap", type=Path)
    parser.add_argument("requests", type=Path, nargs="?", help="the app's requests.jsonl")
    args = parser.parse_args()

    records = extract_flows(args.pcap)
    requests = load_requests(args.requests)
    used: set[int] = set()
    rows = []
    for record in records:
        row = {key: record.get(key) for key in
               ("source", "sourcePort", "destination", "destinationPort",
                "packets", "termination", "reason", "scanScore")}
        row["start_utc"], row["end_utc"] = utc(record["startUs"]), utc(record["endUs"])
        if "flow" in record:
            result = beacon.score(record["flow"])
            row["score"], row["flagged"] = round(result.score, 6), result.flagged
        request = match(record, requests, used)
        if request:
            row["request_method"] = request["method"]
            row["request_path"] = request["path"]
            row["request_query"] = request.get("query", "")
            row["request_status"] = request["status"]
        rows.append(row)

    output = args.pcap.with_name(args.pcap.stem + "_scored.csv")
    with output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    scored = [row for row in rows if row.get("score") is not None]
    flagged = [row for row in scored if row["flagged"]]
    matched = [row for row in rows if row.get("request_path")]
    print(f"Connections found:        {len(rows)}")
    print(f"  scored by BEACON:       {len(scored)}")
    print(f"  not scored (see reason): {len(rows) - len(scored)}")
    print(f"  flagged as attack:      {len(flagged)}")
    if args.requests:
        print(f"Matched to a request:     {len(matched)} of {len(rows)} connections")
        print(f"Requests in log left over: {len(requests) - len(used)}")
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()

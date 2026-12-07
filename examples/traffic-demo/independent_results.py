"""Join passive monitor decisions to independent labels and account for coverage."""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from independent_iot23 import SOURCES


def endpoints(row):
    return tuple(sorted(((row["source"], row["sourcePort"]),
                         (row["destination"], row["destinationPort"]))))


def zeek_families(directory, selected):
    families = defaultdict(set)
    with (directory / "labels.log").open(encoding="utf-8") as stream:
        for line in stream:
            if line.startswith("#"):
                continue
            fields = line.split()
            if fields[6] != "tcp":
                continue
            key = tuple(sorted(((fields[2], int(fields[3])), (fields[4], int(fields[5])))))
            if key in selected:
                label, detail = fields[-2:]
                family = "benign" if label.lower() == "benign" else {
                    "PartOfAHorizontalPortScan": "scan", "C&C": "bot C&C",
                }.get(detail, detail)
                families[key].add(family)
    return families


def evaluate(directory, ddos):
    samples = json.loads((directory / "sample.json").read_text())
    wanted = {endpoints(s) for s in samples}
    families = ({k:{"SYN flood capture"} for k in wanted} if ddos else
                zeek_families(directory, wanted))
    seen = set()
    rows = []
    for line in (directory / "events.jsonl").read_text(encoding="utf-8-sig").splitlines():
        event = json.loads(line)
        key = endpoints(event)
        if key not in wanted:
            raise ValueError("Decision outside selected tuples")
        seen.add(key)
        labels = families[key]
        family = next(iter(labels)) if len(labels) == 1 else "ambiguous"
        rows.append(dict(capture=directory.name, family=family, **event,
                         decision="unscored" if "reason" in event else
                         "flagged" if event["flagged"] else "unflagged"))
    for src, dst in sorted(wanted - seen):
        labels = families[(src, dst)]
        rows.append(dict(capture=directory.name, family=next(iter(labels)) if len(labels)==1 else "ambiguous",
                         source=src[0], sourcePort=src[1], destination=dst[0], destinationPort=dst[1],
                         decision="unscored", reason="no monitor event for selected tuple"))
    return rows


def main(root):
    rows = []
    for capture in SOURCES:
        rows.extend(evaluate(root / "independent-iot23" / capture, False))
    rows.extend(evaluate(root / "ddos2019", True))
    report = root / "independent-decisions.csv"
    with report.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
        writer.writeheader()
        writer.writerows(rows)
    for key, count in sorted(Counter((r["family"], r["decision"]) for r in rows).items()):
        print(*key, count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path)
    main(parser.parse_args().runs)

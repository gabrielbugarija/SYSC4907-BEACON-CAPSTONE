"""Select eight labeled CIC-IDS2017 validation flows per available attack family."""
import csv
import gzip
import json
from pathlib import Path

import pandas as pd


datasets = Path(__file__).resolve().parents[2] / "datasets"
columns = ["source_file", "source_row", "attack_type", "partition"]
with pd.read_csv(datasets / "cicids2017_development/assignments.csv.gz",
                 usecols=columns, chunksize=100_000) as chunks:
    eligible = pd.concat(chunk[(chunk.partition == "development_validation") &
                               (chunk.attack_type != "benign")] for chunk in chunks)
sample = eligible.groupby("attack_type").sample(n=8, random_state=42)
for filename, group in sample.groupby("source_file"):
    targets = dict(zip(group.source_row, group.attack_type))
    with gzip.open(datasets / "cicids2017_cleaned" / (filename + ".gz"), "rt") as stream:
        reader = csv.reader(stream)
        header = next(reader)
        row_index = header.index("source_row")
        # The cleaned schema stores the measured features contiguously.
        start, end = header.index("protocol"), header.index("idle_min") + 1
        feature_indices = [i for i in range(start, end) if header[i] != "timestamp"]
        for row in reader:
            source_row = int(row[row_index])
            if source_row not in targets:
                continue
            family = targets.pop(source_row)
            if row[header.index("attack_type")] != family:
                raise ValueError(f"Label mismatch in {filename} row {source_row}")
            print(json.dumps(dict(family=family, source=filename, row=source_row,
                                  flow={header[i]: row[i] for i in feature_indices})))
            if not targets:
                break
    if targets:
        raise ValueError(f"Missing source rows in {filename}: {targets}")

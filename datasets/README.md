# CIC-IDS2017 local data

## Included training data

A normal clone or pull includes the eight compressed captures and their manifest
in `cicids2017_cleaned/`, plus `cicids2017_development/assignments.csv.gz` and
the split metadata. These are all the datasets needed for development training;
pandas reads the compressed files directly. No Git LFS setup is required.

After installing `requirements.txt`, run `python -B -m src.main --retrain` from
the repository root. It reuses the prepared data and creates a new local model
and results directory. The source paths recorded in the manifests describe the
original preparation machine; training resolves inputs relative to this repository.
Keep the cleaned manifest byte-for-byte intact because the split verifies its hash.

## Original downloads

The downloaded `MachineLearningCVE/` and `TrafficLabelling/` directories contain
two exports of the same eight capture files. Do not concatenate the two exports
as independent observations. The cleaner uses **TrafficLabelling** because it
retains endpoint and timestamp metadata. Original downloads are not modified.

These files have the original CIC-IDS2017 export structure. The cleanup below
does not implement the corrected research release or repair attack ground truth.

- Publisher: https://www.unb.ca/cic/datasets/ids-2017.html
- Research on labeling/extraction corrections:
  https://intrusion-detection.distrinet-research.be/CNS2022/index.html

## Reproduce cleanup

From the repository root:

```powershell
python -B -m src.clean_cicids2017
```

Output is `datasets/cicids2017_cleaned/`: eight UTF-8 `.csv.gz` files and a
`manifest.json` with source/output SHA-256 hashes, class counts, schema, and
per-column changes. Pandas reads gzip CSVs directly. The command refuses to
overwrite an existing output directory; use `--output <fresh-directory>` to
repeat it. A run is complete only when its manifest reports `status: complete`.

Raw exports use 79 and 85 columns respectively. The initial audit found
2,830,743 labeled flows: 2,273,097 benign and 557,646 attack flows. The
TrafficLabelling web-attacks CSV additionally contains 288,602 entirely empty
comma-separated records. These are discarded, not assigned benign labels.

## Cleaning policy

1. Read TrafficLabelling as Windows-1252 to preserve its web-attack label dash.
2. Remove entirely empty records. Reject nonempty records with missing or
   unrecognized labels, unexpected schemas, or nonnumeric feature text.
3. Strip header whitespace and convert column names to snake_case.
4. Check the repeated `Fwd Header Length` values match, then drop the second copy.
5. Convert infinite and negative numeric measurements to missing values.
   Treat `-1` in the two initial-window fields as an unavailable-value sentinel,
   recorded separately from invalid negative measurements. Invalid ports and
   protocol numbers also become missing.
6. Preserve the original label in `original_label`; add a documented canonical
   `attack_type` and binary `label` (0 benign, 1 attack). `Bot` stays `bot`; it is
   not relabeled as confirmed C2.
7. Preserve flow IDs, addresses and timestamp text. Add source filename,
   one-based source data-record number (excluding the header), and capture day.

No imputation, scaling, class balancing, splitting, or model training occurs.
No event deduplication occurs: repeated flows can reflect real repeated traffic.
Duplicate checks and grouping are still needed before train/validation/test
partitioning. Some original labels are scarce: 36 infiltration, 21 web SQL
injection and 11 Heartbleed flows. Cleanup does not enlarge those classes.

## Model input contract

Use `candidate_feature_columns` from the manifest as an explicit allowlist.
Never pass the entire cleaned table to the current generic training script:
it retains ground truth and source metadata for auditing, and that script does
not exclude every new metadata field. `protocol` is a categorical predictor.
Source ports, IPs, flow IDs, timestamps, source filenames, record numbers,
capture days and all label columns are excluded from the candidate predictors.

```python
import json
from pathlib import Path
import pandas as pd

root = Path('datasets/cicids2017_cleaned')
manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
assert manifest['status'] == 'complete'
for chunk in pd.read_csv(root / manifest['files'][0]['output_file'], chunksize=100_000):
    X = chunk[manifest['candidate_feature_columns']]
    y = chunk['label']
    # Split/group first; fit imputation and encoders on training only.
```

Candidate features describe completed flows, not instantaneous connection-start
observations. Timestamps remain verbatim: timezone and mixed timestamp precision
have not been resolved. A simple random row split does not establish performance
on new hosts, captures or attack scenarios. Agree on the split and compatible
feature definitions with the CSE-CIC-IDS2018 integration before fitting.

Raw downloads are ignored by Git. The prepared captures and frozen development
assignments are tracked so collaborators can train directly after pulling main.

## Class-weighted forest experiment

`python -B -m src.train_cicids2017` fits the separate CIC-IDS2017 model using
Monday-Wednesday, selects an alert threshold on Thursday, and evaluates Friday.
See [the experiment protocol and outputs](../results/cicids2017/README.md) for
the exact-match exclusion policy and limitations of this capture-day split.

# CIC flow datasets

## CIC-IDS2017

### Included training data

A normal clone or pull includes the eight compressed captures and their manifest
in `cicids2017_cleaned/`, plus `cicids2017_development/assignments.csv.gz` and
the split metadata. These are all the inputs needed for CIC-IDS2017 development training;
pandas reads the compressed files directly. No Git LFS setup is required.

After installing `requirements.txt`, run `python -B -m src.main --retrain` from
the repository root. It reuses the prepared data and creates a new local model
and results directory. The source paths recorded in the manifests describe the
original preparation machine; training resolves inputs relative to this repository.
Keep the cleaned manifest byte-for-byte intact because the split verifies its hash.

### Original downloads

The downloaded `MachineLearningCVE/` and `TrafficLabelling/` directories contain
two exports of the same eight capture files. Do not concatenate the two exports
as independent observations. The cleaner uses **TrafficLabelling** because it
retains endpoint and timestamp metadata. Original downloads are not modified.

These files have the original CIC-IDS2017 export structure. The cleanup below
does not implement the corrected research release or repair attack ground truth.

- Publisher: https://www.unb.ca/cic/datasets/ids-2017.html
- Research on labeling/extraction corrections:
  https://intrusion-detection.distrinet-research.be/CNS2022/index.html

### Reproduce cleanup

From the repository root:

```powershell
python -B -m src.preparation.clean_cicids2017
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

### Cleaning policy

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

### Model input contract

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

### Class-weighted forest experiment

`python -B -m src.training.train_cicids2017` fits the separate CIC-IDS2017 model using
Monday-Wednesday, selects an alert threshold on Thursday, and evaluates Friday.
See [the experiment protocol and outputs](../results/cicids2017/README.md) for
the exact-match exclusion policy and limitations of this capture-day split.

## CSE-CIC-IDS2018

### Original downloads

Place the ten original parquet files, unrenamed, in `datasets/CSE-CIC-IDS2018/`.
That directory is ignored by Git. These are the pre-processed parquet
redistribution of CSE-CIC-IDS2018 (for example
`Botnet-Friday-02-03-2018_TrafficForML_CICFlowMeter.parquet`), not the
original CSV release. Upstream, the redistributor already removed flow IDs,
IP addresses, ports, timestamps, infinite/missing values and exact duplicate
rows. Class counts therefore do not match the publisher's paper.

- Publisher: https://www.unb.ca/cic/datasets/ids-2018.html

### Reproduce cleanup

```powershell
python -B -m src.preparation.clean_cicids2018
```

Output is `datasets/cicids2018_cleaned/`: ten zstd-compressed `.parquet` files
(`pd.read_parquet` reads them; `pyarrow` is in `requirements.txt`) and a
`manifest.json` with the same structure as the CIC-IDS2017 manifest. Parquet is
used here because gzip CSV would push the largest captures past GitHub's
100 MiB file limit; the cleaner refuses to write any file over 95 MiB. As with
2017, the command refuses to overwrite an existing output directory.

Unlike 2017, **the cleaned 2018 data and its development split are not tracked
by Git** because they are too large. Rebuild both locally with
`python -B -m src.main --dataset cicids2018 --retrain`.

The cleaned data contains 6,659,532 labeled flows: 5,329,008 benign and
1,330,524 attack flows across 14 attack types.

### Cleaning policy

The CIC-IDS2017 policy applies wherever this export still has something to clean:

1. Reject unknown labels and schema changes between files. Column names are
   identical across all ten files; only numeric storage types differ.
2. Convert infinite and negative measurements to missing. `-1` in the two
   initial-window fields is counted separately as an unavailable-value sentinel.
   A few dozen negative timing values occur in the 14-02 and 22-02 captures.
3. Rename columns to the **CIC-IDS2017 cleaned names** (`Tot Fwd Pkts`-style
   names become `total_fwd_packets`, `Init Fwd Win Bytes` becomes
   `init_win_bytes_forward`, and so on). The full mapping is in the manifest's
   `column_mapping`.
4. Preserve the original label in `original_label`; add a canonical
   `attack_type` (spelled the same as 2017 where the attack matches, e.g.
   `dos_hulk`, `bot`) and binary `label`.
5. Add `source_file`, one-based `source_row` and `capture_day` (ISO date,
   because several captures share a weekday).

Rows with identical features but different labels are counted per file
(`conflicting_label_rows`), not removed. There are 33,908 such rows, almost all
in the two infiltration captures. Treat infiltration results with caution.

### Compatibility with CIC-IDS2017

All 77 candidate features have the same names as the CIC-IDS2017 features. The
only 2017 feature absent here is `destination_port`, which the redistributor
removed (see `cicids2017_compatibility` in the manifest). The datasets were
extracted with different CICFlowMeter versions, so equal names do not prove
identical definitions. Check distributions before training on one and testing
on the other.

### Development split and experiments

```powershell
python -B -m src.main --dataset cicids2018 --retrain           # development split + model
python -B -m src.training.train_cicids2018 --output results/cicids2018_repeat --model-output models/cicids2018_repeat
```

See [the development split](cicids2018_development/README.md),
[development results](../results/cicids2018_development/README.md) and
[capture-day results](../results/cicids2018/README.md).

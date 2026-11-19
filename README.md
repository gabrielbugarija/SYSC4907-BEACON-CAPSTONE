## Run the current model workflow

### Verify the CIC-IDS2017 model testing inputs

Place the saved development model at
`models/cicids2017_development/balanced_random_forest.joblib`. The artifact is
local. Its expected SHA-256 is recorded in `results/cicids2017_development/run.json`.
From the repository root, run:

```powershell
python -m pip install -r requirements.txt pytest
python -m pytest tests/model/
```

This read-only check verifies the bundle before loading it, checks the feature
order and threshold, and streams the development-validation rows selected by
the frozen assignment ledger. It verifies the source captures and checks the
row count against the split manifest. This partition was used for threshold selection.

Model checks and feature ordering live in `tests/model/model_inputs.py`.
Each dataset reader yields a pair of tables per batch: model features and
metadata (including the ground-truth label). The 2017 reader owns its frozen
split checks. To add CIC-IDS2018, give it a reader that maps its column names,
units and missing-value conventions to the model's schema, then passes the
feature table to `model_features`. Use that capture's own provenance and rows.

### Train after pulling main

The prepared CIC-IDS2017 captures and frozen split assignments are included in
Git (about 400 MiB compressed). A normal clone or pull downloads them; Git LFS
and the original raw CSV downloads are not required for training.

```powershell
git switch main
git pull --ff-only origin main
python -m pip install -r requirements.txt
python -B -m src.main --retrain
```

Use `--retrain` on a fresh checkout: saved experiment results are versioned,
but fitted models are local. This trains a new model using the included data
and saves it and its evaluation in new timestamped directories.

### Reuse a local model run

From the repository root:

```powershell
python -B -m src.main
```

This runs CIC-IDS2017 cleaning, development split preparation, and training with
development evaluation. Completed preparation stages are reused. If the default
model run is already complete, it displays saved metrics and paths instead of
training again. This command does not classify new traffic.

To train again while keeping earlier models and results:

```powershell
python -B -m src.main --retrain
```

New runs go into timestamped directories under `models/` and `results/`.
The eight original CSVs in `datasets/TrafficLabelling/` are needed only to
rebuild the cleaned data; see the [data preparation guide](datasets/README.md). Incomplete preparation
directories are not overwritten. These are development estimates, not independent
test results. `cybersecurity.csv` is not used by this entry point.

## Legacy baseline preparation
Goal: Take existing cybersecurity datasets and preprocess them for the random
forest model to digest.


## Run
# STEP-BY-STEP PLAN
1. [x] Load the JSON files
   - data/raw/ contains the raw json datasets (csic_database.csv, cybersecurity.csv)
2. [x] Select useful/relevant fields
3. [x] Encode categorical columns
   - label encoding: "label" == 0 -> benign, "label" == 1 -> malicious
4. [x] Handle missing values
5. [x] Create a target label (malicious vs benign)
6. [x] Split into train/test sets
7. [x] Place processed datasets inside the data/processed/ directory for random forest model consumption

# PROBLEMS TO FIX (IF ANY)

## CIC-IDS2017 integration

The CIC-IDS2017 experiment uses a separate class-weighted Random Forest and
preserves the existing event-level models. Place the original labeled flow CSVs
in `datasets/TrafficLabelling/`, then run from the repository root:

```powershell
python -B -m src.clean_cicids2017
python -B -m src.train_cicids2017
```

Both commands require fresh output directories. See the
[data preparation guide](datasets/README.md) and
[evaluation protocol and results](results/cicids2017/README.md) for input
contracts, capture-day splits and known dataset limitations.

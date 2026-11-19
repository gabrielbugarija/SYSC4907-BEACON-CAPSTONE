## Run the current model workflow

### Reproduce the saved CIC-IDS2017 model run

This branch includes the exact fitted model, eight prepared captures and their
frozen validation assignments in Git. Use 64-bit CPython 3.13 (tested on
Windows with 3.13.1). From PowerShell:

```powershell
git clone --branch 11-develop-model-testing-workflow https://github.com/gabrielbugarija/SYSC4907-BEACON-CAPSTONE.git
cd SYSC4907-BEACON-CAPSTONE
py -3.13 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-model-testing.txt
.\.venv\Scripts\python -m pytest tests/model/
.\.venv\Scripts\python -m tests.model.evaluate
.\.venv\Scripts\python -m tests.model.benchmark
```

On macOS/Linux use `python3.13 -m venv .venv` and `.venv/bin/python`.
Each command verifies the bundle's SHA-256 against
`results/cicids2017_development/run.json` before loading it. The tests check the feature
order and threshold, and stream the development-validation rows selected by
the frozen assignment ledger. The reader verifies the source captures and checks the
row count against the split manifest. This partition was used for threshold selection.

To run just the prediction check, use `python -m pytest tests/model/test_model_predictions.py`.
It scores three saved validation flows twice and compares their scores and flags
with the original run, including a flow exactly at the saved threshold.

To rerun the evaluation from the repository root on Windows:

```powershell
.\.venv\Scripts\python.exe -m tests.model.evaluate
```

The saved model scores every CIC-IDS2017 development-validation flow and flags
scores at or above `0.025`. When scoring finishes, the terminal prints four lines:

```text
Flows scored: 284,506
Attack flows caught: 33,188 of 33,193 (99.98%)
Attack flows missed: 5
False alarms: 2,077 of 251,313 benign flows (0.83%)
```

The catch rate is the share of labeled attack flows flagged. The false-alarm
rate is the share of labeled benign flows flagged. Each run saves the
[full evaluation report](results/model_testing/cicids2017_validation.json),
including recall by attack type and the source file, row, and score for each miss.

For the execution benchmark, run `python -m tests.model.benchmark` in a fresh
process using the model-testing environment. The JSON report at
`results/model_testing/cicids2017_benchmark.json` records verified bundle load
time, warmed single-flow and batch scoring times, throughput, and process memory.
Load timing starts after the benchmark module imports. The process peak includes
reading the sample flows. Results depend on the machine and filesystem cache.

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

Use `--retrain` when creating a new experiment. It fits a new model using the
included data and saves it and its evaluation in new timestamped directories.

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

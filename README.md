## Score flows from a host

Install BEACON from the checkout with `python -m pip install .` using Python
3.11 or newer. Supply a trusted joblib bundle and use the scikit-learn version
that trained it (1.9.1 for the selective trial02 bundle).

### Python

Load the model once and reuse it for each completed flow. Pass a dictionary
keyed by model feature names or CICFlowMeter headers.

```python
import csv
from beacon import Beacon

detector = Beacon.load("results/selective_2018_trial02/candidate.joblib")
with open("flows.csv", newline="") as stream:
    for flow in csv.DictReader(stream):
        result = detector.score(flow)
        print(result.score, result.flagged)
```

BEACON flags a flow when `score >= threshold`. An embedded threshold takes
precedence. Otherwise, an adjacent `decision_policy.json` must match the model's
SHA-256 and decision rule. An augmentation candidate requires one of these
threshold sources. Legacy bundles with neither use `0.5`.

### Node.js

Start one Python worker and send one JSON object per line. Save this example
as `host.mjs` and run `node host.mjs MODEL_PATH FLOW.json` with the installed
Python on PATH. The example sends one flow and closes stdin to end the worker.

```js
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createInterface } from "node:readline";

const [model, file] = process.argv.slice(2);
const flow = JSON.parse(await readFile(file, "utf8"));
const worker = spawn("python", ["-m", "beacon", model], {
  stdio: ["pipe", "pipe", "inherit"],
});
const closed = once(worker, "close");
const replies = createInterface({ input: worker.stdout });
worker.stdin.end(JSON.stringify(flow) + "\n");
for await (const line of replies) console.log(JSON.parse(line));
const [code] = await closed;
process.exitCode = code ?? 1;
```

For a persistent session, use `worker.stdin.write(JSON.stringify(flow) + "\n")`
for each request and call `worker.stdin.end()` after the last one. Each line
gets a flushed response in order, either `{"score":0.49,"flagged":true}` or
an object with an `error` string. Diagnostics go to stderr. A startup failure
exits nonzero.

### Score a CSV

```powershell
python -m src.inference.score_cicflowmeter MODEL_PATH flows.csv -o scored.csv
```

Omit `-o` to print the scored rows to stdout.

### Verify the installed package

Run these commands from outside the checkout using the Python environment where
you installed BEACON. Keep the trial02 decision policy beside the bundle.
The first check also requires Node.js on PATH.

```powershell
$repo = 'C:\path\to\SYSC4907-BEACON-CAPSTONE'
$model = "$repo/results/selective_2018_trial02/candidate.joblib"
python -I "$repo/tests/verify_host.py" $model
python -I "$repo/tests/verify_capture.py" $model "$repo/tests/fixtures/host/recorded_flows.csv"
```

`verify_host.py` compares Python, CSV, and Node.js results with a prediction
saved from the original CSV command. `verify_capture.py` scores 61 recorded
flows individually and compares them, in order, with a single CSV batch. Both
checks require scores within `1e-12` absolute tolerance and exact flag matches.
See the [fixture notes](tests/fixtures/host/README.md) for the source records.

The replay reports model load time, median and 95th-percentile time per call
to `score`, and flows scored per second by one worker. CSV I/O is excluded.
To measure incoming traffic, count completed flows on the host over a known interval.

## Run the current model workflow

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

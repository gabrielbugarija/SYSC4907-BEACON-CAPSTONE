## Score flows from a host

Run `python -m pip install .` in the checkout using Python 3.11 or newer.
Supply a trusted joblib bundle separately and use the scikit-learn version
that trained it (the selective trial02 fixture uses 1.9.1). A flow is an object
whose keys are the model's feature names or their CICFlowMeter headers.
The host supplies completed records and decides how to act on each result.

```python
import csv
from beacon import Beacon

detector = Beacon.load("models/candidate.joblib")
with open("flows.csv", newline="") as stream:
    for flow in csv.DictReader(stream):
        result = detector.score(flow)
        print(result.score, result.flagged)
```

Python hosts can reuse the detector until their process exits. Other hosts can
launch one worker and exchange newline-delimited JSON. This Node.js example
reads a single flow from a JSON file, scores it, then closes stdin to shut down
the worker. Run it as `node host.mjs MODEL_PATH FLOW.json` with the installed
Python on PATH.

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

BEACON flags a flow when `score >= threshold`. An embedded threshold takes
precedence. Otherwise, an adjacent `decision_policy.json` must match the model's
SHA-256 and decision rule. An augmentation candidate requires one of these
threshold sources. Legacy bundles with neither use `0.5`.

The CSV command remains available as
`python -m src.inference.score_cicflowmeter MODEL_PATH flows.csv -o scored.csv`.
To reproduce the installed-interface checks, run
`python /path/to/checkout/tests/verify_host.py /path/to/selective_2018_trial02/candidate.joblib`
from outside the checkout with Node.js on PATH.

### Replay a recorded capture from a Python host

After installing BEACON, run this from a separate project using the same Python
environment. The command uses the trial02 bundle and its adjacent decision policy.

```powershell
$repo = 'C:\path\to\SYSC4907-BEACON-CAPSTONE'
python -I "$repo/tests/verify_capture.py" "$repo/results/selective_2018_trial02/candidate.joblib" "$repo/tests/fixtures/host/recorded_flows.csv"
```

The host loads the bundle once and scores 61 recorded flows individually. The
check compares each flow ID, score (absolute tolerance `1e-12`), and flag with
the installed CSV command. It requires both flagged and unflagged flows.
The output reports bundle load time, median and 95th-percentile scoring latency,
and sequential flows per second. These timings cover model loading and calls to
`score` separately and exclude CSV I/O.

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

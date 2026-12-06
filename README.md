# BEACON

BEACON is the flow-based network intrusion detector for the SYSC 4907 SentinelAI capstone. Give it a **completed CICFlowMeter flow** and it returns an attack score and an alert decision. The repository includes the scoring package, the experiments that produced the model, and the fixtures used to verify host integrations.

A Python backend can call the scorer directly. A Node.js backend can import `scoreCapture` and feed it a live packet-capture stream. The adapter measures IPv4/TCP flows and scores them through the same Python worker and decision policy. The React demo displays decisions as connections finish. [Live Node integration](examples/traffic-demo/) · [System diagrams](diagrams/)

For a demo focused on horizontal scans, the Node adapter also includes a trained classifier that uses traffic across connections. It flagged 1,955 of 1,970 labeled scan records in a held-out IoT-23 window. The evaluation reports missed scans, benign alerts and coverage separately. [Run the demo and inspect the evidence](examples/traffic-demo/SCAN-DEMO.md)

## Install the scorer

Download or copy the team's BEACON release wheel and install it in your backend's Python environment.

```shell
python -m pip install ./beacon_flow_scorer-0.2.0-py3-none-any.whl
```

The wheel includes the current trained model and its decision policy. A Node backend can start the installed Python with `python -m beacon` and send completed flows as JSON lines. The worker loads the model at startup and reuses it for the session.

## Set up a development checkout

Use Python 3.11 or newer. The selective trial02 model was trained with Python 3.13 and scikit-learn 1.9.1. From the repository root, run:

```shell
python dev_setup.py
```

Setup creates or reuses `.venv`, installs BEACON in editable mode, and selects the development dependencies. Restart a running Python process or worker to pick up source edits. Activate the environment before using the commands below.

| Shell | Activate the environment |
|---|---|
| Windows PowerShell | `.\.venv\Scripts\Activate.ps1` |
| macOS or Linux | `source .venv/bin/activate` |

Check the installation with `python -m unittest discover -s tests -v`. The unit suite uses small synthetic models and runs without the trial02 bundle or the original dataset downloads.

## Score a flow

With the release wheel installed, pass a completed flow to `beacon.score()`. Python loads the model on the first call and reuses it. This example uses the repository's sample CSV.

```python
import csv
from beacon import score

with open("tests/fixtures/host/flow.csv", newline="", encoding="utf-8") as stream:
    result = score(next(csv.DictReader(stream)))

print(result.score, result.flagged)  # approximately 0.496223, True
```

**Why is this flow flagged?** Its score exceeds trial02's saved threshold of `0.460740417928305`. The loader checks the adjacent policy against the bundle's SHA-256. The feature adapter maps exporter headers to the ordered training columns. Missing or ambiguous required features produce an error. [Feature adapter](beacon/features.py) · [Scoring and policy](beacon/scoring.py)

| Integration | Entry point |
|---|---|
| Python backend | Call `beacon.score(flow)`. To preload during application startup or to score batches, use `detector = Beacon.load()`. |
| Node.js backend | Spawn the environment's Python with `-m beacon`. Send a JSON object and newline to stdin for each flow. Read one ordered response from stdout. Diagnostics go to stderr. [Working Node client](tests/verify_worker.mjs) |
| Offline CSV | Run `python -m beacon.csv flows.csv -o scored.csv`. The output includes the decision, threshold, and available flow identifiers. [CSV scorer](beacon/csv.py) |

The release build and loader pin the SHA-256 of the complete trial02 policy, which contains the model digest. Loading requires temporary disk space equal to the model size. For an alternate model, obtain the digest from the trusted producer. Pass `model_sha256=...` to `Beacon.load(path)` for a standalone bundle, or `policy_sha256=...` for a bundle with an external decision policy. Both CLIs accept the corresponding `--model-sha256` and `--policy-sha256` options.

The worker accepts at most 64 KiB per JSON record including its line ending, and 256 fields per object. Repeated keys and oversized records each produce one error. Scoring resumes at the next line.

## Train and evaluate

**CIC-IDS2017** is the reproducible starting point. The cleaned captures and frozen split assignments are versioned. Run `python -m src.main --retrain` to train into fresh, timestamped directories under `models/` and `results/`.

**CSE-CIC-IDS2018** requires the ten parquet captures described in the dataset guide. After placing them in `datasets/CSE-CIC-IDS2018/`, run `python -m src.main --dataset cicids2018 --retrain`. The workflow cleans the data, prepares the development split, fits the class-weighted Random Forest, and records its metrics. [Dataset preparation](datasets/README.md) · [2018 integration report](Reports/CSE-CIC-IDS2018-Integration.md)

**Selective augmentation** trains the 2018 model with selected 2017 flows using the 77 shared features. With both datasets prepared and the fitted 2018 baseline available, run `python -m src.training.selective_augmentation results/my_trial02 PATH_TO_2018_BASELINE --trial 2`. The output directory must be new. [Experiment code](src/training/selective_augmentation.py) · [Trial02 protocol](results/selective_2018_trial02/protocol.json)

### How to read the results

The original CSIC experiment classified HTTP events using logistic regression and two Random Forest configurations. On its test set, the class-weighted forest detected 28 of 100 attacks with 8 false alarms among 2,400 benign events. The CIC experiments below use completed network flows and different evaluation sets. [Historical baseline metrics](results/metrics.csv)

The table compares both models on the same retained development flows at their respective selected thresholds. Recall is the fraction of labeled attacks flagged. False-positive rate is the fraction of benign flows flagged. [Full comparison and per-family results](results/selective_2018_trial02/comparison.csv)

| Development flows | 2018 baseline recall | Trial02 recall | 2018 baseline false-positive rate | Trial02 false-positive rate |
|---|---:|---:|---:|---:|
| CIC-IDS2017 | 2.06% | 98.16% | 3.30% | 1.20% |
| CSE-CIC-IDS2018 | 96.34% | 96.34% | 1.00% | 1.00% |

In an independent IPv4/TCP sample the frozen model flagged 0 of 65 scored horizontal scan records, 0 of 70 scored bot command-and-control records and 7 of 142 scored benign records. The report includes coverage, capture provenance and the DDoS excerpt. [Independent packet evaluation](examples/traffic-demo/INDEPENDENT.md) · [2017 capture-day results](results/cicids2017/README.md) · [2018 capture-day results](results/cicids2018/README.md)

## Repository map

| Location | Responsibility |
|---|---|
| [beacon/](beacon/) | Installable scorer, feature normalization, CSV command, and persistent JSON-lines worker. |
| [src/main.py](src/main.py) · [preparation/](src/preparation/) · [training/](src/training/) | Dataset orchestration, cleanup, split assignment, model fitting, threshold selection, and augmentation. |
| [src/evaluation/](src/evaluation/) | Reference-model comparison and performance audit. |
| [src/inference/](src/inference/) · [src/legacy/](src/legacy/) | Compatibility entry point for the original CSV command and historical CSIC HTTP-event baseline code. |
| [datasets/](datasets/) · [data/](data/) | CIC flow datasets and preparation instructions, plus the historical baseline inputs under `data/`. |
| [models/](models/) · [results/](results/) | Historical baseline artifacts, local fitted models, and published experiment summaries. |
| [tests/](tests/) | Unit tests, frozen predictions, Node integration check, and a 61-flow replay. |
| [Reports/](Reports/) · [diagrams/](diagrams/) | Capstone proposal, dataset integration report, and system design. |

To reproduce the 2018 performance audit, install its optional dependencies with `python -m pip install -e ".[dev,benchmark]"`. Run `python -m src.evaluation.benchmark_cicids2018 --help` for model and output options. The audit uses local prepared captures and a fitted 2018 development model.

Version control keeps the prepared 2017 training inputs, compact experiment summaries, decision policies, and test fixtures. Raw capture downloads, new fitted bundles, per-flow experiment ledgers, caches, and scratch runs stay local. [.gitignore](.gitignore)

## Package and verify a release

Release maintainers need the fitted `results/selective_2018_trial02/candidate.joblib` alongside its versioned policy. Editable installs use that same local bundle for default predictions. Build the wheel with `python -m pip wheel --no-deps . -w dist`. The build checks the model hash and packages both files. In a separate virtual environment, install and verify the result.

```shell
python -m pip install dist/beacon_flow_scorer-0.2.0-py3-none-any.whl
python -I tests/verify_host.py
python -I tests/verify_capture.py tests/fixtures/host/recorded_flows.csv
```

Run these commands from the checkout using the wheel environment's Python. The first verifier also needs Node.js on PATH. It compares Python, CSV, and Node outputs with a frozen prediction. The second checks score, flag, and order for all 61 recorded flows. [Fixture provenance](tests/fixtures/host/README.md) · [Software license](LICENSE)

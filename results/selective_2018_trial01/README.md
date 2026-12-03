# Selective CIC-IDS2018 augmentation, trial 01

The candidate changes the training data while preserving the 2018 baseline's
77 ordered features, preprocessing, 200 trees, class weights, seed and four
workers. The reference checkout is `ceefdd1b4e6e07407e072e6d6e2446b741bb0410`.

| Training source | Rows |
|---|---:|
| Frozen 2018 training split | 5,288,120 |
| 2017 benign (2,000 per capture) | 16,000 |
| 2017 port scan | 12,000 |
| 2017 FTP brute force | 5,686 |
| 2017 SlowHTTPTest | 4,475 |
| Total | 5,326,281 |

The 38,161 additions increase training rows by 0.72%. The local selection
ledger identifies each added source record. A separate one-to-one join verified
every selection against the frozen 2017 training assignments. Sampled nonzero
packet and byte rates agreed within 2% or 0.01 absolute tolerance with rates
recomputed from lengths, counts and microsecond duration in both datasets.
That check covers the units of those features. Other features may still differ
between flow exporters.

## Comparing the models

Use `comparison.csv` to compare the two models on identical rows, starting
with `policy=default` for a fixed decision boundary. Check 2017 port-scan and
FTP recall, each year's benign false-positive rate, and per-family recall on
2018. The secondary policy selects the candidate threshold on the retained
2018 development rows at a 1% benign false-positive budget. That operating
point is optimistic on those same rows. `evaluation_counts.csv` records
cross-year and within-year exact match removals from frozen validation splits.
Both datasets have informed development. FTP evaluation comes from 2017,
and only three 2018 SlowHTTPTest validation flows existed before overlap checks.

The local `candidate.joblib` and `decision_policy.json` form the experiment's
prediction artifacts. `speed.csv` compares saved sizes, load times and warm
1,024-flow median prediction times on identical inputs. The run writes
`run.json` after evaluation and a second baseline file hash check.

## Change record and rollback

The opt-in runner is `src/training/selective_augmentation.py`. The ignore rules cover
its large local files. This directory contains the experiment records.
The normal training and prediction entry points still use their original
configuration. The baseline artifact path and its SHA-256 are in `protocol.json`.
Keeping that path selected rolls back the experiment at the model level.
All outputs from this run are under `results/selective_2018_trial01/`.
The benchmark and coverage audit under `Reports/` predate this trial.

To reproduce in a fresh directory from the repository root:

```powershell
python -m src.training.selective_augmentation results/my_trial01 PATH_TO_2018_BASELINE --trial 1
```

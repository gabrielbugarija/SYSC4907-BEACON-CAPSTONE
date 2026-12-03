# Scan and bot development experiment

Run `python -m src.main --retrain` to repeat the experiment with the frozen
development assignments and fresh timestamped model and result directories.
Completion is recorded in `run.json`; `protocol.json` alone means the run is
unfinished. The original model directory was `models/cicids2017_development/`.

The model is a 200-tree RandomForestClassifier with class_weight="balanced",
seed 42 and four workers. It fits on 2,192,119 training rows, including 1,422
bot and 124,262 port-scan examples. Numeric medians and protocol encoding are
learned only from training. The feature allowlist excludes identifiers and
labels. Source files and assignment hashes are checked before fitting.

Development validation has 284,506 rows, including 535 bots, 16,968 port scans,
13,186 DDoS and 251,313 benign flows. Exact feature matches and capture-scoped
flow IDs overlapping training were excluded during split preparation.

The default decision and a sensitive decision are reported. The latter uses
the threshold with maximum pooled validation recall at empirical FPR <= 1%,
breaking ties in favor of fewer false alarms. This is a threshold selection
estimate on development data, not an independent final test. Its cutoff must
be recalculated for the newly fitted model; 0.045 from the prior model is not
automatically carried over.

All CIC-IDS2017 captures have previously informed development. Shared hosts,
campaigns, nearby time blocks and near-duplicate flows can make these estimates
optimistic. Several other attack classes have no validation rows after overlap
exclusion, so their regressions cannot be measured here. A different split
also means these numbers cannot be directly compared with the earlier Friday
test as proof of improvement. Original labeling/extraction limitations remain.

`metrics.csv`, `attack_type_metrics.csv` and `capture_metrics.csv` contain the
results. Predictions and source record identifiers are in the compressed
validation CSV. The saved bundle contains preprocessing, forest, threshold,
feature contract and split provenance. External evaluation on independent,
compatible captures is still required.

## Completed development results

The run completed in 713 seconds (about 12 minutes). Training used 2,192,119
flows and development validation used 284,506. The selected threshold is 0.025.

| Measure | Default threshold 0.5 | Selected threshold 0.025 |
|---|---:|---:|
| Bot detection | 465 / 535 (86.92%) | 534 / 535 (99.81%) |
| Port-scan detection | 16,930 / 16,968 (99.78%) | 16,967 / 16,968 (99.99%) |
| DDoS detection | 13,184 / 13,186 (99.98%) | 13,184 / 13,186 (99.98%) |
| All attacks detected | 33,062 / 33,193 | 33,188 / 33,193 |
| Benign false alarms | 132 / 251,313 (0.0525%) | 2,077 / 251,313 (0.8265%) |
| Overall precision | 99.60% | 94.11% |

The sensitive decision catches 126 additional attack flows, including 69 bots,
at the cost of 1,945 additional benign alerts. It misses five attack flows in
this development partition: one bot, one port scan, two DDoS and one web brute
force. These figures are optimistic development estimates: the threshold was
selected on these same rows, and related hosts/campaigns occur in training.
The earlier Friday evaluation used a different, harder split with these
categories absent from training; its numbers are not a paired before/after
comparison. External evaluation remains pending.

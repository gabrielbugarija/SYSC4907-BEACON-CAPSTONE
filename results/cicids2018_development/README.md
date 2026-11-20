# CSE-CIC-IDS2018 development model

```powershell
python -B -m src.main --dataset cicids2018            # reuse a completed run, or create it
python -B -m src.main --dataset cicids2018 --retrain  # new timestamped run
```

Same configuration as the CIC-IDS2017 development model:
`RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42)`
on the 77 candidate features, trained on the `train` partition of the
[development split](../../datasets/cicids2018_development/README.md). The
alert threshold is selected on development validation at at most 1% benign FPR.
The fitted bundle is written to `models/cicids2018_development/` (about 915 MB,
not tracked by Git). Per-flow predictions (`*.csv.gz`) are not tracked either.

The run took 26 minutes on 5,288,120 training rows and 1,184,228 validation rows.

## Development validation

| Policy | Threshold | Recall | Precision | FPR | Average precision |
|---|---:|---:|---:|---:|---:|
| Default | 0.500 | 0.9624 | 0.9696 | 0.85% | 0.9906 |
| Validation-selected | 0.465 | 0.9634 | 0.9647 | 1.00% | 0.9906 |

Recall by class at the selected threshold:

| Class | Validation rows | Recall |
|---|---:|---:|
| DDoS LOIC-HTTP | 121,254 | 0.9998 |
| DDoS HOIC | 43,131 | 0.9979 |
| Bot | 31,116 | 0.9978 |
| DoS Hulk | 29,643 | 1.0000 |
| SSH brute force | 12,868 | 1.0000 |
| Infiltration | 11,249 | **0.1822** |
| DoS GoldenEye | 6,714 | 1.0000 |
| DoS Slowloris | 3,904 | 0.9992 |
| DDoS LOIC-UDP | 890 | 1.0000 |
| Web brute force | 321 | **0.4455** |
| Web XSS / DoS SlowHTTPTest | 3 each | too few to measure |

Infiltration accounts for about 96% of the missed attacks (9,200 of 9,566).
That is consistent with the label noise found during cleanup: infiltration
flows often have the same features as benign flows. Web brute force has only
228 training rows. The benign false-positive rate (about 1%) is higher than
the CIC-IDS2017 development model's (0.05% at the default threshold).

These are development estimates on data that was already examined. They are
not an independent test. See `capture_metrics.csv` and `attack_type_metrics.csv`
for every breakdown, and `protocol.json` for the exact configuration.

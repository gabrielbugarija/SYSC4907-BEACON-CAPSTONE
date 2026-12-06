# CSE-CIC-IDS2018 class-weighted Random Forest

The CSE-CIC-IDS2018 counterpart of the [CIC-IDS2017 capture-day experiment](../cicids2017/README.md),
with the same model (`RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42)`),
threshold rule and exact-match purge policy.

```powershell
python -B -m src.training.train_cicids2018 --output results/cicids2018_repeat --model-output models/cicids2018_repeat
```

The runner refuses to overwrite an existing experiment; pass fresh `--output`
and `--model-output` directories to repeat it. `run.json` with
`status: complete` marks a completed run. The model bundle is written to
`models/cicids2018/balanced_random_forest.joblib` (not tracked by Git).

## Fixed evaluation protocol

Captures are split chronologically, as in 2017:

| Partition | Captures | Attack types | Use |
|---|---|---|---|
| Training | 14-02 to 21-02 (5 captures) | SSH/FTP brute force, DoS, DDoS | Fit imputers, protocol encoder and forest |
| Validation | 22-02, 23-02 | Web brute force, XSS, SQL injection | Select threshold at at most 1% benign FPR |
| Test | 28-02, 01-03, 02-03 | Infiltration, bot | Evaluate frozen model and threshold once |

Because of how CSE-CIC-IDS2018 was recorded (one attack family per day),
**every validation and test attack type is absent from training**. The 2017 test
also contained unseen attack types, but not exclusively. This experiment
therefore measures only whether "attack-ness" learned from DoS and brute force
transfers to entirely different attacks.

## Results

| Split | Policy | Threshold | Recall | Precision | FPR | Average precision |
|---|---|---:|---:|---:|---:|---:|
| Validation | Default | 0.500 | 0.0034 | 0.0052 | 0.04% | 0.0026 |
| Validation | Selected | 0.065 | 0.0273 | 0.0016 | 1.00% | 0.0026 |
| Test | Default | 0.500 | 0.0010 | 0.2031 | 0.09% | 0.4592 |
| Test | Selected | 0.065 | 0.0127 | 0.0810 | 3.29% | 0.4592 |

Test recall at the selected threshold is 0.11% for bot (144,069 flows) and
3.1% for infiltration (90,404 flows). On the test captures the benign
false-positive rate is 3.3%, more than three times the 1% validation target.

**The model does not detect attack types it has not seen.** It is not a
usable detector for web, bot or infiltration traffic. Test average precision
(0.46 overall, 0.67 on the botnet capture) shows the scores carry some ranking
signal. But the threshold chosen on 878 web-attack flows does not transfer.
For comparison, the CIC-IDS2017 experiment reached 42% test recall. For
within-dataset detection of known attack types, see the
[development model](../cicids2018_development/README.md), where all types appear in training.

## Exclusions

Validation rows matching a training feature fingerprint, and test rows
matching training or any validation row, were purged before scoring:

| Partition | Class | Input | Retained | Purged |
|---|---|---:|---:|---:|
| Validation | Benign | 1,658,747 | 1,480,116 | 178,631 |
| Validation | Web (all) | 882 | 878 | 4 |
| Test | Benign | 1,214,612 | 1,027,074 | 187,538 |
| Test | Bot | 144,535 | 144,069 | 466 |
| Test | Infiltration | 118,483 | 90,404 | 28,079 |

Training rows are never purged (3,522,273 flows). See `split_counts.csv`,
`metrics.csv`, `attack_type_metrics.csv`, `capture_metrics.csv` and
`training_feature_importance.csv`; per-flow predictions and the split ledger
(`*.csv.gz`) are local only. `protocol.json` lists the full limitations.

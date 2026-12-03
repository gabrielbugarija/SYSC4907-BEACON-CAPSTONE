# CIC-IDS2017 class-weighted Random Forest

This experiment uses the repository's balanced model configuration:
`RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42)`.
It weights classes during fitting; it is not an undersampling-based
`BalancedRandomForestClassifier`. All retained training flows are used.

## Reproduction

After creating the cleaned data:

```powershell
python -B -m src.training.train_cicids2017 --output results/cicids2017_repeat --model-output models/cicids2017_repeat
```

The runner refuses to overwrite an existing experiment. To repeat it, supply
fresh `--output` and `--model-output` directories. `run.json` with
`status: complete` marks a completed run. A directory containing only protocol
or partial outputs is not evidence of a completed evaluation.

The default artifact is `models/cicids2017/balanced_random_forest.joblib`, a
bundle containing the fitted preprocessing/model pipeline, ordered feature
contract, selected threshold and protocol. It accepts cleaned completed-flow
features; it does not accept the original Kaggle event schema. The previous
models in `models/` are not replaced.

## Fixed evaluation protocol

| Partition | Capture days | Use |
|---|---|---|
| Training | Monday, Tuesday, Wednesday | Fit imputers, protocol encoder and forest |
| Validation | Thursday | Select threshold at at most 1% empirical benign FPR |
| Test | Friday | Evaluate frozen model and threshold once |

The default decision (`score > 0.5`, matching scikit-learn's tie handling) is
also reported. Threshold selection maximizes validation recall subject to the
FPR limit; ties prefer fewer false alarms and then a higher threshold. No
feature selection or hyperparameter search uses validation or test results.
The numeric imputer learns medians from training only. Protocol is one-hot
encoded with training-fitted categories and support for unknown values.

No label, source filename, capture day, flow identifier, source port, timestamp,
or IP address enters the model. Inputs are float32, matching the forest's input
precision. The cleaned manifest supplies the explicit predictor allowlist.

Before evaluation, SHA-256 fingerprints of canonical float32 input vectors
exclude validation records also present in training. Test records matching
training or any validation record are excluded, including matches to validation
records that were themselves excluded. Labels do not enter fingerprints or
exclusion decisions. All original training rows and repeated records within a
partition are retained. Metrics therefore count flows, not independent attack
campaigns or unique patterns. This check does not remove near duplicates.

Thursday's web attacks/infiltration and Friday's bot/port-scan/DDoS categories
are absent from training. This is a binary attack-transfer evaluation across
capture days, not a stratified same-category benchmark. Hosts and lab
infrastructure may recur across days; it is not an unseen-host evaluation.
Exact-match removal changes holdout composition, so excluded class counts must
be reported alongside metrics. A 1% validation FPR does not guarantee a 1%
test or deployment FPR.

## Outputs

The completed first run trained on 1,668,530 flows. After overlap exclusion,
Friday evaluation contained 375,845 benign and 287,865 attack flows.

| Friday policy | Attack recall | Precision | False alarms | Benign false-positive rate |
|---|---:|---:|---:|---:|
| Default, score > 0.5 | 28.19% | 99.90% | 80 | 0.0213% |
| Thursday-selected threshold 0.045 | 42.24% | 94.93% | 6,494 | 1.7278% |

At 0.045, recall was 90.37% for DDoS, 3.74% for port scans and 0% for bot
traffic. The 1% validation false-positive target did not transfer to Friday.
Training had no port-scan, bot or DDoS labels. Further work now treats the
previously evaluated captures as development data and needs a new external
holdout. These numbers do not show a before/after improvement over the Kaggle
model, which was evaluated on different data.

- `protocol.json`: decisions recorded before fitting, versions and input hash.
- `run.json`: completion status, training counts, threshold and saved model hash.
- `split_counts.csv`: retained/excluded counts by source capture and attack type.
- `split_assignments.csv.gz`: source-record membership and exclusion reasons.
- `metrics.csv`: pooled validation and test metrics for both policies.
- `attack_type_metrics.csv`, `capture_metrics.csv`: detailed detection results.
- `validation_predictions.csv.gz`, `test_predictions.csv.gz`: scores and decisions.
- `training_feature_importance.csv`: impurity importance, not causal evidence.

The saved model is reloaded and its predictions compared on validation rows
before Friday is scored. The source cleaned files are hash-checked when loaded.

Original CIC-IDS2017 ground-truth and extraction issues remain. The cleanup is
not the corrected research release. These results cannot be compared directly
with the previous Kaggle metrics as evidence of improvement on the same task.
After this experiment, Friday has been evaluated: further tuning should use
development data and ultimately a separately reserved external evaluation,
such as compatible data from the CSE-CIC-IDS2018 integration or Sentinel sensors.

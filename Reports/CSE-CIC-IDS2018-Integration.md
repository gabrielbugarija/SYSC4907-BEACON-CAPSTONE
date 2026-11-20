# CSE-CIC-IDS2018 Integration Report

**Summary.** CSE-CIC-IDS2018 now has the same pipeline as CIC-IDS2017: cleaning, a
frozen development split, a development model, and a capture-day experiment.

- **Development model:** 96.3% recall at a 1.0% false-alarm rate. Every attack
  type except infiltration and web brute force scores above 99.7%.
- **Capture-day experiment:** about 1% recall. That split tests only attack
  types the model never saw in training, so the low score reflects the test
  design rather than poor data.

**Recommendation:** keep the dataset. Report the development results, treat
infiltration with caution, and present the capture-day result as a limitation.

---

## 1. The dataset

| | |
|---|---|
| Source | Kaggle parquet redistribution of CSE-CIC-IDS2018, **not** the official UNB CSVs |
| Files | 10 capture days (14-02-2018 to 02-03-2018), one `.parquet` per day |
| Size | 6,659,532 flows: 5,329,008 benign, 1,330,524 attack (14 attack types) |
| Columns | 77 flow features + `Label` |

The redistributor had already removed some data and columns:

- **Removed upstream:** flow IDs, IPs, ports, timestamps, infinite/missing values,
  and exact duplicate rows. Class counts are therefore lower than the CIC paper's.
- **Compatible with 2017:** all 77 features were renamed to match the CIC-IDS2017
  names exactly. The only 2017 feature missing is `destination_port`. The two
  datasets used different CICFlowMeter versions, so matching names don't guarantee
  identical definitions.
- **Label noise:** 33,908 rows share identical features with a row that has a
  different label, mostly in the two infiltration captures. Infiltration labels
  are unreliable.

| Capture | Attacks (flows) |
|---|---|
| Bruteforce 14-02 | SSH brute force (94,048), FTP brute force (53) |
| DoS1 15-02 | GoldenEye (41,406), Slowloris (9,908) |
| DoS2 16-02 | Hulk (145,199), SlowHTTPTest (55) |
| DDoS1 20-02 | LOIC-HTTP (575,364) |
| DDoS2 21-02 | HOIC (198,861), LOIC-UDP (1,730) |
| Web1 22-02 / Web2 23-02 | Web brute force (568), XSS (229), SQL injection (85) |
| Infil1 28-02 / Infil2 01-03 | Infiltration (118,483) |
| Botnet 02-03 | Bot (144,535) |

## 2. Setup

```powershell
pip install -r requirements.txt      # pyarrow was added for parquet
```

**The 2018 data is not in Git** because it is too large (about 600 MB cleaned).
Each teammate builds it locally:

1. Download the ten CSE-CIC-IDS2018 `.parquet` files from the Kaggle
   redistribution. Filenames look like
   `Botnet-Friday-02-03-2018_TrafficForML_CICFlowMeter.parquet`.
2. Put them, unrenamed, in `datasets/CSE-CIC-IDS2018/`.
3. Run `python -B -m src.main --dataset cicids2018`. This cleans the data,
   builds the split and trains the model in about 30 minutes.

The cleaner checks that exactly these ten files are present. The split and the
model are deterministic, so the rebuilt split should match the one reported here.

| Path | Contents | In Git? |
|---|---|---|
| `datasets/CSE-CIC-IDS2018/` | Original downloads | No |
| `datasets/cicids2018_cleaned/` | Cleaned parquet (zstd) + `manifest.json` | No (rebuilt) |
| `datasets/cicids2018_development/` | Frozen train/validation assignments | README only (rebuilt) |
| `results/cicids2018*/` | Metrics CSVs, protocol, READMEs | Yes (per-flow `*.csv.gz` excluded) |
| `models/cicids2018*/` | Trained models (~915 MB each) | No |

Cleaned output is parquet instead of `.csv.gz` because gzip CSV would push the
largest files past GitHub's 100 MiB limit. Read it with `pd.read_parquet(path)`.

## 3. Running it

Run all commands from the repository root:

```powershell
python -B -m src.main --dataset cicids2018            # clean -> split -> train dev model (reuses completed stages)
python -B -m src.main --dataset cicids2018 --retrain  # train a fresh, timestamped run
python -B -m src.train_cicids2018                     # capture-day experiment
python -B -m src.main                                 # unchanged: CIC-IDS2017 (default)
```

Run individual stages with `src.clean_cicids2018`,
`src.prepare_cicids2018_development` and `src.train_cicids2018_development`.
Every stage refuses to overwrite existing output and verifies input hashes.
Approximate run times on a 6-core laptop with 17 GB RAM:

| Stage | Time |
|---|---|
| Cleaning | 2 min |
| Split preparation | 1 min |
| Development training | 26 min |
| Capture-day experiment | 20 min |

**Model:** the same as 2017, `RandomForestClassifier(n_estimators=200,
class_weight="balanced", random_state=42)`. The alert threshold is chosen for at
most 1% false-positive rate (FPR) on validation. Labels, filenames and dates are
never used as features.

## 4. Results

Accuracy is misleading here: about 80% of flows are benign, so a model that
flags nothing would score about 80%. Judge the model by **recall** (attacks
caught) and **FPR** (benign flows wrongly flagged).

### 4.1 Development model (main result)

How it was split: 80/20 by blocks of 1,000 consecutive rows. Row blocks replace
2017's one-minute blocks because this export has no timestamps. Validation rows
identical to a training row were removed. Training used 5,288,120 flows;
validation used 1,184,228. Every major attack type appears in training.

| Threshold | Accuracy | Recall | Precision | F1 | FPR |
|---:|---:|---:|---:|---:|---:|
| 0.500 (default) | 98.5% | 96.2% | 97.0% | 0.966 | 0.85% |
| 0.465 (selected) | 98.4% | 96.3% | 96.5% | 0.964 | 1.00% |

Recall by attack type, at the selected threshold:

| Attack | Validation flows | Recall |
|---|---:|---:|
| DDoS LOIC-HTTP / HOIC / LOIC-UDP | 121,254 / 43,131 / 890 | 99.98% / 99.79% / 100% |
| DoS Hulk / GoldenEye / Slowloris | 29,643 / 6,714 / 3,904 | 100% / 100% / 99.92% |
| Bot | 31,116 | 99.78% |
| SSH brute force | 12,868 | 100% |
| **Web brute force** | 321 | **44.6%** |
| **Infiltration** | 11,249 | **18.2%** |

- Infiltration accounts for 96% of missed attacks (9,200 of 9,566), consistent
  with its label noise.
- Most false alarms come from the two infiltration captures (7.5% and 8.9% FPR);
  every other capture is under 1%.
- FTP brute force, SQL injection, XSS and SlowHTTPTest have too few flows in
  validation to measure.

### 4.2 Capture-day experiment (2017-style day split)

| Train | Validation (threshold) | Test (once) |
|---|---|---|
| 14-02 to 21-02: brute force, DoS, DDoS | 22-02, 23-02: web attacks | 28-02 to 02-03: infiltration, bot |

CSE-CIC-IDS2018 recorded one attack family per day, so **every validation and
test attack type is absent from training**.

| Split | Threshold | Recall | Precision | FPR |
|---|---:|---:|---:|---:|
| Validation | 0.065 | 2.7% | 0.16% | 1.00% |
| Test | 0.500 | 0.10% | 20.3% | 0.09% |
| Test | 0.065 | 1.3% | 8.1% | 3.29% |

Test recall by attack type: bot 0.11%, infiltration 3.1%. The botnet capture's
average precision of 0.67 shows the scores carry some ranking signal, but the
threshold chosen on web attacks does not transfer. For comparison, CIC-IDS2017's
equivalent test reached 42% recall.

**Conclusion:** the model does not detect attack types it has not been trained
on. That is a property of the model, not a reason to drop the dataset.

## 5. Limitations

- These are development estimates. This data was examined during cleanup, so the
  results are not from an independent test.
- Hosts and attack campaigns can appear in both train and validation.
  Neighbouring row blocks may be correlated.
- Row order is assumed, not verified, to be chronological.
- Classes with fewer than 1,000 flows cannot be evaluated reliably.
- Features describe completed flows. They are not available when a connection
  starts.

## 6. Next steps

1. **Cross-dataset test:** train on 2017 and test on 2018, or the reverse, using
   the 77 shared features. This is the external evaluation the project docs plan
   for. Check feature distributions first, because the CICFlowMeter versions differ.
2. Decide whether to exclude or relabel infiltration.
3. To improve detection of unseen attacks, train on more attack families, or
   evaluate with leave-one-attack-family-out splits.

Details: `datasets/README.md`, `datasets/cicids2018_development/README.md`,
`results/cicids2018_development/README.md`, `results/cicids2018/README.md`.

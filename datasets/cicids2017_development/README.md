# Development split with scan and bot examples

Run `python -B -m src.preparation.prepare_cicids2017_development` from the repository root
to prepare this split. The command requires a fresh output directory and
verifies the cleaned input hashes. Its completed manifest is written last.

All eight CIC-IDS2017 captures are now development data, including the previously
evaluated Friday captures. A deterministic, label-independent assignment sends
approximately 80% of one-minute blocks per capture to training and 20% to
development validation. Actual row fractions depend on traffic density.
Validation rows matching training feature fingerprints or capture-scoped flow
IDs are excluded. These exclusions are recorded individually.

`assignments.csv.gz` identifies every cleaned source record by source_file and
source_row. Use its partition column when selecting examples; never train on
development_validation or purged rows. `class_counts.csv` and
`capture_counts.csv` describe coverage after exclusions. `manifest.json`
records hashes and overlap checks. `protocol.json` records grouping rules and
limitations. All original cleaned files remain the source of feature values.

For the next model, use the same 200-tree class-weighted forest and feature
allowlist. Fit preprocessing on training only. Select the sensitive operating
point on development validation and report bot, scan and DDoS recall separately
alongside benign false alarms. A new fitted model must select its own threshold;
the previous model's 0.045 cutoff is not automatically transferable.

This split is for development. Hosts and attack campaigns can appear in both
partitions, timestamps retain source precision/ambiguities, and near duplicates
can remain. It cannot support claims of performance on independent new traffic.
The partner's CIC-IDS2018 dataset is not present yet. Reserve separate compatible
captures before external evaluation; confirm that each intended attack type is
actually represented there, including scans. No new model is trained by this
preparation command.

## Prepared coverage

| Class | Training | Development validation | Excluded overlaps |
|---|---:|---:|---:|
| Bot | 1,422 | 535 | 9 |
| Port scan | 124,262 | 16,968 | 17,700 |
| DDoS | 93,284 | 13,186 | 21,557 |
| Benign | 1,783,823 | 251,313 | 237,961 |

Both feature-fingerprint and capture-scoped flow-ID overlap checks passed for
the retained partitions. The initial five-minute design left no DDoS validation
rows and was revised to one-minute blocks before fitting or scoring any model.

The exclusion policy also leaves no validation rows for DoS GoldenEye, Hulk,
Slowhttptest, slowloris, Heartbleed or infiltration. This split supports the
current bot/scan/DDoS development comparison; it cannot measure recall or
regressions for those absent classes. See class_counts.csv for every category.

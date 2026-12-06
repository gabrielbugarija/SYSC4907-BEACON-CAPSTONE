# CSE-CIC-IDS2018 development split

Run `python -B -m src.preparation.prepare_cicids2018_development` from the repository root
to prepare this split (`python -B -m src.main --dataset cicids2018 --retrain` does it
automatically). The command requires a fresh output directory and verifies the
cleaned input hashes. Its completed manifest is written last.

This mirrors the [CIC-IDS2017 development split](../cicids2017_development/README.md),
with two differences forced by the parquet export:

- **No timestamps.** A deterministic, label-independent assignment sends about
  80% of blocks of **1,000 contiguous source rows** per capture to training and
  20% to development validation. In the source files labels appear in
  contiguous runs, so row order looks chronological and row blocks stand in for
  2017's one-minute blocks. This is an assumption; it is not verified.
- **No flow IDs.** Only validation rows whose feature fingerprint matches a
  training row are purged. Exact duplicate rows were already removed upstream.

`assignments.csv.gz` identifies every cleaned record by source_file and
source_row. Use its partition column when selecting examples; never train on
development_validation or purged rows. `class_counts.csv` and
`capture_counts.csv` describe coverage after exclusions; `manifest.json`
records hashes and overlap checks; `protocol.json` records grouping rules and
limitations.

## Prepared coverage

| Class | Training | Development validation | Excluded overlaps |
|---|---:|---:|---:|
| Benign | 4,230,748 | 923,132 | 175,128 |
| DDoS LOIC-HTTP | 454,000 | 121,254 | 110 |
| DDoS HOIC | 155,730 | 43,131 | 0 |
| DDoS LOIC-UDP | 840 | 890 | 0 |
| DoS Hulk | 115,556 | 29,643 | 0 |
| DoS GoldenEye | 34,687 | 6,714 | 5 |
| DoS Slowloris | 5,978 | 3,904 | 26 |
| DoS SlowHTTPTest | 0 | 3 | 52 |
| Bot | 113,314 | 31,116 | 105 |
| SSH brute force | 81,180 | 12,868 | 0 |
| FTP brute force | 53 | 0 | 0 |
| Infiltration | 95,495 | 11,249 | 11,739 |
| Web brute force | 228 | 321 | 19 |
| Web XSS | 226 | 3 | 0 |
| Web SQL injection | 85 | 0 | 0 |

Every class with at least 1,000 cleaned rows appears in both partitions (the
script fails otherwise). The tiny classes cannot be measured reliably here.
FTP brute force and SQL injection have no validation rows. DoS SlowHTTPTest
has no training rows. Web XSS has three validation rows.

About half of the infiltration validation rows are purged because the
identical feature vector appears in training, often with a benign label. This
is the known CSE-CIC-IDS2018 infiltration label noise; it is not leakage.

This split is for development. Hosts and attack campaigns can appear in both
partitions, and correlated flows in neighbouring blocks can remain. It cannot
support claims of performance on independent new traffic.

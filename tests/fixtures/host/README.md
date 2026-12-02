# Host scoring fixtures

## Single-flow reference

`flow.csv` contains data row 60 (zero-based, original column order and headers) of
`datasets/CSE-CIC-IDS2018/Botnet-Friday-02-03-2018_TrafficForML_CICFlowMeter.parquet`.
`scored.csv` contains the expected output produced at commit `acd3eea` with the external selective
augmentation candidate and its adjacent `decision_policy.json`. The bundle SHA-256
is `af85d55ad36bc72d1adf796ff447f42aa826ff61cce2f5f0e6db616e2dde97fd`.
The policy SHA-256 is `a8755809e5d1016f096fa0eb602b8cae41e65ab75c56e0c8d2b9fcaa795fcc32`.
The old CLI used threshold `0.460740417928305` and flagged this flow.
The score falls below the legacy cutoff of `0.5`.

From the repository root, reproduce the score with

```sh
python -m src.inference.score_cicflowmeter results/selective_2018_trial02/candidate.joblib tests/fixtures/host/flow.csv
```

Compare scores with an absolute tolerance of `1e-12` and compare flags exactly.
This fixture checks that each host interface reproduces the original CLI decision.

## Recorded sequence

`recorded_flows.csv` contains data rows 0 through 60 inclusive from the same
parquet capture, in source order. Each row has its original headers and values
plus a host-assigned `Flow ID` of `botnet-friday-row-<zero-based source row>`.
The IDs let the replay check associate CSV decisions with individual inputs.
The final record is the flow used by the single-row reference above. The
sequence exercises both flag decisions and measures sequential scoring time.

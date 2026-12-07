# Selective CIC-IDS2018 augmentation, trial 02

Trial 02 retains trial 01's selection and adds 1,422 bot, 4,239 SSH brute-force
and 12,000 DDoS training flows from the frozen 2017 assignments. These caps
are development experiment choices. Training totals 5,343,942 flows.

Every selected source row was verified against the frozen training assignments,
and the trial 01 selection is a subset of this selection. Validation assignments
remain reserved. The evaluator removes exact feature matches to the combined
training set before comparing models. This data has informed development.

The saved 2017 reference was scored on trial 01's retained 2017 validation flows.
Results are in ../selective_2018_trial01/2017_reference_comparison.csv. Its extra
destination-port feature makes this a capability reference. Trial 02 uses the
77-feature contract shared with 2018.

With both datasets prepared and a fitted 2018 development baseline, reproduce the run in a fresh directory:

```powershell
python -m src.training.selective_augmentation results/my_trial02 PATH_TO_2018_BASELINE --trial 2
```

The [comparison](comparison.csv) reports baseline and candidate metrics on the same rows. The [decision policy](decision_policy.json) identifies the matching fitted bundle and selected threshold. The bundle and per-flow caches stay local.

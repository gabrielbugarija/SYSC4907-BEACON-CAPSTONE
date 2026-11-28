"""Score the saved 2017 reference on trial 01's retained 2017 validation flows.

Run from the repository root with python -B -m src.evaluation.compare_2017_reference.
Requires the local 2017 development bundle, cleaned captures and trial 01 cache.
"""

import gc
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from src.training.selective_augmentation import read
from src.training.train_cicids2017 import ROOT, metrics


def main() -> None:
    """Restore destination ports and score the retained validation flows.

    The reference model uses destination port in addition to the 77 features
    shared across years. Join each port by capture and original row number to
    reproduce the reference input while evaluating the same flows as trial 01.

    Writes:
        2017_reference_comparison.csv in the trial 01 results directory, with
        pooled and per-attack metrics at the default and saved thresholds.
    """
    out = ROOT / "results/selective_2018_trial01"
    cache = out / "cache"
    shared = read(out / "prepared.json")["features"]
    seen = np.unique(np.concatenate([np.load(p) for p in cache.glob("*_train.hash.npy")]))
    bundle = joblib.load(
        ROOT / "models/cicids2017_development_20261113T135135918475Z/balanced_random_forest.joblib"
    )
    model = bundle["model"]
    model.set_params(classifier__verbose=0, classifier__n_jobs=4)
    manifest = read(ROOT / "datasets/cicids2017_cleaned/manifest.json")
    paths = {
        e["source_file"]: ROOT / "datasets/cicids2017_cleaned" / e["output_file"]
        for e in manifest["files"]
    }
    labels, scores, attacks = [], [], []
    for path in sorted(cache.glob("2017*_development_validation.npy")):
        meta = pd.read_parquet(path.with_suffix(".parquet"))
        keep = ~np.isin(np.load(path.with_suffix(".hash.npy")), seen)
        x = pd.DataFrame(np.load(path)[keep], columns=shared)
        kept = meta.loc[keep].reset_index(drop=True)
        ports = (
            pd.read_csv(paths[meta.source_file.iloc[0]], usecols=["source_row", "destination_port"])
            .set_index("source_row")
            .destination_port
        )
        x["destination_port"] = kept.source_row.map(ports).to_numpy(dtype=np.float32)
        assert len(x) == len(kept)
        scores.append(model.predict_proba(x[bundle["features"]])[:, 1])
        labels.append(kept.attack_type.ne("benign").to_numpy())
        attacks.append(kept.attack_type.to_numpy())
        print("Scored", path.name, flush=True)
        gc.collect()
    y, probability, attack = np.concatenate(labels), np.concatenate(scores), np.concatenate(attacks)
    result = []
    for policy, pred in [
        ("default", probability > 0.5),
        ("selected", probability >= bundle["threshold"]),
    ]:
        for name in ["all", *np.unique(attack)]:
            mask = np.ones(len(y), dtype=bool) if name == "all" else attack == name
            result.append(
                dict(
                    model="2017_reference",
                    year=2017,
                    policy=policy,
                    attack=name,
                    rows=int(mask.sum()),
                    **metrics(y[mask], pred[mask], probability[mask])
                )
            )
    pd.DataFrame(result).to_csv(out / "2017_reference_comparison.csv", index=False)


if __name__ == "__main__":
    main()

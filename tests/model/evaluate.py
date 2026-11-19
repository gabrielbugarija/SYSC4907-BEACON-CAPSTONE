"""Replay the full CIC-IDS2017 development-validation split with the saved model."""

import json

import numpy as np
import pandas as pd

from src.clean_cicids2017 import ROOT
from src.train_cicids2017 import metrics
from .cicids2017 import PARTITION, validation_batches
from .model_inputs import load_recorded_model


def evaluate(bundle, batches):
    """Score validation batches and summarize overall and per-attack results."""
    model = bundle["model"]
    np.testing.assert_array_equal(model.classes_, [0, 1])
    results = []
    for inputs, metadata in batches:
        scores = model.predict_proba(inputs)[:, 1]
        if not (np.isfinite(scores) & (scores >= 0) & (scores <= 1)).all():
            raise ValueError("Invalid attack score")
        if not metadata.label.eq(metadata.attack_type.ne("benign")).all():
            raise ValueError("Inconsistent binary and attack-type labels")
        results.append(metadata.assign(score=scores, flagged=scores >= bundle["threshold"]))

    rows = pd.concat(results, ignore_index=True)
    summary = metrics(rows.label.to_numpy(), rows.flagged.to_numpy(), rows.score.to_numpy())
    summary["accuracy"] = (summary["tn"] + summary["tp"]) / len(rows)
    attacks = rows.loc[rows.label.eq(1)]
    categories = []
    for name, group in attacks.groupby("attack_type"):
        caught = int(group.flagged.sum())
        categories.append(
            dict(
                attack_type=name,
                flows=len(group),
                caught=caught,
                missed=len(group) - caught,
                recall=caught / len(group),
            )
        )
    misses = attacks.loc[~attacks.flagged, ["source_file", "source_row", "attack_type", "score"]]
    return dict(
        flows=len(rows),
        metrics=summary,
        attack_categories=categories,
        missed_attacks=misses.to_dict("records"),
    )


def main():
    """Replay the recorded validation split and write a JSON report."""
    bundle, run = load_recorded_model()
    bundle["model"].set_params(classifier__verbose=0)
    report = evaluate(bundle, validation_batches(bundle, run))
    report.update(dataset="CIC-IDS2017", partition=PARTITION, threshold=bundle["threshold"],
                  model_sha256=run["model_sha256"],
                  evaluation_note="The decision threshold was selected on this development split.")
    output = ROOT / "results/model_testing/cicids2017_validation.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(report, indent=2, allow_nan=False)
    output.write_text(rendered + "\n", encoding="utf-8")
    counts = report["metrics"]
    attacks = counts["tp"] + counts["fn"]
    benign = counts["tn"] + counts["fp"]
    print(f"Flows scored: {report['flows']:,}")
    print(f"Attack flows caught: {counts['tp']:,} of {attacks:,} ({counts['recall']:.2%})")
    print(f"Attack flows missed: {counts['fn']:,}")
    print(f"False alarms: {counts['fp']:,} of {benign:,} benign flows ({counts['false_positive_rate']:.2%})")


if __name__ == "__main__":
    main()


import json
from pathlib import Path

import pandas as pd
import joblib

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    average_precision_score,
    confusion_matrix
)

from train import prepare_features, get_labels, apply_schema


# -----------------------
# Configuration
# -----------------------

TEST_PATH = Path("data/processed/test/test_data.csv")
MODEL_DIR = Path("models")
RESULTS_DIR = Path("results")


# -----------------------
# Load test data
# -----------------------

def main():

    test_data = pd.read_csv(TEST_PATH)

    print(f"Testing events: {len(test_data)}")

    X_test = prepare_features(test_data)
    y_test = get_labels(test_data)

    with open(MODEL_DIR / "feature_schema.json") as f:
        schema = json.load(f)

    X_test = apply_schema(X_test, schema)

    # -----------------------
    # Evaluate models
    # -----------------------

    model_names = [
        "logistic_regression",
        "random_forest",
        "balanced_random_forest"
    ]

    results = []

    for name in model_names:

        print(f"\nEvaluating {name}...")

        model = joblib.load(MODEL_DIR / f"{name}.pkl")

        predictions = model.predict(X_test)
        probabilities = model.predict_proba(X_test)[:, 1]

        precision = precision_score(
            y_test, predictions, zero_division=0
        )

        recall = recall_score(
            y_test, predictions, zero_division=0
        )

        f1 = f1_score(
            y_test, predictions, zero_division=0
        )

        pr_auc = average_precision_score(
            y_test, probabilities
        )

        tn, fp, fn, tp = confusion_matrix(
            y_test,
            predictions,
            labels=[0, 1]
        ).ravel()

        false_positive_rate = (
            fp / (fp + tn)
            if (fp + tn) > 0 else 0
        )

        # -----------------------
        # Print results
        # -----------------------

        print(f"Precision: {precision:.3f}")
        print(f"Recall: {recall:.3f}")
        print(f"F1: {f1:.3f}")
        print(f"PR-AUC: {pr_auc:.3f}")
        print(f"False Positive Rate: {false_positive_rate:.3f}")

        print(
            f"Confusion Matrix: "
            f"TN={tn}, FP={fp}, FN={fn}, TP={tp}"
        )

        results.append({
            "model": name,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "pr_auc": pr_auc,
            "false_positive_rate": false_positive_rate,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp
        })

    # -----------------------
    # Save results
    # -----------------------

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    results_df = pd.DataFrame(results)

    output = RESULTS_DIR / "metrics.csv"
    results_df.to_csv(output, index=False)

    print(f"\nResults saved to {output}")


if __name__ == "__main__":
    main()

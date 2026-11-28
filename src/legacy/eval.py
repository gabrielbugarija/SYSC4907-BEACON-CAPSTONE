"""Model Evaluation Pipeline.

Evaluates trained intrusion detection models against the held-out test dataset:
    1. Loads the test dataset and applies the feature schema learned during training.
    2. Loads trained model pipelines (Logistic Regression, Random Forest, Balanced Random Forest).
    3. Computes classification metrics: Precision, Recall, F1-Score, PR-AUC, FPR, Confusion Matrix.
    4. Displays evaluation results to stdout.
    5. Saves metric summaries to results/metrics.csv.
"""

import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

try:
    from src.legacy.train import apply_schema, get_labels, prepare_features
except ModuleNotFoundError:
    from train import apply_schema, get_labels, prepare_features

# ---------------------------------------------------------
# Configuration Paths
# ---------------------------------------------------------

TEST_PATH = Path("data/processed/test/test_data.csv")
MODEL_DIR = Path("models")
RESULTS_DIR = Path("results")


# ---------------------------------------------------------
# Main Evaluation Routine
# ---------------------------------------------------------

def main() -> None:
    """Load test data, evaluate trained classifiers, and export performance metrics."""
    # 1. Load test partition
    test_data = pd.read_csv(TEST_PATH)
    print(f"Testing events: {len(test_data)}")

    # 2. Extract features and target labels
    X_test = prepare_features(test_data)
    y_test = get_labels(test_data)

    # 3. Load feature schema contract and enforce schema types
    with open(MODEL_DIR / "feature_schema.json") as f:
        schema: Dict[str, Any] = json.load(f)

    X_test = apply_schema(X_test, schema)

    # ---------------------------------------------------------
    # Evaluate Models
    # ---------------------------------------------------------

    model_names: List[str] = [
        "logistic_regression",
        "random_forest",
        "balanced_random_forest",
    ]

    results: List[Dict[str, Any]] = []

    for name in model_names:
        print(f"\nEvaluating {name}...")

        # Load serialized pipeline artifact
        model = joblib.load(MODEL_DIR / f"{name}.pkl")

        # Generate binary predictions and positive-class predicted probabilities
        predictions = model.predict(X_test)
        probabilities = model.predict_proba(X_test)[:, 1]

        # Calculate standard classification performance metrics
        precision = precision_score(y_test, predictions, zero_division=0)
        recall = recall_score(y_test, predictions, zero_division=0)
        f1 = f1_score(y_test, predictions, zero_division=0)
        pr_auc = average_precision_score(y_test, probabilities)

        # Compute confusion matrix elements: True Negatives, False Positives, False Negatives, True Positives
        tn, fp, fn, tp = confusion_matrix(
            y_test,
            predictions,
            labels=[0, 1],
        ).ravel()

        # Compute empirical False Positive Rate (FPR = FP / (FP + TN))
        false_positive_rate = fp / (fp + tn) if (fp + tn) > 0 else 0.0

        # Display performance breakdown
        print(f"Precision: {precision:.3f}")
        print(f"Recall: {recall:.3f}")
        print(f"F1: {f1:.3f}")
        print(f"PR-AUC: {pr_auc:.3f}")
        print(f"False Positive Rate: {false_positive_rate:.3f}")
        print(f"Confusion Matrix: TN={tn}, FP={fp}, FN={fn}, TP={tp}")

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
            "tp": tp,
        })

    # ---------------------------------------------------------
    # Persist Evaluation Results
    # ---------------------------------------------------------

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    results_df = pd.DataFrame(results)

    output = RESULTS_DIR / "metrics.csv"
    results_df.to_csv(output, index=False)
    print(f"\nResults saved to {output}")


if __name__ == "__main__":
    main()

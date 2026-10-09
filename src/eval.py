
from pathlib import Path
import sys

import pandas as pd
import joblib

from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    average_precision_score,
    confusion_matrix
)


# -----------------------
# Select dataset
# -----------------------

DATASETS = ["threat_detection", "csic2010"]

if len(sys.argv) != 2 or sys.argv[1] not in DATASETS:
    print("Usage: python src/evaluate.py threat_detection|csic2010")
    sys.exit(1)

dataset_name = sys.argv[1]

TEST_PATH = Path("data/test") / dataset_name / "test.csv"
MODEL_DIR = Path("models") / dataset_name
RESULTS_DIR = Path("results") / dataset_name

RESULTS_DIR.mkdir(parents=True, exist_ok=True)


# -----------------------
# Load test data
# -----------------------

test_data = pd.read_csv(TEST_PATH)

X_test = test_data.drop(columns=["malicious"])
y_test = test_data["malicious"]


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

    print(f"\nEvaluating {name} on {dataset_name}...")

    model = joblib.load(MODEL_DIR / f"{name}.pkl")

    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)[:, 1]

    precision = precision_score(y_test, predictions, zero_division=0)
    recall = recall_score(y_test, predictions, zero_division=0)
    f1 = f1_score(y_test, predictions, zero_division=0)
    pr_auc = average_precision_score(y_test, probabilities)

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    ).ravel()

    false_positive_rate = (
        fp / (fp + tn) if (fp + tn) > 0 else 0
    )

    print(f"Precision: {precision:.3f}")
    print(f"Recall: {recall:.3f}")
    print(f"F1: {f1:.3f}")
    print(f"PR-AUC: {pr_auc:.3f}")
    print(f"False Positive Rate: {false_positive_rate:.3f}")

    results.append({
        "model": name,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "pr_auc": pr_auc,
        "false_positive_rate": false_positive_rate,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn
    })


# -----------------------
# Save evaluation results
# -----------------------

results_df = pd.DataFrame(results)

results_path = RESULTS_DIR / "metrics.csv"
results_df.to_csv(results_path, index=False)

print(f"\nResults saved to {results_path}")

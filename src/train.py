
from pathlib import Path
import sys

import joblib
import pandas as pd

from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split


# -----------------------
# Model definitions
# -----------------------

models = {
    "logistic_regression": LogisticRegression(
        max_iter=1000,
        random_state=42
    ),

    "random_forest": RandomForestClassifier(
        n_estimators=200,
        random_state=42
    ),

    "balanced_random_forest": RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced",
        random_state=42
    )
}


# -----------------------
# Select dataset
# -----------------------

DATASETS = ["threat_detection", "csic2010"]

if len(sys.argv) != 2 or sys.argv[1] not in DATASETS:
    print("Usage: python src/train.py threat_detection|csic2010")
    sys.exit(1)

dataset_name = sys.argv[1]

DATA_PATH = Path("data/processed") / dataset_name / "dataset.csv"
TEST_DIR = Path("data/test") / dataset_name
MODEL_DIR = Path("models") / dataset_name

TEST_DIR.mkdir(parents=True, exist_ok=True)
MODEL_DIR.mkdir(parents=True, exist_ok=True)


# -----------------------
# Load processed dataset
# -----------------------

data = pd.read_csv(DATA_PATH)

print(f"Dataset loaded: {len(data)} events")


# -----------------------
# Separate features/label
# -----------------------

TARGET = "malicious"

X = data.drop(columns=[TARGET])
y = data[TARGET]


# -----------------------
# Create train/test split
# -----------------------

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print(f"Training events: {len(X_train)}")
print(f"Testing events: {len(X_test)}")


# -----------------------
# Save test data
# -----------------------

test_data = X_test.copy()
test_data[TARGET] = y_test

test_data.to_csv(
    TEST_DIR / "test.csv",
    index=False
)


# -----------------------
# Train models
# -----------------------

for name, model in models.items():

    print(f"Training {name} on {dataset_name}...")

    model.fit(X_train, y_train)

    model_path = MODEL_DIR / f"{name}.pkl"
    joblib.dump(model, model_path)

    print(f"Saved {model_path}")


print("Training complete.")

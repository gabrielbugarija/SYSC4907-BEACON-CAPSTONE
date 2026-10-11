
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.base import clone
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


# -----------------------
# Configuration
# -----------------------

TRAIN_PATH = Path("data/processed/training/training_data.csv")
MODEL_DIR = Path("models")
TARGET = "label"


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
# Prepare features
# -----------------------

def prepare_features(data):

    X = data.drop(
        columns=[
            TARGET,
            "attack_type",
            "malicious",
            "classification"
        ],
        errors="ignore"
    ).copy()

    # Extract lengths only from raw request text; preserve encoded features.
    raw_text_columns = {"url", "user_agent", "user-agent"}
    text_columns = [
        col for col in X.columns
        if col.lower() in raw_text_columns
        and not pd.api.types.is_numeric_dtype(X[col])
    ]

    for col in text_columns:
        length_column = f"{col}_length"
        if length_column not in X.columns:
            X[length_column] = (
                X[col].fillna("").astype(str).str.len()
            )

    # Exclude raw identifiers and high-cardinality text
    identifiers = {
        "timestamp",
        "source_ip",
        "destination_ip",
        "src_ip",
        "dst_ip",
        "dest_ip",
        "ip_address"
    }

    drop_columns = text_columns + [
        col for col in X.columns
        if col.lower() in identifiers
        or col.startswith("Unnamed:")
    ]

    X = X.drop(columns=drop_columns, errors="ignore")

    # Handle Person 1's current missing-value marker
    X = X.replace(["Unknown", "unknown", ""], np.nan)

    return X


# -----------------------
# Normalize labels
# -----------------------

def get_labels(data):

    label_mapping = {
        "0": 0,
        "normal": 0,
        "benign": 0,
        "1": 1,
        "malicious": 1,
        "attack": 1,
        "anomalous": 1,
        "anomaly": 1
    }

    if TARGET not in data.columns:
        raise ValueError(f"Missing target column: {TARGET}")

    y = (
        data[TARGET]
        .astype(str)
        .str.strip()
        .str.lower()
        .map(label_mapping)
    )

    if y.isna().any():
        raise ValueError("Unrecognized labels in dataset")

    return y.astype(int)


# -----------------------
# Determine feature types
# -----------------------

def get_feature_schema(X):

    numeric_columns = []
    categorical_columns = []
    skipped_columns = []

    for col in X.columns:

        values = X[col].dropna()

        if values.empty:
            skipped_columns.append(col)
            continue

        if pd.api.types.is_numeric_dtype(X[col]):
            numeric_columns.append(col)
            continue

        # Detect numeric columns containing "Unknown"
        converted = pd.to_numeric(values, errors="coerce")

        if converted.notna().mean() >= 0.95:
            numeric_columns.append(col)

        elif values.nunique() <= 100:
            categorical_columns.append(col)

        else:
            skipped_columns.append(col)

    return {
        "numeric": numeric_columns,
        "categorical": categorical_columns,
        "columns": numeric_columns + categorical_columns,
        "skipped": skipped_columns
    }


# -----------------------
# Apply feature schema
# -----------------------

def apply_schema(X, schema):

    missing = set(schema["columns"]) - set(X.columns)

    if missing:
        raise ValueError(f"Missing features: {sorted(missing)}")

    X = X[schema["columns"]].copy()

    for col in schema["numeric"]:
        X[col] = pd.to_numeric(X[col], errors="coerce")

    for col in schema["categorical"]:
        X[col] = X[col].map(
            lambda value: str(value)
            if pd.notna(value) else np.nan
        )

    return X


# -----------------------
# Training
# -----------------------

def main():

    data = pd.read_csv(TRAIN_PATH)

    print(f"Training events: {len(data)}")

    X = prepare_features(data)
    y = get_labels(data)

    schema = get_feature_schema(X)

    if not schema["columns"]:
        raise ValueError("No usable training features found")

    X = apply_schema(X, schema)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    # Save feature contract for evaluation
    with open(MODEL_DIR / "feature_schema.json", "w") as f:
        json.dump(schema, f, indent=2)

    print(f"Numeric features: {len(schema['numeric'])}")
    print(f"Categorical features: {len(schema['categorical'])}")
    print(f"Skipped features: {schema['skipped']}")

    # -----------------------
    # Preprocessing pipeline
    # -----------------------

    numeric_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler())
    ])

    categorical_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("encoder", OneHotEncoder(handle_unknown="ignore"))
    ])

    preprocessor = ColumnTransformer([
        ("numeric", numeric_pipeline, schema["numeric"]),
        ("categorical", categorical_pipeline, schema["categorical"])
    ])

    # -----------------------
    # Train models
    # -----------------------

    for name, model in models.items():

        print(f"\nTraining {name}...")

        pipeline = Pipeline([
            ("preprocessor", clone(preprocessor)),
            ("classifier", model)
        ])

        pipeline.fit(X, y)

        output = MODEL_DIR / f"{name}.pkl"

        joblib.dump(pipeline, output)

        print(f"Saved {output}")

    print("\nTraining complete.")


if __name__ == "__main__":
    main()

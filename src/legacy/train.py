"""Model Training Pipeline.

Trains baseline machine learning models (Logistic Regression, Random Forest,
and Balanced Random Forest) on processed network traffic data.

Steps:
    1. Loads the processed training dataset.
    2. Prepares features by extracting text lengths, filtering identifiers,
       and standardizing missing value sentinels.
    3. Normalizes target labels into binary indicators (0 for benign, 1 for malicious).
    4. Automatically infers a feature schema (numeric vs. categorical).
    5. Saves the feature schema JSON to ensure training-evaluation consistency.
    6. Constructs scikit-learn preprocessing pipelines (imputation, scaling, one-hot encoding).
    7. Fits each model pipeline and serializes the resulting artifacts with joblib.
"""

import json
from pathlib import Path
from typing import Any, Dict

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

# ---------------------------------------------------------
# Configuration Paths and Targets
# ---------------------------------------------------------

TRAIN_PATH = Path("data/processed/training/training_data.csv")
MODEL_DIR = Path("models")
TARGET = "label"

# ---------------------------------------------------------
# Model Definitions
# ---------------------------------------------------------

models = {
    "logistic_regression": LogisticRegression(
        max_iter=1000,
        random_state=42,
    ),
    "random_forest": RandomForestClassifier(
        n_estimators=200,
        random_state=42,
    ),
    "balanced_random_forest": RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced",
        random_state=42,
    ),
}


# ---------------------------------------------------------
# Feature Preparation
# ---------------------------------------------------------

def prepare_features(data: pd.DataFrame) -> pd.DataFrame:
    """Prepare feature matrix from raw/processed tabular records.

    Removes target and redundant label columns, extracts string length
    metrics from text fields, drops raw identifiers/timestamps, and replaces
    text-based missing markers ('Unknown') with standard np.nan.

    Args:
        data (pd.DataFrame): Input tabular dataset.

    Returns:
        pd.DataFrame: Cleaned feature matrix X ready for schema mapping.
    """
    # Drop known label and target columns defensively
    X = data.drop(
        columns=[
            TARGET,
            "attack_type",
            "malicious",
            "classification",
        ],
        errors="ignore",
    ).copy()

    # Extract lengths only from raw request text; preserve encoded features
    raw_text_columns = {"url", "user_agent", "user-agent"}
    text_columns = [
        col for col in X.columns
        if col.lower() in raw_text_columns
        and not pd.api.types.is_numeric_dtype(X[col])
    ]

    for col in text_columns:
        length_column = f"{col}_length"
        if length_column not in X.columns:
            X[length_column] = X[col].fillna("").astype(str).str.len()

    # Exclude raw identifiers and high-cardinality text columns
    identifiers = {
        "timestamp",
        "source_ip",
        "destination_ip",
        "src_ip",
        "dst_ip",
        "dest_ip",
        "ip_address",
    }

    drop_columns = text_columns + [
        col for col in X.columns
        if col.lower() in identifiers or col.startswith("Unnamed:")
    ]

    X = X.drop(columns=drop_columns, errors="ignore")

    # Replace missing-value string markers with standard NaN
    X = X.replace(["Unknown", "unknown", ""], np.nan)

    return X


# ---------------------------------------------------------
# Label Normalization
# ---------------------------------------------------------

def get_labels(data: pd.DataFrame) -> pd.Series:
    """Extract and normalize target labels into binary integer format (0 or 1).

    Supports common label conventions ('benign', 'normal', '0' -> 0;
    'malicious', 'attack', 'anomalous', 'anomaly', '1' -> 1).

    Args:
        data (pd.DataFrame): Dataset containing the target label column.

    Returns:
        pd.Series: Integer series of binary labels.

    Raises:
        ValueError: If the target column is missing or contains unrecognized values.
    """
    label_mapping = {
        "0": 0,
        "normal": 0,
        "benign": 0,
        "1": 1,
        "malicious": 1,
        "attack": 1,
        "anomalous": 1,
        "anomaly": 1,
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


# ---------------------------------------------------------
# Feature Schema Inference
# ---------------------------------------------------------

def get_feature_schema(X: pd.DataFrame) -> Dict[str, Any]:
    """Inspect input features to categorize columns into numeric or categorical types.

    Features that are predominantly parseable as numeric (>= 95% valid numbers)
    are classified as numeric. Columns with <= 100 unique values are classified
    as categorical. Empty or unhandled columns are skipped.

    Args:
        X (pd.DataFrame): Feature DataFrame.

    Returns:
        Dict[str, Any]: Dictionary containing 'numeric', 'categorical',
            'columns', and 'skipped' lists.
    """
    numeric_columns = []
    categorical_columns = []
    skipped_columns = []

    for col in X.columns:
        values = X[col].dropna()

        # Skip columns that contain no valid entries
        if values.empty:
            skipped_columns.append(col)
            continue

        # Native numeric dtype
        if pd.api.types.is_numeric_dtype(X[col]):
            numeric_columns.append(col)
            continue

        # Detect numeric columns that may have string sentinel values (e.g., 'Unknown')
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
        "skipped": skipped_columns,
    }


# ---------------------------------------------------------
# Feature Schema Enforcement
# ---------------------------------------------------------

def apply_schema(X: pd.DataFrame, schema: Dict[str, Any]) -> pd.DataFrame:
    """Enforce a predetermined schema on a feature DataFrame.

    Selects the required schema columns, verifies that all expected features
    are present, and casts columns to their target data types (numeric or string).

    Args:
        X (pd.DataFrame): Raw feature matrix.
        schema (Dict[str, Any]): Feature schema dictionary.

    Returns:
        pd.DataFrame: Formatted DataFrame adhering to schema types.

    Raises:
        ValueError: If any expected schema features are missing from X.
    """
    missing = set(schema["columns"]) - set(X.columns)

    if missing:
        raise ValueError(f"Missing features: {sorted(missing)}")

    # Restrict to designated schema columns
    X = X[schema["columns"]].copy()

    # Enforce numeric conversion
    for col in schema["numeric"]:
        X[col] = pd.to_numeric(X[col], errors="coerce")

    # Enforce categorical string conversion, preserving NaN
    for col in schema["categorical"]:
        X[col] = X[col].map(
            lambda value: str(value) if pd.notna(value) else np.nan
        )

    return X


# ---------------------------------------------------------
# Training Pipeline Entry Point
# ---------------------------------------------------------

def main() -> None:
    """Execute the end-to-end model training workflow."""
    # 1. Load training records
    data = pd.read_csv(TRAIN_PATH)
    print(f"Training events: {len(data)}")

    # 2. Extract features and target labels
    X = prepare_features(data)
    y = get_labels(data)

    # 3. Derive and save feature schema contract
    schema = get_feature_schema(X)

    if not schema["columns"]:
        raise ValueError("No usable training features found")

    X = apply_schema(X, schema)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    # Save feature contract for evaluation consistency
    with open(MODEL_DIR / "feature_schema.json", "w") as f:
        json.dump(schema, f, indent=2)

    print(f"Numeric features: {len(schema['numeric'])}")
    print(f"Categorical features: {len(schema['categorical'])}")
    print(f"Skipped features: {schema['skipped']}")

    # ---------------------------------------------------------
    # Preprocessing Pipelines
    # ---------------------------------------------------------

    # Numeric pipeline: median imputation followed by standard scaling
    numeric_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ])

    # Categorical pipeline: most frequent imputation followed by one-hot encoding
    categorical_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("encoder", OneHotEncoder(handle_unknown="ignore")),
    ])

    # Combined preprocessor transformer
    preprocessor = ColumnTransformer([
        ("numeric", numeric_pipeline, schema["numeric"]),
        ("categorical", categorical_pipeline, schema["categorical"]),
    ])

    # ---------------------------------------------------------
    # Train and Serialize Models
    # ---------------------------------------------------------

    for name, model in models.items():
        print(f"\nTraining {name}...")

        pipeline = Pipeline([
            ("preprocessor", clone(preprocessor)),
            ("classifier", model),
        ])

        pipeline.fit(X, y)

        output = MODEL_DIR / f"{name}.pkl"
        joblib.dump(pipeline, output)
        print(f"Saved {output}")

    print("\nTraining complete.")


if __name__ == "__main__":
    main()

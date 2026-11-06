"""Dataset Splitting Module.

Handles stratified splitting of processed network datasets into training
and testing subsets, saving the results into dedicated directory structures.
"""

import os
from pathlib import Path
import pandas as pd
from sklearn.model_selection import train_test_split


def split_dataset(df: pd.DataFrame) -> None:
    """Split dataset into stratified train and test partitions and save to disk.

    Performs a 75/25 stratified split based on the binary label column,
    re-attaches the label to each partition, and writes:
        - data/processed/training/training_data.csv
        - data/processed/test/test_data.csv

    Args:
        df (pd.DataFrame): Encoded dataset containing features and target labels.
    """
    # Separate predictors (X) from label and attack_type columns
    X = df.drop(columns=["label", "attack_type"])
    y = df["label"]

    # Stratified 75% train / 25% test split with fixed seed for reproducibility
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        random_state=42,
        test_size=0.25,
        stratify=y,
    )

    # Reconstruct training dataset with target label
    train_dataset = X_train.copy()
    train_dataset["label"] = y_train

    # Reconstruct testing dataset with target label
    test_dataset = X_test.copy()
    test_dataset["label"] = y_test

    # Resolve target output directories
    base_dir = Path(__file__).resolve().parent.parent
    training_dir = base_dir / "data/processed/training"
    test_dir = base_dir / "data/processed/test"

    # Ensure output directories exist
    os.makedirs(training_dir, exist_ok=True)
    os.makedirs(test_dir, exist_ok=True)

    # Persist processed partitions to CSV
    train_dataset.to_csv(os.path.join(training_dir, "training_data.csv"), index=False)
    test_dataset.to_csv(os.path.join(test_dir, "test_data.csv"), index=False)

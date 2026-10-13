import os
from pathlib import Path

from sklearn.model_selection import train_test_split

def split_dataset(df):
    X = df.drop(columns=['label', 'attack_type'])
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        random_state=42,
        test_size=0.25,
        stratify=y
    )

    train_dataset = X_train.copy()
    train_dataset['label'] = y_train

    test_dataset = X_test.copy()
    test_dataset['label'] = y_test

    training_dir = Path(__file__).resolve().parent.parent / "data/processed/training"
    test_dir = Path(__file__).resolve().parent.parent / "data/processed/test"

    os.makedirs(training_dir, exist_ok=True)
    os.makedirs(test_dir, exist_ok=True)

    train_dataset.to_csv(os.path.join(training_dir, "training_data.csv"), index=False)
    test_dataset.to_csv(os.path.join(test_dir, "test_data.csv"), index=False)
from pathlib import Path
import pandas as pd
from src.data_encoder import encode_features
from src.data_loader import load_csv_dataset
from src.data_splitter import split_dataset
from src.preprocessor import preprocess_dataset


def main():
    DATASET_DIR = Path(__file__).resolve().parent.parent / "data/raw"
    data_frame = load_csv_dataset(DATASET_DIR / "cybersecurity.csv")

    processed_dataset = preprocess_dataset(data_frame)

    encoded_dataset = encode_features(processed_dataset)

    split_dataset(encoded_dataset)

if __name__ == '__main__':
    main()
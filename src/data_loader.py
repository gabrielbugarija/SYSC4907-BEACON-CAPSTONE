from pathlib import Path
import pandas as pd

DATASET_DIR = Path(__file__).resolve().parent.parent / "data/raw"
df = pd.read_csv(DATASET_DIR / "cybersecurity.csv")

print("----SHAPE----")
print(df.shape)
print("----COLUMNS----")
print(df.columns)
print("----INFO----")
print(df.info())
print("-------------")

# Remove duplicate data under same column
df = df.drop_duplicates()



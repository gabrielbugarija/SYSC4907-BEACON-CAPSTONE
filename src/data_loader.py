"""Data Loader Module.

Provides utilities for reading and loading datasets from CSV files into
pandas DataFrames for downstream processing and modeling.
"""

from pathlib import Path
from typing import Union
import pandas as pd


def load_csv_dataset(path_to_file: Union[str, Path]) -> pd.DataFrame:
    """Load a CSV dataset from the specified file path into a pandas DataFrame.

    Args:
        path_to_file: File system path or string to the target CSV file.

    Returns:
        pd.DataFrame: Loaded dataset as a pandas DataFrame.
    """
    return pd.read_csv(path_to_file)

"""Data Preprocessor Module.

Provides initial preprocessing routines for raw network traffic datasets,
including deduplication and missing-value imputation with default sentinels.
"""

import pandas as pd


def preprocess_dataset(data_frame: pd.DataFrame) -> pd.DataFrame:
    """Preprocess a raw dataset by removing duplicate rows and imputing missing values.

    Args:
        data_frame (pd.DataFrame): Raw input DataFrame.

    Returns:
        pd.DataFrame: Cleaned DataFrame with duplicates dropped and NaN values
            filled with the "Unknown" sentinel string.
    """
    # Create a defensive copy of the input DataFrame
    data_frame = data_frame.copy()

    # Remove duplicate records to prevent skewed distributions
    data_frame = data_frame.drop_duplicates()

    # Impute missing values across all columns with standard "Unknown" placeholder
    for column in data_frame.columns:
        data_frame[column] = data_frame[column].fillna("Unknown")

    return data_frame

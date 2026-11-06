"""SYSC4907 BEACON Capstone - Network Intrusion Detection System.

This package contains data ingestion, preprocessing, feature engineering,
model training, and evaluation pipelines for network anomaly detection.

Modules:
    - data_loader: CSV dataset loading utilities.
    - preprocessor: Initial data cleaning and missing value handling.
    - data_encoder: Feature engineering and categorical encoding.
    - data_splitter: Stratified dataset splitting into train/test subsets.
    - train: Baseline model training (Logistic Regression, Random Forest).
    - eval: Baseline model evaluation and performance metrics export.
    - clean_cicids2017: CIC-IDS2017 dataset cleanup and standardization.
    - prepare_cicids2017_development: Development-only split preparation.
    - train_cicids2017: Fixed capture-day model training and evaluation.
    - train_cicids2017_development: Model training on development splits.
    - main: End-to-end data pipeline entry point.
"""

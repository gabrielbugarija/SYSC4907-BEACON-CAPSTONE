
def preprocess_dataset(data_frame):

    # Create a duplicate of the pandas object data
    data_frame = data_frame.copy()

    # Remove duplicate rows
    data_frame = data_frame.drop_duplicates()

    for column in data_frame.columns:
        data_frame[column] = data_frame[column].fillna("Unknown")

    return data_frame
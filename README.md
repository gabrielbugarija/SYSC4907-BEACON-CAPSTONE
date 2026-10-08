## ISSUE: CREATE DIGESTIBLE DATA INSTANCES FOR THE RANDOM FOREST MODEL
Goal: Take existing cybersecurity datasets and preprocess them for the random
forest model to digest.

# STEP-BY-STEP PLAN
1. Load the JSON files
   - data/raw/ contains the raw json datasets (csic_database.csv, cybersecurity.csv)
2. Select useful/relevant fields
3. Encode categorical columns
4. Handle missing values
5. Create a target label (malicious vs benign)
6. Split into train/test sets
7. Place processed datasets inside the data/processed/ directory for random forest model consumption

## ISSUE: CREATE DIGESTIBLE DATA INSTANCES FOR THE RANDOM FOREST MODEL
Goal: Take existing cybersecurity datasets and preprocess them for the random
forest model to digest.


## Run 
# STEP-BY-STEP PLAN
1. [x] Load the JSON files
   - data/raw/ contains the raw json datasets (csic_database.csv, cybersecurity.csv)
2. [x] Select useful/relevant fields
3. [x] Encode categorical columns
   - label encoding: "label" == 0 -> benign, "label" == 1 -> malicious
4. [x] Handle missing values
5. [x] Create a target label (malicious vs benign)
6. [x] Split into train/test sets
7. [x] Place processed datasets inside the data/processed/ directory for random forest model consumption

# PROBLEMS TO FIX (IF ANY)

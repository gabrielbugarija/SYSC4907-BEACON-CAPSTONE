"""Simulate network traffic: send flows to the BEACON worker one at a time."""

import json
import subprocess
import sys

import pandas as pd

# The model to use (your 2018 development model) and its fingerprint
MODEL = "models/cicids2018_development/balanced_random_forest.joblib"
MODEL_SHA256 = "d0b6a1b06c5fff2955d537ab518f75395174fd49c2817ff78bafa78b78d19c10"

# 1. Pick some traffic: 10 normal flows and 10 botnet flows, shuffled
data = pd.read_parquet("datasets/CSE-CIC-IDS2018/Botnet-Friday-02-03-2018_TrafficForML_CICFlowMeter.parquet")
data["Label"] = data["Label"].astype(str)
normal = data[data.Label == "Benign"].sample(10, random_state=1)
attacks = data[data.Label == "Bot"].sample(10, random_state=1)
traffic = pd.concat([normal, attacks]).sample(frac=1, random_state=1)

# 2. Start the worker. It loads the model once, then waits for flows.
worker = subprocess.Popen(
    [sys.executable, "-m", "beacon", MODEL, "--model-sha256", MODEL_SHA256],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
)

# 3. Send each flow as one line of JSON, then read back the one-line answer
for _, flow in traffic.iterrows():
    worker.stdin.write(json.dumps(flow.to_dict()) + "\n")
    worker.stdin.flush()
    answer = json.loads(worker.stdout.readline())
    if "error" in answer:
        print("ERROR:", answer["error"])
    else:
        verdict = "ALERT" if answer["flagged"] else "ok"
        print(f"label={flow['Label']:<7} score={answer['score']:.3f}  {verdict}")

  # 4. Close the connection so the worker shuts down                                                                                                                                
worker.stdin.close()                                                                                                                                                              
worker.wait()   


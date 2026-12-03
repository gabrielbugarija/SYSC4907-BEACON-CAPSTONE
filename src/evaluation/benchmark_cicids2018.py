"""Read-only model benchmark and coverage audit; never fits or saves a model.

Run from the repository root with python -m src.evaluation.benchmark_cicids2018.
Requires the prepared 2018 dataset, a matching model and the benchmark extra.
"""
import argparse
import gc
import hashlib
import json
import platform
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "Reports/cicids2018_audit"
MODEL = ROOT / "models/cicids2018_development_20261120T162758070777Z/balanced_random_forest.joblib"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, default=MODEL, help="Trusted 2018 development model.")
    parser.add_argument("--output", type=Path, default=OUT, help="Fresh benchmark output directory.")
    args = parser.parse_args()
    if not args.model.is_file():
        parser.error(f"Model bundle not found: {args.model}")
    import psutil

    split = ROOT / "datasets/cicids2018_development"
    manifest = json.loads((split / "manifest.json").read_text())
    features = manifest["features"]
    assignments = pd.read_csv(split / "assignments.csv.gz")
    args.output.mkdir(parents=True, exist_ok=False)
    samples, coverage = [], []
    # Audit one capture at a time; sample validation only, equally across captures.
    for path in sorted((ROOT / "datasets/cicids2018_cleaned").glob("*.parquet")):
        print("Auditing", path.name, flush=True)
        frame = pd.read_parquet(path, columns=features + ["source_row", "attack_type"])
        membership = assignments.loc[assignments.source_file.eq(path.name)].set_index("source_row").partition
        frame["partition"] = frame.source_row.map(membership)
        assert frame.partition.notna().all()
        values = frame[features].astype(np.float32)
        # Diagnostic 64-bit hashes, not the SHA-256 leakage exclusion policy.
        frame["fingerprint"] = pd.util.hash_pandas_object(values, index=False).to_numpy()
        for (attack, part), group in frame.groupby(["attack_type", "partition"]):
            coverage.append(dict(source_file=path.name, attack_type=attack,
                                 partition=part, rows=len(group),
                                 unique_patterns=group.fingerprint.nunique()))
        valid = frame.loc[frame.partition.eq("development_validation"), features]
        samples.append(valid.sample(n=min(1000, len(valid)), random_state=42).astype(np.float32))
        del frame, values, valid, membership
        gc.collect()
    coverage_frame = pd.DataFrame(coverage)
    coverage_frame.to_csv(args.output / "coverage_by_capture.csv", index=False)
    coverage_frame.groupby(["attack_type", "partition"]).agg(
        rows=("rows", "sum"),
        sum_capture_unique_patterns=("unique_patterns", "sum"),
        captures=("source_file", "nunique"),
    ).to_csv(args.output / "coverage_summary.csv")
    sample = pd.concat(samples, ignore_index=True).sample(frac=1, random_state=42).reset_index(drop=True)
    del assignments, samples
    gc.collect()
    proc = psutil.Process()
    digest = hashlib.sha256()
    with args.model.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    baseline = proc.memory_info().rss
    start = time.perf_counter()
    bundle = joblib.load(args.model)
    load_seconds = time.perf_counter() - start
    loaded = proc.memory_info().rss
    model = bundle["model"]
    assert bundle["features"] == features
    forest = model.named_steps["classifier"]
    forest.set_params(verbose=0)
    tree_stats = dict(trees=len(forest.estimators_),
                      total_nodes=sum(t.tree_.node_count for t in forest.estimators_),
                      median_depth=float(np.median([t.tree_.max_depth for t in forest.estimators_])),
                      maximum_depth=max(t.tree_.max_depth for t in forest.estimators_))
    print("Loaded", load_seconds, "seconds", tree_stats, flush=True)
    timings = []
    for workers in (1, 4):
        forest.set_params(n_jobs=workers)
        for size in (1, 32, 256, 1024, len(sample)):
            batch = sample.iloc[:size]
            model.predict_proba(batch)
            elapsed = []
            for repeat in range(10):
                start = time.perf_counter()
                scores = model.predict_proba(batch)
                elapsed.append(time.perf_counter() - start)
                assert scores.shape == (size, 2) and np.isfinite(scores).all()
            median = float(np.median(elapsed))
            row = dict(workers=workers, batch_size=size, repetitions=10,
                       median_batch_ms=median * 1000,
                       p95_batch_ms=float(np.percentile(elapsed, 95)) * 1000,
                       flows_per_second=size / median)
            timings.append(row)
            print(row, flush=True)
    model_path = args.model.resolve()
    result = dict(model=str(model_path.relative_to(ROOT) if model_path.is_relative_to(ROOT) else model_path),
                  model_sha256=digest.hexdigest(), model_bytes=model_path.stat().st_size, python=platform.python_version(),
                  sklearn=sklearn.__version__, logical_cpus=psutil.cpu_count(),
                  physical_cpus=psutil.cpu_count(logical=False),
                  total_ram_bytes=psutil.virtual_memory().total,
                  load_seconds=load_seconds, baseline_rss_bytes=baseline,
                  loaded_rss_bytes=loaded, load_rss_delta_bytes=loaded-baseline,
                  final_rss_bytes=proc.memory_info().rss,
                  process_peak_rss_bytes=getattr(proc.memory_info(), "peak_wset", None),
                  sample_rows=len(sample), tree_stats=tree_stats,
                  caveats=["Load follows hashing; filesystem cache may be warm.",
                           "Repeated fixed batches: warm prediction timings, not production guarantees.",
                           "Sample contains up to 1000 validation rows per capture, not prevalence weighted.",
                           "Timing includes saved preprocessing and prediction; excludes disk reads, flow extraction and queueing.",
                           "Memory is process RSS including imports and audit allocations; delta is not exact model size.",
                           "Unique patterns are per capture/attack/partition float32 hashes, not global counts."],
                  timings=timings)
    (args.output / "benchmark.json").write_text(json.dumps(result, indent=2) + "\n")
    pd.DataFrame(timings).to_csv(args.output / "timings.csv", index=False)


if __name__ == "__main__":
    main()

"""Benchmark the verified model on prepared CIC-IDS2017 flow features."""

import json
import platform
import time

import numpy as np
import pandas as pd
import psutil
import sklearn

from .cicids2017 import CLEANED
from .model_inputs import ROOT, load_recorded_model, model_features


def benchmark_calls(model, threshold, frames, repeats=50):
    """Measure prediction latency for repeated calls over prepared input frames."""
    def score(frame):
        return model.predict_proba(frame)[:, 1] >= threshold

    for frame in frames[:3]:
        score(frame)

    durations = []
    for i in range(repeats):
        frame = frames[i % len(frames)]
        start = time.perf_counter()
        score(frame)
        durations.append(time.perf_counter() - start)

    size = len(frames[0])
    return dict(
        flows_per_call=size,
        measured_calls=repeats,
        median_ms=float(np.median(durations) * 1000),
        p95_ms=float(np.percentile(durations, 95) * 1000),
        flows_per_second=size * repeats / sum(durations),
    )


def main():
    """Benchmark model loading, inference latency, and process memory use."""
    process = psutil.Process()
    mib = 1024 ** 2
    baseline = process.memory_info().rss / mib
    start = time.perf_counter()
    bundle, run = load_recorded_model()
    load_seconds = time.perf_counter() - start
    loaded = process.memory_info().rss / mib
    model = bundle["model"]
    # Keep the saved worker count, suppress per-call joblib progress messages.
    model.set_params(classifier__verbose=0)

    features = bundle["features"]
    manifest = json.loads((CLEANED / "manifest.json").read_text(encoding="utf-8"))
    parts = [
        pd.read_csv(CLEANED / entry["output_file"], usecols=features, nrows=128)
        for entry in manifest["files"]
    ]
    batch = model_features(pd.concat(parts, ignore_index=True), features)
    singles = [batch.iloc[[i]] for i in np.linspace(0, len(batch) - 1, 50, dtype=int)]
    single_result = benchmark_calls(model, bundle["threshold"], singles)
    batch_result = benchmark_calls(model, bundle["threshold"], [batch])
    memory = process.memory_info()
    if hasattr(memory, "peak_wset"):
        peak = memory.peak_wset / mib
    else:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak /= mib if platform.system() == "Darwin" else 1024

    report = dict(
        platform=platform.platform(), processor=platform.processor(), python=platform.python_version(),
        sklearn=sklearn.__version__, workers=model.get_params()["classifier__n_jobs"],
        model_sha256=run["model_sha256"], verified_load_seconds=load_seconds,
        input_selection="First 128 cleaned flows per capture; 50 evenly spaced rows for single calls.",
        timing="Prepared float32 input through predict_proba and threshold decision; warmed before timing.",
        single=single_result, batch=batch_result,
        process_memory_mib=dict(
            before_load=baseline,
            after_load=loaded,
            load_increase=loaded - baseline,
            after_scoring=memory.rss / mib,
            lifetime_peak=peak,
        ),
    )
    output = ROOT / "results/model_testing/cicids2017_benchmark.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(report, indent=2, allow_nan=False)
    output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()

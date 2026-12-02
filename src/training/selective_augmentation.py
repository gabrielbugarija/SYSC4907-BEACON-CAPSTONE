"""Prepare, fit and compare an isolated CIC-IDS2018 augmentation experiment.

Run: python -B -m src.training.selective_augmentation <output> <baseline> [--trial 2]
Use --prepare-only to prepare cached inputs before running training separately.
"""

import argparse
import gc
import json
import platform
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from src.training.train_cicids2017 import (
    ROOT,
    build_model,
    digest,
    fingerprints,
    metrics,
    score_batches,
    threshold_at_fpr,
    write_json,
)


def read(path: Path) -> dict:
    """Read experiment metadata.

    Args:
        path: JSON manifest, protocol or run record.

    Returns:
        The fields stored in the record.
    """
    return json.loads(path.read_text())


def prepare(out: Path, trial: int = 1) -> None:
    """Cache frozen 2018 partitions and selected 2017 training examples.

    Args:
        out: Fresh experiment output directory.
        trial: Selection policy, including bot, DDoS and SSH examples for trial 2.

    Writes:
        Capture-level feature arrays, row fingerprints and metadata under cache/.
        prepared.json records partition counts and feature order. The selection
        ledger identifies each 2017 training row added to the 2018 data.

    Raises:
        ValueError: An input hash, feature order or row assignment fails validation.
        FileExistsError: The output cache already exists.
    """
    cache = out / "cache"
    cache.mkdir(parents=True)
    features = read(ROOT / "datasets/cicids2018_development/manifest.json")["features"]
    selected, counts, sources = [], [], {}
    for year in (2018, 2017):
        data = ROOT / f"datasets/cicids{year}_cleaned"
        split = ROOT / f"datasets/cicids{year}_development"
        spec = read(split / "manifest.json")
        clean = read(data / "manifest.json")
        if [f for f in spec["features"] if f != "destination_port"] != features:
            raise ValueError("Incompatible predictor order")
        sources[str(year)] = digest(split / "manifest.json")
        if (
            digest(split / "assignments.csv.gz") != spec["assignments_sha256"]
            or digest(data / "manifest.json") != spec["source_manifest_sha256"]
        ):
            raise ValueError("Input manifest mismatch")
        membership = pd.read_csv(
            split / "assignments.csv.gz",
            usecols=["source_file", "source_row", "attack_type", "partition"],
        )
        for idx, entry in enumerate(clean["files"]):
            name = entry["source_file"]
            path = data / entry["output_file"]
            if digest(path) != entry["output_sha256"]:
                raise ValueError(f"Changed input {path}")
            members = membership.loc[membership.source_file.eq(name)]
            train = members.loc[members.partition.eq("train")]
            if year == 2017:
                parts = []
                selection = [
                    ("benign", 2000),
                    ("port_scan", 12000),
                    ("ftp_brute_force", None),
                    ("dos_slowhttptest", None),
                ]
                if trial == 2:
                    selection += [("bot", None), ("ddos", 12000), ("ssh_brute_force", None)]
                for attack, cap in selection:
                    rows = train.loc[train.attack_type.eq(attack)]
                    parts.append(
                        rows.sample(min(cap, len(rows)), random_state=42)
                        if cap is not None
                        else rows
                    )
                train = pd.concat(parts).sort_values("source_row")
                selected.append(train)
            keep = pd.concat([train, members.loc[members.partition.eq("development_validation")]])
            cols = features + ["source_row", "attack_type"]
            frame = (
                pd.read_parquet(path, columns=cols)
                if year == 2018
                else pd.read_csv(path, usecols=cols, dtype=dict.fromkeys(features, np.float32))
            )
            frame = keep.merge(frame, on=["source_row", "attack_type"], validate="one_to_one")
            if len(frame) != len(keep):
                raise ValueError("Assignment mismatch")
            for part, block in frame.groupby("partition"):
                stem = f"{year}_{idx:02}_{part}"
                x = block[features].to_numpy(dtype=np.float32)
                np.save(cache / (stem + ".npy"), x)
                np.save(cache / (stem + ".hash.npy"), fingerprints(x))
                meta = block[["source_file", "source_row", "attack_type"]]
                meta.to_parquet(cache / (stem + ".parquet"), index=False)
                counts.append(dict(stem=stem, rows=len(meta)))
            print("Prepared", name, flush=True)
    pd.concat(selected).to_csv(out / "2017_selection.csv.gz", index=False)
    write_json(out / "prepared.json", dict(features=features, sources=sources, counts=counts))


def fit(out: Path) -> None:
    """Fit the class-weighted forest using cached training partitions.

    Args:
        out: Experiment directory populated by prepare().

    Writes:
        candidate.joblib contains the fitted pipeline and ordered features.
        fit.json records the row count, elapsed time and artifact hash.

    Raises:
        FileExistsError: A candidate model already exists in this directory.
    """
    if (out / "candidate.joblib").exists():
        raise FileExistsError("Candidate already exists. Preserve it before starting another fit.")
    prep = read(out / "prepared.json")
    features = prep["features"]
    files = sorted((out / "cache").glob("*_train.npy"))
    count = sum(item["rows"] for item in prep["counts"] if item["stem"].endswith("_train"))
    x = np.empty((count, len(features)), dtype=np.float32)
    y = np.empty(count, dtype=np.uint8)
    pos = 0
    for path in files:
        print(f"Loading {path.name} ({pos:,}/{count:,} rows loaded)", flush=True)
        block = np.load(path, mmap_mode="r")
        end = pos + len(block)
        x[pos:end] = block
        y[pos:end] = pd.read_parquet(
            path.with_suffix(".parquet"), columns=["attack_type"]
        ).attack_type.ne("benign")
        pos = end
    assert pos == count
    model = build_model(features)
    model.set_params(classifier__n_jobs=4, classifier__verbose=2)
    start = time.perf_counter()
    print(f"Training on {count:,} flows", flush=True)
    model.fit(pd.DataFrame(x, columns=features, copy=False), y)
    del x, y
    gc.collect()
    print("Training finished. Compressing and saving candidate.joblib", flush=True)
    # Threshold is finalized separately after comparing development scores.
    joblib.dump(
        dict(model=model, features=features, split_sources=prep["sources"]),
        out / "candidate.joblib",
        compress=3,
    )
    write_json(
        out / "fit.json",
        dict(
            rows=count,
            seconds=time.perf_counter() - start,
            model_sha256=digest(out / "candidate.joblib"),
        ),
    )


def evaluate(out: Path, baseline: Path) -> None:
    """Compare saved models on matching development flows after overlap exclusion.

    Args:
        out: Prepared experiment directory containing the saved candidate.
        baseline: Path to the reference model bundle and its selected threshold.

    Writes:
        evaluation_counts.csv records how many validation rows survive the
        training-overlap check. comparison.csv reports both models on those
        rows, by year and attack type. speed.csv records local batch timings.
        decision_policy.json binds the threshold selected on 2018 development
        data to the candidate's recorded model hash.

    Raises:
        ValueError: A saved model's feature order differs from the prepared data.
    """
    cache = out / "cache"
    features = read(out / "prepared.json")["features"]
    seen = np.unique(np.concatenate([np.load(p) for p in cache.glob("*_train.hash.npy")]))
    data, metas, exclusions = [], [], []
    for p in sorted(cache.glob("*_development_validation.npy")):
        meta = pd.read_parquet(p.with_suffix(".parquet"))
        keep = ~np.isin(np.load(p.with_suffix(".hash.npy")), seen)
        meta["year"] = int(p.name[:4])
        for attack, idx in meta.groupby("attack_type").groups.items():
            exclusions.append(
                dict(
                    year=int(p.name[:4]),
                    capture=meta.source_file.iloc[0],
                    attack=attack,
                    before=len(idx),
                    retained=int(keep[idx].sum()),
                )
            )
        metas.append(meta.loc[keep])
        data.append(np.load(p, mmap_mode="r")[keep])
    del seen
    x = np.concatenate(data)
    del data
    meta = pd.concat(metas, ignore_index=True)
    y = meta.attack_type.ne("benign").to_numpy(dtype=np.uint8)
    pd.DataFrame(exclusions).to_csv(out / "evaluation_counts.csv", index=False)
    summary, speed = [], []
    rng = np.random.default_rng(42)
    batch = pd.DataFrame(x[rng.choice(len(x), 1024, replace=False)], columns=features)
    for name, path in (("baseline", baseline), ("candidate", out / "candidate.joblib")):
        start = time.perf_counter()
        bundle = joblib.load(path)
        load = time.perf_counter() - start
        if features != bundle["features"]:
            raise ValueError("Saved feature contract mismatch")
        model = bundle["model"]
        model.set_params(classifier__verbose=0, classifier__n_jobs=4)
        model.predict_proba(batch)
        times = []
        for _ in range(10):
            start = time.perf_counter()
            model.predict_proba(batch)
            times.append(time.perf_counter() - start)
        speed.append(
            dict(
                model=name,
                bytes=path.stat().st_size,
                load_seconds=load,
                median_ms_1024=float(np.median(times) * 1000),
                nodes=sum(t.tree_.node_count for t in model.named_steps["classifier"].estimators_),
            )
        )
        scores = score_batches(model, x, features)
        base_year = meta.year.eq(2018)
        cutoff = (
            bundle["threshold"]
            if name == "baseline"
            else threshold_at_fpr(y[base_year], scores[base_year])
        )
        for policy, pred in (("default", scores > 0.5), ("selected", scores >= cutoff)):
            for year, group in meta.groupby("year"):
                for attack, idx in [
                    ("all", group.index),
                    *group.groupby("attack_type").groups.items(),
                ]:
                    summary.append(
                        dict(
                            model=name,
                            year=int(year),
                            policy=policy,
                            threshold=0.5 if policy == "default" else cutoff,
                            attack=attack,
                            rows=len(idx),
                            **metrics(y[idx], pred[idx], scores[idx]),
                        )
                    )
        del model, bundle
        gc.collect()
    pd.DataFrame(summary).to_csv(out / "comparison.csv", index=False)
    pd.DataFrame(speed).to_csv(out / "speed.csv", index=False)
    write_json(
        out / "decision_policy.json",
        dict(
            threshold=cutoff,
            decision_rule="score >= threshold",
            evaluation="development only",
            model_sha256=read(out / "fit.json")["model_sha256"],
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--trial", type=int, choices=[1, 2], default=1)
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    baseline_hash = digest(args.baseline)
    write_json(
        args.output / "protocol.json",
        dict(
            baseline=str(args.baseline),
            baseline_sha256=baseline_hash,
            script_sha256=digest(Path(__file__)),
            sklearn=sklearn.__version__,
            python=platform.python_version(),
            forest="200 trees, balanced weights, seed 42, 4 workers",
            primary="fixed threshold 0.5, same retained development flows for both models",
            secondary="baseline saved cutoff, candidate <=1% 2018 development FPR",
            trial=args.trial,
            caps_per_2017_capture=dict(
                benign=2000, port_scan=12000, ddos=12000 if args.trial == 2 else 0
            ),
            use_all=["ftp_brute_force", "dos_slowhttptest"]
            + (["bot", "ssh_brute_force"] if args.trial == 2 else []),
        ),
    )
    prepare(args.output, trial=args.trial)
    if args.prepare_only:
        raise SystemExit(0)
    fit(args.output)
    evaluate(args.output, args.baseline)
    if digest(args.baseline) != baseline_hash:
        raise ValueError("Baseline artifact changed")
    write_json(args.output / "run.json", dict(status="complete", baseline_sha256=baseline_hash))

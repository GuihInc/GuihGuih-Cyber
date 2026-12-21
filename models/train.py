"""Reproducible training of the local PE classifier on an EMBER2024 sample (offline, development only).

Inputs: the folder written by ``fetch_sample.py`` (raw EMBER2024 features + MANIFEST.json).
Outputs: model.txt (LightGBM), metrics.json and train_config.json in ``--out``.

Splits are temporal and never mixed: ``train`` = earlier train weeks, ``validation`` = the LAST sampled
train week (threshold calibration only), ``test`` = later weeks from the official test split, and the
official ``challenge`` set (malware that antivirus engines initially missed). Random seeds, library
versions, data hashes and the full parameter set are written next to the model.

Run:  python models/train.py --data data/ember2024-sample --out build/model-sample [--target-fpr 0.001]
Needs the packages in models/requirements-train.txt. These scripts are NOT shipped inside the application.
"""

import argparse
import json
import multiprocessing as mp
import platform
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from guihguih_cyber.pe_features import FEATURE_VERSION, PEFeatureExtractor  # noqa: E402

PARAMS = {
    "objective": "binary",
    "learning_rate": 0.05,
    "num_leaves": 63,
    "min_data_in_leaf": 50,
    "feature_fraction": 0.5,
    "bagging_fraction": 0.8,
    "bagging_freq": 1,
    "lambda_l2": 1.0,
    "max_bin": 255,
    "verbosity": -1,
    "force_row_wise": True,
    "deterministic": True,
    "num_threads": 4,
}
AUTHENTICODE_KEYS = ("num_certs", "self_signed", "empty_program_name", "no_countersigner", "parse_error", "chain_max_depth", "latest_signing_time", "signing_time_diff")
_extractor: PEFeatureExtractor | None = None


def _vectorize(line: bytes):
    global _extractor
    if _extractor is None:
        _extractor = PEFeatureExtractor()
    raw = json.loads(line)
    auth = raw.get("authenticode") or {}
    return (
        _extractor.process_raw_features(raw),
        int(raw["label"]),
        raw.get("file_type", "?"),
        np.array([auth.get(k, 0) for k in AUTHENTICODE_KEYS], dtype=np.float32),
    )


def load(files: list[Path], pool) -> dict:
    X, y, types, auth, weeks = [], [], [], [], []
    for path in files:
        week = path.name.split("__", 1)[1][:10]
        with path.open("rb") as handle:
            for vector, label, file_type, a in pool.imap(_vectorize, (line for line in handle if line.strip()), chunksize=64):
                X.append(vector)
                y.append(label)
                types.append(file_type)
                auth.append(a)
                weeks.append(week)
    return {"X": np.vstack(X), "y": np.array(y), "type": np.array(types), "auth": np.vstack(auth), "week": np.array(weeks)}


def tpr_at_fpr(y, s, fpr):
    benign, malicious = s[y == 0], s[y == 1]
    threshold = float(np.quantile(benign, 1 - fpr))
    return float((malicious > threshold).mean()), threshold


def summarize(y, s, threshold):
    from sklearn.metrics import average_precision_score, roc_auc_score

    pred = s >= threshold
    return {
        "rows": int(len(y)),
        "benign": int((y == 0).sum()),
        "malicious": int((y == 1).sum()),
        "roc_auc": float(roc_auc_score(y, s)),
        "average_precision": float(average_precision_score(y, s)),
        "tpr_at_fpr_0.1pct": tpr_at_fpr(y, s, 0.001)[0],
        "tpr_at_fpr_1pct": tpr_at_fpr(y, s, 0.01)[0],
        "at_chosen_threshold": {"threshold": threshold, "fpr": float(pred[y == 0].mean()), "tpr": float(pred[y == 1].mean())},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--target-fpr", type=float, default=0.001, help="false positive rate on VALIDATION benign files used to pick the threshold")
    parser.add_argument("--rounds", type=int, default=600)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--ablation", action="store_true", help="also train with the 8 Authenticode dimensions the app does not compute")
    args = parser.parse_args()

    import lightgbm as lgb

    manifest = json.loads((args.data / "MANIFEST.json").read_text())
    files = [e for e in manifest["files"] if e["type"] in ("Win32", "Win64", "all")]
    by_split = {s: sorted(args.data / e["file"] for e in files if e["split"] == s) for s in ("train", "test", "challenge")}
    train_weeks = sorted({p.name.split("__", 1)[1][:10] for p in by_split["train"]})
    val_week = train_weeks[-1]
    train_files = [p for p in by_split["train"] if val_week not in p.name]
    val_files = [p for p in by_split["train"] if val_week in p.name]
    print(f"train weeks {train_weeks[:-1]} | validation week {val_week} | test files {len(by_split['test'])}", flush=True)

    with mp.get_context("fork" if sys.platform != "win32" else "spawn").Pool(4) as pool:
        data = {name: load(group, pool) for name, group in (("train", train_files), ("validation", val_files), ("test", by_split["test"]), ("challenge", by_split["challenge"]))}
    for name, d in data.items():
        print(f"{name}: {d['X'].shape} malicious={int(d['y'].sum())}", flush=True)

    def fit(extra: bool):
        def cols(d):
            return np.hstack([d["X"], d["auth"]]) if extra else d["X"]

        params = {**PARAMS, "seed": args.seed, "bagging_seed": args.seed, "feature_fraction_seed": args.seed, "data_random_seed": args.seed}
        train_set = lgb.Dataset(cols(data["train"]), data["train"]["y"], free_raw_data=False)
        valid_set = lgb.Dataset(cols(data["validation"]), data["validation"]["y"], reference=train_set)
        booster = lgb.train(params, train_set, num_boost_round=args.rounds, valid_sets=[valid_set], callbacks=[lgb.early_stopping(40, verbose=False)])
        return booster, {n: booster.predict(cols(d), num_iteration=booster.best_iteration) for n, d in data.items()}, params

    booster, scores, params = fit(False)
    threshold = float(np.quantile(scores["validation"][data["validation"]["y"] == 0], 1 - args.target_fpr))
    metrics = {"best_iteration": int(booster.best_iteration), "threshold": threshold, "target_fpr_on_validation": args.target_fpr}
    for name in ("validation", "test"):
        metrics[name] = summarize(data[name]["y"], scores[name], threshold)
    for kind in ("Win32", "Win64"):
        mask = data["test"]["type"] == kind
        metrics[f"test_{kind}"] = summarize(data["test"]["y"][mask], scores["test"][mask], threshold)
    metrics["test_by_week"] = {}
    for week in sorted(set(data["test"]["week"])):
        mask = data["test"]["week"] == week
        metrics["test_by_week"][week] = summarize(data["test"]["y"][mask], scores["test"][mask], threshold)["at_chosen_threshold"]
    challenge = scores["challenge"]
    metrics["challenge"] = {"rows": int(len(challenge)), "detection_rate_at_threshold": float((challenge >= threshold).mean()), "note": "all rows are malware that antivirus engines initially missed"}
    if args.ablation:
        _, ablation_scores, _ = fit(True)
        metrics["ablation_with_authenticode"] = summarize(data["test"]["y"], ablation_scores["test"], threshold)
    top = sorted(zip(booster.feature_importance("gain"), range(data["train"]["X"].shape[1]), strict=True), reverse=True)[:15]
    metrics["top_feature_gain_indices"] = [[int(i), float(g)] for g, i in top]

    args.out.mkdir(parents=True, exist_ok=True)
    booster.save_model(str(args.out / "model.txt"), num_iteration=booster.best_iteration)
    (args.out / "metrics.json").write_text(json.dumps(metrics, indent=2, sort_keys=True))
    (args.out / "train_config.json").write_text(
        json.dumps(
            {
                "feature_version": FEATURE_VERSION,
                "n_features": int(data["train"]["X"].shape[1]),
                "params": params,
                "seed": args.seed,
                "rounds_requested": args.rounds,
                "dataset_manifest": manifest,
                "rows": {k: int(len(v["y"])) for k, v in data.items()},
                "split": {"train_weeks": train_weeks[:-1], "validation_week": val_week},
                "versions": {"python": platform.python_version(), "numpy": np.__version__, "lightgbm": lgb.__version__},
            },
            indent=2,
            sort_keys=True,
        )
    )
    print(json.dumps({k: metrics[k] for k in ("best_iteration", "threshold", "test", "challenge")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

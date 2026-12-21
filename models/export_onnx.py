"""Convert a trained LightGBM model to ONNX, prove the two agree on real rows, and write the manifest.

Writes ``model.onnx`` and ``manifest.json`` into ``--bundle``. Sign it afterwards with ``models/sign.py``.
The bundle is only used by the application once ``manifest.sig`` verifies against a key the user trusts.

Run: python models/export_onnx.py --model build/model-sample --data data/ember2024-sample --bundle build/bundle
"""

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from guihguih_cyber.model_bundle import SCHEMA  # noqa: E402
from guihguih_cyber.pe_features import FEATURE_VERSION, PEFeatureExtractor  # noqa: E402

MAX_PARITY_DIFF = 1e-4


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", required=True, type=Path, help="folder written by train.py")
    parser.add_argument("--data", required=True, type=Path, help="folder written by fetch_sample.py (rows used for the parity check)")
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--name", default="ember2024-lgbm-sample-v1")
    parser.add_argument("--status", choices=["sample", "validated"], default="sample", help="'validated' only after the acceptance criteria in docs/AI.md are met")
    parser.add_argument("--parity-rows", type=int, default=1500)
    args = parser.parse_args()

    import lightgbm as lgb
    import onnxmltools
    import onnxruntime as ort
    from onnxmltools.convert.common.data_types import FloatTensorType

    config = json.loads((args.model / "train_config.json").read_text())
    metrics = json.loads((args.model / "metrics.json").read_text())
    dim = PEFeatureExtractor().dim
    if config["feature_version"] != FEATURE_VERSION or config["n_features"] != dim:
        raise SystemExit("The model was trained on a different feature set than this code computes.")

    booster = lgb.Booster(model_file=str(args.model / "model.txt"))
    onnx_model = onnxmltools.convert_lightgbm(booster, initial_types=[("input", FloatTensorType([None, dim]))], zipmap=False, target_opset=15)
    args.bundle.mkdir(parents=True, exist_ok=True)
    model_path = args.bundle / "model.onnx"
    model_path.write_bytes(onnx_model.SerializeToString())

    # Parity on real rows from the test split: ONNX Runtime must reproduce LightGBM.
    extractor = PEFeatureExtractor()
    rows = []
    for entry in config["dataset_manifest"]["files"]:
        if entry["split"] != "test":
            continue
        with (args.data / entry["file"]).open("rb") as handle:
            for line in handle:
                rows.append(extractor.process_raw_features(json.loads(line)))
                if len(rows) >= args.parity_rows:
                    break
        if len(rows) >= args.parity_rows:
            break
    X = np.vstack(rows)
    session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    onnx_scores = session.run(["probabilities"], {"input": X})[0][:, 1]
    diff = float(np.abs(onnx_scores - booster.predict(X)).max())
    print(f"parity on {len(X)} real rows: max |onnx - lightgbm| = {diff:.2e}")
    if diff > MAX_PARITY_DIFF:
        raise SystemExit(f"ONNX output differs from LightGBM by {diff} (> {MAX_PARITY_DIFF}); refusing to write a manifest.")

    test = metrics["test"]
    dataset = config["dataset_manifest"]
    manifest = {
        "schema": SCHEMA,
        "name": args.name,
        "status": args.status,
        "model_file": "model.onnx",
        "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "feature_version": FEATURE_VERSION,
        "n_features": dim,
        "threshold": metrics["threshold"],
        "dataset": {
            "name": dataset["dataset"],
            "revision": dataset["revision"],
            "license": dataset["license"],
            "source": f"https://huggingface.co/datasets/{dataset['dataset']}",
            "file_types": ["Win32", "Win64"],
            "rows": config["rows"],
            "rows_per_week_per_type": dataset["rows_per_week_per_type"],
            "benign_share_in_sample": "about 50 percent; real machines are almost entirely benign, so precision in practice is far lower than these rates suggest",
        },
        "metrics": {
            "test_roc_auc": test["roc_auc"],
            "test_tpr_at_chosen_threshold": test["at_chosen_threshold"]["tpr"],
            "test_fpr_at_chosen_threshold": test["at_chosen_threshold"]["fpr"],
            "challenge_detection_rate": metrics["challenge"]["detection_rate_at_threshold"],
            "target_fpr_on_validation": metrics["target_fpr_on_validation"],
            "onnx_parity_max_abs_diff": diff,
        },
        "training": {"seed": config["seed"], "versions": config["versions"], "split": config["split"], "best_iteration": metrics["best_iteration"]},
        "created_at": datetime.now(UTC).isoformat(),
        "notes": "Trained on a small temporal sample of EMBER2024 (Win32/Win64). Labels come from VirusTotal detections. Not validated against local legitimate software.",
    }
    (args.bundle / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print("wrote", args.bundle / "manifest.json", "- now sign it with models/sign.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())

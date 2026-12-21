"""The false-alarm measuring tool (models/measure_fp.py): statistics, traversal limits, failures never counted as clean."""

import importlib.util
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

_spec = importlib.util.spec_from_file_location("measure_fp", Path(__file__).resolve().parents[1] / "models" / "measure_fp.py")
assert _spec and _spec.loader
measure_fp = importlib.util.module_from_spec(_spec)
sys.modules["measure_fp"] = measure_fp
_spec.loader.exec_module(measure_fp)

BUNDLE = SimpleNamespace(threshold=0.9, name="fake-model")


class FakeEngine:
    """Scores by file name: high_* score 0.95, boom_* raise, text_* are outside the model, the rest 0.1."""

    def score(self, handle, size, cancel=None):
        name = os.path.basename(handle.name)
        if name.startswith("boom"):
            raise RuntimeError("parser died")
        if name.startswith("text"):
            return None
        return (0.95 if name.startswith("high") else 0.1), BUNDLE


def make_tree(root: Path) -> None:
    (root / "sub").mkdir(parents=True)
    for name in ("a.exe", "b.dll", "high_c.exe", "boom.exe", "text.exe", "readme.txt"):
        (root / name).write_bytes(b"MZ" + name.encode() * 40)
    (root / "sub" / "d.sys").write_bytes(b"MZ" + b"d" * 100)


def test_wilson_upper_bound_is_conservative_for_small_samples():
    assert measure_fp.wilson_upper(0, 0) == 1.0
    assert measure_fp.wilson_upper(0, 13) == pytest.approx(0.2281, abs=1e-3)  # zero hits in 13 files still allows ~23%
    assert measure_fp.wilson_upper(0, 10000) < 0.0005
    assert measure_fp.wilson_upper(5, 10) > 0.5


def test_measure_counts_flagged_skipped_and_errors_separately(tmp_path):
    make_tree(tmp_path)
    report = measure_fp.measure(FakeEngine(), [tmp_path])
    assert report["evaluated"] == 4  # a, b, high_c, d
    assert report["flagged_at_model_threshold"] == 1 and report["false_alarm_rate"] == 0.25
    assert report["not_evaluated_not_pe_or_out_of_size"] == 1
    assert report["errors"] == {"RuntimeError": 1}  # a failure is reported, never silently clean
    assert report["highest_scores"][0]["path"].endswith("high_c.exe") and len(report["highest_scores"][0]["sha256"]) == 64
    assert report["false_alarm_rate_upper_95"] > report["false_alarm_rate"]


def test_measure_ignores_non_pe_extensions_and_symlinks(tmp_path):
    make_tree(tmp_path)
    outside = tmp_path.parent / (tmp_path.name + "-outside")
    outside.mkdir()
    (outside / "x.exe").write_bytes(b"MZ" + b"x" * 100)
    try:
        os.symlink(outside, tmp_path / "linked-dir")
        os.symlink(outside / "x.exe", tmp_path / "linked.exe")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    names = {p.name for p in measure_fp.iter_candidates([tmp_path], measure_fp.PE_SUFFIXES)}
    assert "x.exe" not in names and "linked.exe" not in names and "readme.txt" not in names
    assert {"a.exe", "d.sys"} <= names


def test_max_files_limits_the_walk(tmp_path):
    make_tree(tmp_path)
    assert measure_fp.measure(FakeEngine(), [tmp_path], max_files=2)["evaluated"] <= 2


def test_empty_input_reports_unknown_not_zero(tmp_path):
    report = measure_fp.measure(FakeEngine(), [tmp_path])
    assert report["evaluated"] == 0 and report["false_alarm_rate"] is None and report["false_alarm_rate_upper_95"] == 1.0

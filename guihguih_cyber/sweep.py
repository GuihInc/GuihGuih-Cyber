"""The sweep ("vassoura"): move detected files into the reversible, encrypted quarantine.

It never acts on its own. ``plan_sweep`` lists candidates from a scan report; the caller shows
them, the user picks and confirms, and only then ``run_sweep`` moves each file. A file goes only
if it is still the exact content that was flagged. Trusted (allowlisted) hashes are never offered.
Every move is audited and can be undone from the quarantine page.
"""

import os
from dataclasses import dataclass, field

from .quarantine import Quarantine, QuarantineError
from .storage import HistoryStore

# Findings from signature engines are reliable enough to be pre-selected; built-in heuristics are not.
SIGNATURE_PREFIXES = ("CLAMAV:", "DEFENDER:", "EXTERNAL:", "DEMO-EICAR")


@dataclass
class SweepTarget:
    path: str
    sha256: str
    rules: list[str]
    preselected: bool


@dataclass
class SweepPlan:
    targets: list[SweepTarget] = field(default_factory=list)
    skipped_allowlisted: int = 0
    skipped_missing: int = 0
    skipped_no_hash: int = 0  # e.g. files only Defender reported: nothing to verify against


@dataclass
class SweepResult:
    moved: list[str] = field(default_factory=list)
    copied_only: list[tuple[str, str]] = field(default_factory=list)  # (path, why the original stayed)
    failed: list[tuple[str, str]] = field(default_factory=list)


def plan_sweep(store: HistoryStore, report: dict) -> SweepPlan:
    plan = SweepPlan()
    allowed = store.allowed_hashes()
    for item in report.get("files", []):
        if item.get("status") != "finding":
            continue
        if not item.get("sha256"):
            plan.skipped_no_hash += 1
            continue
        if item["sha256"].lower() in allowed:
            plan.skipped_allowlisted += 1
            continue
        if not os.path.isfile(item["path"]) or os.path.islink(item["path"]):
            plan.skipped_missing += 1
            continue
        rules = [f["rule_id"] for f in item["findings"]]
        plan.targets.append(SweepTarget(item["path"], item["sha256"], rules, any(r.startswith(SIGNATURE_PREFIXES) for r in rules)))
    return plan


def run_sweep(quarantine: Quarantine, targets: list[SweepTarget], *, confirmed: bool) -> SweepResult:
    if not confirmed:
        raise QuarantineError("Confirmação explícita necessária")
    result = SweepResult()
    for target in targets:
        try:
            row = quarantine.quarantine_copy(target.path, confirmed=True, remove_original=True, expected_sha256=target.sha256)
        except QuarantineError as exc:
            result.failed.append((target.path, str(exc)))
            continue
        except OSError as exc:
            result.failed.append((target.path, f"{type(exc).__name__}: {exc}"))
            continue
        if row["original_removed"]:
            result.moved.append(target.path)
        else:
            result.copied_only.append((target.path, "a cópia foi guardada, mas o original não pôde ser removido (em uso, sem permissão ou alterado)"))
    return result

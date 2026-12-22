"""The headline state shown on the overview, computed only from what really happened (the latest recorded scan).

It never says "protected": this app checks when asked and has no real-time protection, and "no findings" only
means that the rules and engines used found nothing.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

STALE_AFTER_DAYS = 7


@dataclass(frozen=True)
class OverviewStatus:
    level: str  # none | ok | attention | warn
    title: str
    detail: str


def _ago(then: datetime, now: datetime) -> str:
    seconds = max(0, int((now - then).total_seconds()))
    if seconds < 3600:
        return "há poucos minutos" if seconds < 600 else f"há {seconds // 60} min"
    if seconds < 86400:
        return f"há {seconds // 3600} h"
    days = seconds // 86400
    return "há 1 dia" if days == 1 else f"há {days} dias"


def overview_status(latest_scan: dict | None, now: datetime | None = None) -> OverviewStatus:
    now = now or datetime.now(UTC)
    if not latest_scan:
        return OverviewStatus("none", "Nenhuma verificação ainda", "Faça a primeira verificação para ver o estado dos seus arquivos.")
    try:
        then = datetime.fromisoformat(latest_scan["started_at"])
        if then.tzinfo is None:
            then = then.replace(tzinfo=UTC)
    except (KeyError, TypeError, ValueError):
        then = now
    when = _ago(then, now)
    files, findings = int(latest_scan.get("files_scanned") or 0), int(latest_scan.get("findings") or 0)
    files_text = f"{files:,}".replace(",", ".")
    if findings:
        plural = "achado" if findings == 1 else "achados"
        return OverviewStatus(
            "warn",
            f"{findings} {plural} para revisar",
            f"Na última verificação ({when}). Abra Verificação para ver cada arquivo; um achado pode ser falso positivo, confira antes de agir.",
        )
    if latest_scan.get("cancelled"):
        return OverviewStatus("attention", "A última verificação foi cancelada", f"Ela parou {when} depois de {files_text} arquivos; o resto não foi verificado.")
    if (now - then).days >= STALE_AFTER_DAYS:
        return OverviewStatus("attention", f"Última verificação {when}", "Faz tempo desde a última verificação; vale fazer outra.")
    return OverviewStatus(
        "ok",
        "Sem achados na última verificação",
        f"{files_text} arquivos verificados {when}. Isso não garante que o computador esteja livre de ameaças: vale só para as regras e motores usados.",
    )

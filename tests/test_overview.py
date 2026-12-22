"""The overview headline is computed from real scans only and never claims protection."""

from datetime import UTC, datetime, timedelta

from guihguih_cyber.overview_status import overview_status

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


def scan(**kw):
    base = {"started_at": (NOW - timedelta(hours=3)).isoformat(), "files_scanned": 184233, "findings": 0, "cancelled": 0}
    return {**base, **kw}


def test_no_scan_is_neutral_and_asks_for_the_first_one():
    status = overview_status(None, NOW)
    assert status.level == "none" and "ainda" in status.title


def test_clean_scan_says_findings_not_safety():
    status = overview_status(scan(), NOW)
    assert status.level == "ok" and status.title == "Sem achados na última verificação"
    assert "184.233 arquivos" in status.detail and "não garante" in status.detail
    assert "protegido" not in (status.title + status.detail).lower()


def test_findings_win_over_everything_and_warn_about_false_positives():
    status = overview_status(scan(findings=1, cancelled=1, started_at=(NOW - timedelta(days=30)).isoformat()), NOW)
    assert status.level == "warn" and status.title == "1 achado para revisar" and "falso positivo" in status.detail
    assert overview_status(scan(findings=4), NOW).title == "4 achados para revisar"


def test_cancelled_and_stale_scans_need_attention():
    assert overview_status(scan(cancelled=1), NOW).level == "attention"
    old = overview_status(scan(started_at=(NOW - timedelta(days=11)).isoformat()), NOW)
    assert old.level == "attention" and "há 11 dias" in old.title


def test_garbled_timestamp_does_not_crash():
    assert overview_status(scan(started_at="lixo"), NOW).level == "ok"

import sys
import time

import pytest

from guihguih_cyber.monitor import DEBOUNCE_SECONDS, MODE_EVENTS, MODE_POLLING, MODE_STOPPED, FolderMonitor


def wait_for(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return condition()


@pytest.fixture
def watched(tmp_path):
    folder = tmp_path / "watched"
    folder.mkdir()
    return folder


@pytest.fixture
def seen():
    return []


def make_monitor(seen, folder, **kwargs):
    monitor = FolderMonitor(lambda path: seen.append(path.name), **kwargs)
    monitor.add_folder(folder)
    return monitor


def test_events_mode_reports_a_new_file_without_polling(watched, seen):
    monitor = make_monitor(seen, watched, interval=60)  # a polling pass would take a minute
    monitor.start()
    try:
        assert monitor.mode == MODE_EVENTS
        assert "eventos do sistema" in monitor.describe()
        (watched / "novo.txt").write_text("x")
        assert wait_for(lambda: "novo.txt" in seen)
    finally:
        monitor.stop()
    assert monitor.mode == MODE_STOPPED
    assert not monitor.active


def test_events_mode_reports_modified_moved_and_nested_files(watched, seen):
    existing = watched / "existente.txt"
    existing.write_text("antes")
    monitor = make_monitor(seen, watched, interval=60)
    monitor.start()
    try:
        assert "existente.txt" not in seen  # existing files are not "new"
        existing.write_text("depois")
        assert wait_for(lambda: "existente.txt" in seen)

        outside = watched.parent / "fora.txt"
        outside.write_text("x")
        outside.rename(watched / "movido.txt")
        assert wait_for(lambda: "movido.txt" in seen)

        nested = watched / "sub" / "dir"
        nested.mkdir(parents=True)
        time.sleep(0.3)  # let the watcher register the new directory
        (nested / "fundo.txt").write_text("x")
        assert wait_for(lambda: "fundo.txt" in seen)
    finally:
        monitor.stop()


def test_directories_and_symlinks_are_not_reported(watched, seen, tmp_path):
    target = tmp_path / "alvo.txt"
    target.write_text("x")
    monitor = make_monitor(seen, watched, interval=60)
    monitor.start()
    try:
        (watched / "pasta").mkdir()
        try:
            (watched / "atalho.txt").symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("symlink privilege unavailable")
        (watched / "real.txt").write_text("x")
        assert wait_for(lambda: "real.txt" in seen)
        time.sleep(0.4)
    finally:
        monitor.stop()
    assert "pasta" not in seen
    assert "atalho.txt" not in seen


def test_folder_added_while_running_is_watched(watched, seen, tmp_path):
    later = tmp_path / "later"
    later.mkdir()
    monitor = make_monitor(seen, watched, interval=60)
    monitor.start()
    try:
        monitor.add_folder(later)
        (later / "tarde.txt").write_text("x")
        assert wait_for(lambda: "tarde.txt" in seen)
    finally:
        monitor.stop()


def test_a_failing_callback_does_not_stop_event_monitoring(watched):
    calls = []

    def callback(path):
        calls.append(path.name)
        raise RuntimeError("boom")

    monitor = FolderMonitor(callback, interval=60)
    monitor.add_folder(watched)
    monitor.start()
    try:
        (watched / "um.txt").write_text("1")
        assert wait_for(lambda: "um.txt" in calls)
        (watched / "dois.txt").write_text("2")
        assert wait_for(lambda: "dois.txt" in calls)
        assert monitor.active
    finally:
        monitor.stop()


def test_repeated_notifications_for_one_path_are_reported_once_per_window(tmp_path):
    now = [100.0]
    calls = []
    monitor = FolderMonitor(lambda path: calls.append(path), clock=lambda: now[0])
    target = tmp_path / "a.txt"
    monitor._emit(target)
    monitor._emit(target)
    now[0] += DEBOUNCE_SECONDS / 2
    monitor._emit(target)
    assert len(calls) == 1
    now[0] += DEBOUNCE_SECONDS
    monitor._emit(target)
    assert len(calls) == 2


def test_falls_back_to_polling_when_the_event_backend_cannot_start(watched, seen, monkeypatch):
    import watchdog.observers

    class BrokenObserver:
        def schedule(self, *args, **kwargs):
            return None

        def start(self):
            raise OSError("inotify watch limit reached")

        def stop(self):
            return None

    monkeypatch.setattr(watchdog.observers, "Observer", BrokenObserver)
    monitor = make_monitor(seen, watched, interval=0.05)
    monitor.start()
    try:
        assert monitor.mode == MODE_POLLING
        assert "inotify watch limit reached" in monitor.fallback_reason
        assert "polling" in monitor.describe()
        assert not monitor.events_import_failed
        (watched / "ainda.txt").write_text("x")
        assert wait_for(lambda: "ainda.txt" in seen)
    finally:
        monitor.stop()


def test_falls_back_to_polling_when_watchdog_is_missing(watched, seen, monkeypatch):
    monkeypatch.setitem(sys.modules, "watchdog.observers", None)  # makes the import fail
    monitor = make_monitor(seen, watched, interval=0.05)
    monitor.start()
    try:
        assert monitor.mode == MODE_POLLING
        assert monitor.events_import_failed
        (watched / "sem-lib.txt").write_text("x")
        assert wait_for(lambda: "sem-lib.txt" in seen)
    finally:
        monitor.stop()


def test_monitor_can_be_restarted_and_requires_a_folder(watched, seen):
    with pytest.raises(ValueError):
        FolderMonitor(lambda path: None).start()
    monitor = make_monitor(seen, watched, interval=60)
    monitor.start()
    monitor.stop()
    monitor.start()
    try:
        (watched / "de-novo.txt").write_text("x")
        assert wait_for(lambda: "de-novo.txt" in seen)
    finally:
        monitor.stop()

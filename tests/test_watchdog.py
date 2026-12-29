from __future__ import annotations

import unittest

from spotify_guard.config import DEFAULT_CONFIG
from spotify_guard.service import ScanSummary
from spotify_guard.watchdog import Watchdog

import copy


class FakeService:
    """Лёгкий мок GuardService для проверки автомата состояний без сети и диска."""

    def __init__(self):
        self.config = copy.deepcopy(DEFAULT_CONFIG)
        self.manual_paused = False
        self.is_scanning = False
        self.state = "starting"
        self.status_text = ""
        self.watchdog = None
        self.notifications = []
        self.full_scan_calls = 0
        self.light_results = []
        self.internet_ok = True
        self.apply_result = ScanSummary(applied=True, hosts_changed=True, message="ok")

    def watchdog_enabled(self):
        return self.config["watchdog"]["enabled"]

    def run_light_check(self):
        if self.light_results:
            return self.light_results.pop(0)
        return True, "1.2.3.4"

    def check_internet(self):
        return self.internet_ok

    def full_scan_and_apply(self, **kwargs):
        self.full_scan_calls += 1
        return self.apply_result

    def _set_state(self, state, text):
        self.state = state
        self.status_text = text

    def _notify(self, title, msg):
        self.notifications.append((title, msg))


class FakeClock:
    def __init__(self, start=1000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class TestWatchdog(unittest.TestCase):
    def setUp(self):
        self.svc = FakeService()
        self.clock = FakeClock()
        self.wd = Watchdog(self.svc, clock=self.clock)
        self.clock.advance(10)  # первый чек назначен на +5 сек — время уже подошло

    def test_ok_light_check_no_scan(self):
        self.svc.light_results = [(True, "1.2.3.4"), (True, "1.2.3.4")]
        self.wd.tick()
        self.assertEqual(self.svc.state, "ok")
        self.assertEqual(self.svc.full_scan_calls, 0)
        self.clock.advance(65)
        self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 0)

    def test_intermittent_failure_does_not_trigger_scan(self):
        self.svc.light_results = [(False, "1.2.3.4"), (True, "1.2.3.4")]
        self.wd.tick()
        self.assertEqual(self.svc.state, "suspect")
        self.assertEqual(self.svc.full_scan_calls, 0)

        self.clock.advance(20)
        self.wd.tick()
        self.assertEqual(self.svc.state, "ok")
        self.assertEqual(self.wd.failures, 0)
        self.assertEqual(self.svc.full_scan_calls, 0)

    def test_offline_internet_never_touches_hosts_or_scans(self):
        self.svc.internet_ok = False
        self.svc.light_results = [(False, "1.2.3.4")] * 10
        for _ in range(5):
            self.clock.advance(40)
            self.wd.tick()
        self.assertEqual(self.svc.state, "offline")
        self.assertEqual(self.wd.failures, 0)
        self.assertEqual(self.svc.full_scan_calls, 0)

    def test_three_failures_with_internet_up_triggers_autofix(self):
        self.svc.light_results = [(False, "1.2.3.4")] * 3
        self.wd.tick()
        self.clock.advance(20)
        self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 0)
        self.clock.advance(20)
        self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 1)
        self.assertEqual(self.wd.failures, 0)
        self.assertGreater(self.wd.last_switch_ok_at, 0)

    def test_cooldown_prevents_flapping_after_switch(self):
        self.svc.light_results = [(False, "1.2.3.4")] * 20
        # Первая серия -> срабатывает и ставит last_switch_ok_at:
        self.wd.tick()
        self.clock.advance(20)
        self.wd.tick()
        self.clock.advance(20)
        self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 1)

        # Сразу после этого связь продолжает падать, но cooldown (900 сек) не даёт переключать hosts снова:
        for _ in range(10):
            self.clock.advance(20)
            self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 1)

    def test_failed_scan_cooldown_prevents_repeated_heavy_scans(self):
        self.svc.apply_result = ScanSummary(applied=False, message="рабочих IP нет")
        self.svc.light_results = [(False, "1.2.3.4")] * 30
        self.wd.tick()
        self.clock.advance(20)
        self.wd.tick()
        self.clock.advance(20)
        self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 1)

        # Ещё через минуту полных сканирований быть не должно (пауза 600 сек):
        for _ in range(4):
            self.clock.advance(20)
            self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 1)

        # А вот после истечения паузы поиск повторится:
        self.clock.advance(650)
        self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 2)

    def test_disabled_or_paused_watchdog_does_nothing(self):
        self.svc.config["watchdog"]["enabled"] = False
        self.svc.light_results = [(False, "1.2.3.4")] * 10
        for _ in range(10):
            self.clock.advance(100)
            self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 0)

        self.svc.config["watchdog"]["enabled"] = True
        self.svc.manual_paused = True
        self.wd.wake()
        for _ in range(10):
            self.clock.advance(100)
            self.wd.tick()
        self.assertEqual(self.svc.full_scan_calls, 0)


if __name__ == "__main__":
    unittest.main()

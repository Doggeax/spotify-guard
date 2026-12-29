"""Тесты оптимизаций: кэширование без потери актуальности, быстрая отмена очереди, плавный UI трея.

Полностью офлайн: без реальной сети, без schtasks и без системного hosts.
"""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from spotify_guard import elevation, hostsfile
from spotify_guard.checker import Checker, IpResult
from spotify_guard.curl_runner import CurlNotFoundError, find_curl
from spotify_guard.service import GuardService
from spotify_guard.tray import TrayApp


class FindCurlCacheTests(unittest.TestCase):
    def tearDown(self):
        find_curl.cache_clear()

    def test_find_curl_scans_path_once_for_many_calls(self):
        find_curl.cache_clear()
        with patch("spotify_guard.curl_runner.shutil.which", side_effect=lambda name: r"C:\Windows\System32\curl.exe"), \
             patch("spotify_guard.curl_runner.os.path.isfile", return_value=True):
            for _ in range(50):
                self.assertEqual(find_curl(), r"C:\Windows\System32\curl.exe")

    def test_is_admin_cached_per_process(self):
        old = elevation._IS_ADMIN_CACHE
        elevation._IS_ADMIN_CACHE = None
        try:
            with patch("spotify_guard.elevation.os.name", "nt"), \
                 patch("spotify_guard.elevation.ctypes.windll.shell32.IsUserAnAdmin", return_value=1) as fn:
                for _ in range(100):
                    self.assertTrue(elevation.is_admin())
                self.assertEqual(fn.call_count, 1)
        finally:
            elevation._IS_ADMIN_CACHE = old


class HostsMappingCacheTests(unittest.TestCase):
    def test_cache_avoids_repeated_reads_and_notices_external_edits(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts = Path(tmp) / "hosts"
            hosts.write_text("37.221.93.128 open.spotify.com\r\n", encoding="utf-8")
            svc = GuardService(data_dir=Path(tmp) / "data", hosts_path=hosts, create_config=False)

            calls = 0
            orig = hostsfile.get_current_spotify_mapping

            def counting(text):
                nonlocal calls
                calls += 1
                return orig(text)

            self.assertEqual(svc.get_effective_ip(), "37.221.93.128")
            with patch("spotify_guard.service.hostsfile.get_current_spotify_mapping", side_effect=counting):
                for _ in range(20):
                    self.assertEqual(svc.get_effective_ip(), "37.221.93.128")
                self.assertEqual(calls, 0, "Пока hosts не менялся на диске, повторного чтения/парсинга нет вообще")

                # Внешняя правка файла (например, пользователь или дочерний процесс с правами админа).
                time.sleep(0.02)
                hosts.write_text("31.25.239.132 open.spotify.com\n", encoding="utf-8")
                self.assertEqual(svc.get_effective_ip(), "31.25.239.132")
                self.assertGreaterEqual(calls, 1)

            # Запись через сервис обновляет current_ip сразу (инвалидация в _set_state).
            hosts.write_text("192.255.159.241 open.spotify.com\n", encoding="utf-8")
            svc._set_state("ok", "проверка")
            self.assertEqual(svc.current_ip, "192.255.159.241")


class ScanSchedulingTests(unittest.TestCase):
    def test_duplicate_candidates_checked_once_and_order_sorted(self):
        chk = Checker(domains=[{"domain": "open.spotify.com", "path": "/", "expect": [200]}], workers=4)
        quick_calls: list[str] = []
        lock = threading.Lock()

        def fake_quick(ip: str):
            with lock:
                quick_calls.append(ip)
            if ip == "2.2.2.2":
                time.sleep(0.15)  # медленный первый кандидат не должен мешать остальным
                return False, 0
            return True, 20

        def fake_full(ip: str) -> IpResult:
            return IpResult(ip=ip, passed=["open.spotify.com"] * 17, codes={}, ping_ms=20, total=17)

        with patch.object(chk, "check_quick", side_effect=fake_quick), \
             patch.object(chk, "check_full_for_ip", side_effect=fake_full):
            results = chk.scan(["2.2.2.2", "1.1.1.1", "1.1.1.1", "3.3.3.3"])

        self.assertEqual(sorted(quick_calls), ["1.1.1.1", "2.2.2.2", "3.3.3.3"])
        self.assertEqual(len(results), 2)
        self.assertEqual({r.ip for r in results}, {"1.1.1.1", "3.3.3.3"})

    def test_curl_not_found_aborts_queue_without_waiting_all_candidates(self):
        chk = Checker(domains=[{"domain": "open.spotify.com", "path": "/", "expect": [200]}], workers=4)
        calls = 0
        lock = threading.Lock()

        def fake_quick(ip: str):
            nonlocal calls
            with lock:
                calls += 1
                n = calls
            if n == 1:
                raise CurlNotFoundError("нет curl.exe")
            time.sleep(0.5)
            return False, 0

        started = time.monotonic()
        with patch.object(chk, "check_quick", side_effect=fake_quick):
            with self.assertRaises(CurlNotFoundError):
                chk.scan([f"8.8.{i // 255}.{i % 255 + 1}" for i in range(200)])
        elapsed = time.monotonic() - started

        self.assertLess(elapsed, 2.0, f"Очередь должна отменяться сразу, а не ждать все 200 проверок ({elapsed:.2f} с)")


class TrayResponsivenessTests(unittest.TestCase):
    class _FakeIcon:
        def __init__(self):
            self.menu_updates = 0
            self.title = ""

        def update_menu(self):
            self.menu_updates += 1

    def test_autostart_status_never_blocks_ui_thread(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts = Path(tmp) / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            svc = GuardService(data_dir=Path(tmp) / "data", hosts_path=hosts, create_config=False)
            app = TrayApp(svc)
            app.icon = self._FakeIcon()  # имитируем уже созданный трей

            def slow_schtasks():
                time.sleep(1.0)
                return True

            with patch("spotify_guard.tray.autostart.is_autostart_installed", side_effect=slow_schtasks):
                t0 = time.monotonic()
                cached = app._is_autostart_cached()
                elapsed = time.monotonic() - t0
                self.assertFalse(cached, "Возвращаем мгновенно текущее кэшированное значение")
                self.assertLess(elapsed, 0.2, "Вызов из меню не должен ждать schtasks.exe")

                deadline = time.monotonic() + 2.5
                while time.monotonic() < deadline:
                    if app._autostart_cache and app._autostart_cache_at > 0:
                        break
                    time.sleep(0.05)
                self.assertTrue(app._autostart_cache, "Фоновая проверка обновила кэш")

    def test_on_update_skips_redundant_win32_menu_rebuilds(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts = Path(tmp) / "hosts"
            hosts.write_text("37.221.93.128 open.spotify.com\n", encoding="utf-8")
            svc = GuardService(data_dir=Path(tmp) / "data", hosts_path=hosts, create_config=False)
            svc.state = "ok"
            svc.status_text = "Всё работает"
            app = TrayApp(svc)
            fake_icon = self._FakeIcon()
            app.icon = fake_icon

            for _ in range(10):
                app._on_update()
            self.assertEqual(fake_icon.menu_updates, 1)

            svc.status_text = "Всё работает (IP 37.221.93.128, проверка раз в 60 сек)"
            app._on_update()
            self.assertEqual(fake_icon.menu_updates, 2)


if __name__ == "__main__":
    unittest.main()

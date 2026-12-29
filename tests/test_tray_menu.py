"""Тест построения меню трея без открытия окна и без сети.

Мы повторяем ровно те обращения к свойствам MenuItem/Menu, которые делает
pystray при построении нативного Win32-меню (_create_menu_item / __iter__).
Если хоть одна лямбда текста, галочки или видимости падает — тест упадёт сразу,
а не когда пользователь кликнет по иконке в трее.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from spotify_guard.checker import IpResult
from spotify_guard.service import GuardService
from spotify_guard.tray import TrayApp


def simulate_pystray_render(menu, depth: int = 0) -> list[str]:
    """Проходит по меню так же, как pystray._win32._create_menu."""
    if not menu:  # вызывает Menu.visible -> bool(menu) -> _visible_items()
        return []
    labels: list[str] = []
    for item in menu:  # Menu.__iter__ -> _visible_items() -> читает item.visible
        # Повторяем порядок чтения свойств из pystray._win32._create_menu_item:
        _ = item.default
        _ = item.checked
        _ = item.enabled
        _ = item.radio
        label = item.text
        labels.append(label)
        if item.submenu is not None:
            labels.extend(simulate_pystray_render(item.submenu, depth + 1))
    return labels


class TestTrayMenuRendering(unittest.TestCase):
    def test_menu_builds_cleanly_in_all_service_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            hosts = base / "hosts"
            hosts.write_bytes(b"140.82.114.4 github.com\r\n37.221.93.128 open.spotify.com\r\n")
            data = base / "data"

            svc = GuardService(data_dir=data, hosts_path=hosts, create_config=False)
            # Мокаем чтение задачи автозагрузки, чтобы не запускать schtasks из теста.
            with patch("spotify_guard.autostart.is_autostart_installed", return_value=False), \
                 patch("spotify_guard.tray.autostart.is_autostart_installed", return_value=False), \
                 patch("spotify_guard.tray.is_admin", return_value=False):
                app = TrayApp(svc)
                menu = app._build_menu()

                svc.state = "ok"
                svc.status_text = "Всё работает"
                labels_ok = simulate_pystray_render(menu)
                self.assertTrue(any("Проверить и обновить сейчас" in l for l in labels_ok))
                self.assertTrue(any("Выход" in l for l in labels_ok))
                self.assertTrue(any("правами администратора" in l for l in labels_ok))  # visible при не-админе

                # Когда pending_apply есть — пункт «Применить найденный IP» становится видимым:
                svc.pending_apply = {"ip": "31.25.239.132", "domains": ["open.spotify.com"], "ping_ms": 50, "total": 17}
                svc.last_results = [
                    IpResult(ip="31.25.239.132", passed=["open.spotify.com"] * 17, codes={}, ping_ms=55, total=17)
                ]
                labels_pending = simulate_pystray_render(menu)
                self.assertTrue(any("Применить найденный IP" in l for l in labels_pending))
                self.assertTrue(any("31.25.239.132 — 17/17" in l for l in labels_pending))

                # Иконки всех состояний рисуются без ошибок:
                for state in ("ok", "starting", "scanning", "suspect", "cooldown", "offline", "error", "needs_admin", "paused"):
                    img = app._icon_for_state(state)
                    self.assertEqual(img.size, (64, 64))

    def test_notification_clips_long_strings_to_windows_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            hosts = base / "hosts"
            hosts.write_bytes(b"140.82.114.4 github.com\r\n")
            svc = GuardService(data_dir=base / "data", hosts_path=hosts, create_config=False)
            app = TrayApp(svc)

            captured = {}

            class FakeIcon:
                def notify(self, message, title):
                    captured["message"] = message
                    captured["title"] = title

            app.icon = FakeIcon()
            long_title = "Заголовок " * 50
            long_msg = "Сообщение с очень длинным текстом " * 50
            app._on_notify(long_title, long_msg)
            # Ограничения Win32 NOTIFYICONDATAW: szInfoTitle < 64, szInfo < 256 символов.
            self.assertLess(len(captured["title"]), 64)
            self.assertLess(len(captured["message"]), 256)
            self.assertGreater(len(captured["title"]), 0)
            self.assertGreater(len(captured["message"]), 0)


if __name__ == "__main__":
    unittest.main()

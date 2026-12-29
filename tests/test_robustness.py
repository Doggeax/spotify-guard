"""Тесты устойчивости к реальным сценариям на компьютере любого пользователя.

Проверяем (полностью офлайн, во временных папках):
- запуск из папки без прав на запись (перенос data_dir в %LOCALAPPDATA%);
- чтение/запись логов при ошибках диска — никогда не роняют запуск;
- битый или заполненный неверными типами config.json — безопасная нормализация;
- отсутствие системного curl.exe — понятная ошибка, а не перезапись hosts;
- невозможность создать бэкап — запись hosts отменяется, файл не трогается;
- фоновые потоки трея не умирают молча при исключениях.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from spotify_guard import hostsfile
from spotify_guard.__main__ import is_dir_writable, main, resolve_data_dir
from spotify_guard.checker import Checker
from spotify_guard.config import DEFAULT_CONFIG, load_config, normalize_config
from spotify_guard.curl_runner import CurlNotFoundError
from spotify_guard.hostsfile import HostsFileError
from spotify_guard.logging_setup import setup_logging
from spotify_guard.service import GuardService
from spotify_guard.tray import TrayApp
from spotify_guard.watchdog import Watchdog


class DataDirFallbackTests(unittest.TestCase):
    def test_explicit_data_dir_is_always_respected(self):
        with tempfile.TemporaryDirectory() as tmp:
            explicit = Path(tmp) / "my" / "data"
            got = resolve_data_dir(explicit, allow_writes=True)
            self.assertEqual(got, explicit.resolve())
            self.assertFalse(explicit.exists(), "resolve_data_dir не должен сам создавать явный путь")

    def test_readonly_exe_folder_falls_back_to_local_appdata(self):
        # Важно: все пути сравниваем в каноническом виде (.resolve()), т.к. на CI/Windows %TEMP%
        # может содержать короткие имена 8.3 (C:\Users\RUNNER~1\...), а resolve_data_dir вызывает .resolve().
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe_dir = (Path(tmp) / "ProgramFiles").resolve()
            local_app = (Path(tmp) / "LocalAppData").resolve()
            real_is_writable = is_dir_writable

            def fake_is_writable(p):
                return False if Path(p).resolve() == fake_exe_dir else real_is_writable(p)

            with patch("spotify_guard.__main__.default_data_dir", return_value=fake_exe_dir), patch(
                "spotify_guard.__main__.is_dir_writable", side_effect=fake_is_writable
            ), patch.dict(os.environ, {"LOCALAPPDATA": str(local_app)}):
                got = resolve_data_dir(None, allow_writes=True)
                self.assertEqual(got, (local_app / "SpotifyGuard").resolve())
                self.assertTrue(got.is_dir())

    def test_falls_back_to_temp_when_local_appdata_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe_dir = (Path(tmp) / "ProgramFiles").resolve()
            temp_dir = (Path(tmp) / "TempDir").resolve()
            temp_dir.mkdir()
            local_appdata_sg = (temp_dir / "LocalApp" / "SpotifyGuard").resolve()
            temp_sg = (temp_dir / "SpotifyGuard").resolve()
            real_is_writable = is_dir_writable

            def fake_is_writable(p):
                rp = Path(p).resolve()
                # Недоступны папка exe и LOCALAPPDATA\SpotifyGuard, но доступна %TEMP%\SpotifyGuard.
                if rp == fake_exe_dir or rp == local_appdata_sg:
                    return False
                return real_is_writable(p)

            with patch("spotify_guard.__main__.default_data_dir", return_value=fake_exe_dir), patch(
                "spotify_guard.__main__.is_dir_writable", side_effect=fake_is_writable
            ), patch.dict(os.environ, {"LOCALAPPDATA": str(temp_dir / "LocalApp")}, clear=False), patch(
                "spotify_guard.__main__.tempfile.gettempdir", return_value=str(temp_dir)
            ):
                got = resolve_data_dir(None, allow_writes=True)
                self.assertEqual(got, (temp_dir / "SpotifyGuard").resolve())
                self.assertTrue(got.is_dir())

    def test_readonly_modes_do_not_relocate_or_touch_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe_dir = Path(tmp) / "ReadOnlyDir"
            fake_exe_dir.mkdir()
            with patch("spotify_guard.__main__.default_data_dir", return_value=fake_exe_dir):
                got = resolve_data_dir(None, allow_writes=False)
                self.assertEqual(got, fake_exe_dir.resolve())
            self.assertEqual(list(fake_exe_dir.iterdir()), [])

    def test_is_dir_writable_on_temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "writable"
            self.assertTrue(is_dir_writable(target))
            self.assertTrue(target.is_dir())
            self.assertEqual(list(target.iterdir()), [], "Тестовый файл должен удаляться за собой")


class LoggingResilienceTests(unittest.TestCase):
    def test_logging_failure_never_raises(self):
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "logs" / "app.log"
            with patch("logging.handlers.RotatingFileHandler", side_effect=PermissionError("denied")), \
                    contextlib.redirect_stderr(io.StringIO()):
                logger = setup_logging(target, verbose_console=False)
                logger.info("тестовая запись — не должна упасть")
            self.assertFalse(target.exists())

    def test_dry_run_alone_writes_nothing_to_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            hosts_copy = Path(tmp) / "hosts"
            hosts_copy.write_text("127.0.0.1 localhost\r\n", encoding="utf-8")
            fake_result = []
            with patch("spotify_guard.__main__.GuardService") as svc_cls, patch(
                "spotify_guard.autostart.is_autostart_installed", return_value=False
            ):
                inst = svc_cls.return_value
                inst.run_check_only.return_value = fake_result
                inst.config = DEFAULT_CONFIG
                inst.watchdog_enabled.return_value = False
                import contextlib
                import io

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = main(["--dry-run", "--status", "--data-dir", str(data_dir), "--hosts-path", str(hosts_copy)])
                self.assertIn("SpotifyGuard", buf.getvalue())
            self.assertEqual(rc, 0)
            self.assertFalse(data_dir.exists())


class ConfigNormalizationTests(unittest.TestCase):
    def test_garbage_types_do_not_break_config(self):
        cfg = normalize_config(
            {
                "parallel_workers": "много",
                "connect_timeout_sec": -10,
                "min_passed_domains": 999,
                "watchdog": {
                    "interval_sec": "каждую минуту",
                    "fail_threshold": 0,
                    "enabled": "yes",
                    "cooldown_sec": -1,
                },
                "hosts": {"keep_backups": None},
                "domains": [
                    {"domain": "spotify.fls.jetbrains.com", "path": "/", "expect": [200]},
                    {"domain": "open.spotify.com", "path": "/", "expect": [200]},
                    {"domain": "evil.example.com", "path": "/", "expect": [200]},
                    {"domain": "api.spotify.com", "path": "not-a-path", "expect": ["ok"]},
                ],
                "list_urls": ["http://insecure.example", "https://ok.example/list", 123],
            }
        )
        self.assertIsInstance(cfg["parallel_workers"], int)
        self.assertGreaterEqual(cfg["parallel_workers"], 1)
        self.assertEqual(cfg["connect_timeout_sec"], 1)
        self.assertEqual(normalize_config({"connect_timeout_sec": "три"})["connect_timeout_sec"], 3)
        self.assertEqual(cfg["min_passed_domains"], len(cfg["domains"]))
        self.assertEqual(cfg["watchdog"]["interval_sec"], DEFAULT_CONFIG["watchdog"]["interval_sec"])
        self.assertEqual(cfg["watchdog"]["fail_threshold"], 1)
        self.assertTrue(cfg["watchdog"]["enabled"])
        self.assertEqual(cfg["watchdog"]["cooldown_sec"], 0)
        self.assertEqual(cfg["hosts"]["keep_backups"], 20)
        # В domains остались только разрешённые домены Spotify, с валидными кодами и путём.
        self.assertEqual([d["domain"] for d in cfg["domains"]], ["open.spotify.com"])
        self.assertEqual(cfg["list_urls"], ["https://ok.example/list"])

    def test_empty_or_invalid_domains_fall_back_to_default_17(self):
        cfg = normalize_config({"domains": [], "min_passed_domains": 9})
        self.assertEqual(len(cfg["domains"]), 17)
        self.assertEqual(cfg["min_passed_domains"], 9)

    def test_bom_utf8_config_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"min_passed_domains": 12}).encode("utf-8"))
            cfg = load_config(cfg_path)
            self.assertEqual(cfg["min_passed_domains"], 12)


class CurlMissingAndBackupTests(unittest.TestCase):
    def test_checker_propagates_curl_not_found(self):
        chk = Checker(domains=[{"domain": "open.spotify.com", "path": "/", "expect": [200]}])
        with patch("spotify_guard.checker.run_curl", side_effect=CurlNotFoundError("Нет curl.exe")):
            with self.assertRaises(CurlNotFoundError):
                chk.probe_domains(chk.domains, "1.2.3.4")

    def test_watchdog_does_not_touch_hosts_when_curl_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts_copy = Path(tmp) / "hosts"
            hosts_copy.write_text("37.221.93.128 open.spotify.com\n", encoding="utf-8")
            before = hosts_copy.read_bytes()
            service = GuardService(data_dir=Path(tmp) / "data", hosts_path=hosts_copy)
            wd = Watchdog(service)
            with patch.object(service, "run_light_check", side_effect=CurlNotFoundError("Не найден curl.exe")), patch(
                "spotify_guard.watchdog.logger"
            ):
                service._set_state("starting", "start")
                wd.next_check_at = 0.0
                wd.tick()
            self.assertEqual(service.state, "error")
            self.assertIn("curl", service.status_text.lower())
            self.assertEqual(hosts_copy.read_bytes(), before)

    def test_missing_backup_aborts_hosts_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            hosts_copy = tmp_path / "hosts"
            hosts_copy.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            before = hosts_copy.read_bytes()
            # Файл с именем backups/ мешает создать папку backups -> настоящий OSError при mkdir.
            bad_backups = tmp_path / "backups"
            bad_backups.write_text("я не папка", encoding="utf-8")
            with self.assertRaises(HostsFileError) as ctx:
                hostsfile.apply_ip(
                    hosts_copy,
                    "37.221.93.128",
                    ["open.spotify.com"],
                    bad_backups,
                )
            self.assertIn("Запись hosts отменена", str(ctx.exception))
            self.assertEqual(hosts_copy.read_bytes(), before)

    def test_desired_mapping_filters_foreign_domains(self):
        m = hostsfile.desired_mapping("37.221.93.128", ["open.spotify.com", "discord.com", "spotify.evil.io"])
        self.assertEqual(m, {"open.spotify.com": "37.221.93.128"})


class TrayThreadSafetyTests(unittest.TestCase):
    def test_bg_thread_exception_notifies_user_instead_of_dying_silently(self):
        class DummyService:
            def __init__(self):
                self.on_notify = None
                self.on_update = None

        svc = DummyService()
        app = TrayApp(svc)  # type: ignore[arg-type]
        notes: list[tuple[str, str]] = []
        app._on_notify = lambda t, m: notes.append((t, m))  # type: ignore[method-assign]
        app._on_update = lambda: None  # type: ignore[method-assign]

        def boom():
            raise RuntimeError("проверка защиты потока")

        app._run_in_thread(boom)
        deadline = time.monotonic() + 2.0
        while not notes and time.monotonic() < deadline:
            time.sleep(0.02)

        self.assertEqual(len(notes), 1)
        self.assertIn("проверка защиты потока", notes[0][1])


class ElevatedCliMessageTests(unittest.TestCase):
    def test_remove_reads_exact_child_message_and_cleans_temp_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            hosts_copy = Path(tmp) / "hosts"
            hosts_copy.write_text("37.221.93.128 open.spotify.com\n", encoding="utf-8")
            service = GuardService(data_dir=Path(tmp) / "data", hosts_path=hosts_copy, create_config=False)
            captured: dict[str, Path] = {}

            def fake_run_self(extra, wait=True, timeout_sec=120):
                self.assertEqual(extra[0], "--remove")
                res_idx = extra.index("--elevated-result") + 1
                res_file = Path(extra[res_idx])
                captured["res"] = res_file
                res_file.write_text(
                    json.dumps({"ok": False, "message": "Антивирус заблокировал запись hosts"}, ensure_ascii=False),
                    encoding="utf-8",
                )
                return False, "Привилегированная операция завершилась с кодом 1"

            with patch.object(service, "can_write_hosts_directly", return_value=False), patch(
                "spotify_guard.service.run_self_elevated", side_effect=fake_run_self
            ):
                ok, msg = service.remove_spotify_from_hosts()

            self.assertFalse(ok)
            self.assertIn("Антивирус заблокировал запись hosts", msg)
            self.assertIn("Не удалось удалить Spotify из hosts", msg)
            self.assertFalse(captured["res"].exists(), "Временный result.json должен удаляться")
            self.assertFalse(service.manual_paused, "При неудачном удалении паузу не ставим")


class ConsoleEncodingTests(unittest.TestCase):
    def test_cli_cyrillic_output_survives_cp1252_stdout(self):
        # Имитируем перенаправление вывода на Windows с системной локалью EN (cp1252):
        # обычный print кириллицы падал бы с UnicodeEncodeError без _ensure_utf8_stdio().
        raw = io.BytesIO()
        cp1252_out = io.TextIOWrapper(raw, encoding="cp1252")
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "stdout", cp1252_out):
            rc = main(["--pick", "999.999.999.999", "--dry-run", "--data-dir", tmp])
            sys.stdout.flush()
        text = raw.getvalue().decode("utf-8")
        self.assertEqual(rc, 1)
        self.assertIn("Некорректный IP", text)

    def test_build_scripts_utf8_stdio_helper_exists_and_works(self):
        root = Path(__file__).resolve().parents[1]
        for rel in ("scripts/make_icon.py", "scripts/build_exe.py"):
            script = root / rel
            spec = importlib.util.spec_from_file_location("sg_script_under_test", script)
            self.assertIsNotNone(spec)
            self.assertIsNotNone(spec.loader)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            raw = io.BytesIO()
            cp1252_out = io.TextIOWrapper(raw, encoding="cp1252")
            with patch.object(sys, "stdout", cp1252_out):
                mod._ensure_utf8_stdio()
                print("Готово: проверка кодировки")
                sys.stdout.flush()
            self.assertIn("Готово: проверка кодировки", raw.getvalue().decode("utf-8"))


if __name__ == "__main__":
    unittest.main()

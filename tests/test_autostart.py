"""Офлайновые тесты автозагрузки (schtasks полностью замокан — задачи в Windows НЕ создаются)."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from spotify_guard import autostart
from spotify_guard.__main__ import main as cli_main


class TestDecodeConsole(unittest.TestCase):
    def test_decodes_utf8_cp866_and_cp1251(self):
        msg = "Ошибка: Отказано в доступе"
        self.assertEqual(autostart.decode_console(msg.encode("utf-8")), msg)
        self.assertEqual(autostart.decode_console(msg.encode("cp866")), msg)
        self.assertEqual(autostart.decode_console(msg.encode("cp1251")), msg)

    def test_handles_none_str_and_garbage(self):
        self.assertEqual(autostart.decode_console(None), "")
        self.assertEqual(autostart.decode_console("уже строка"), "уже строка")
        # Случайные битые байты не должны вызывать исключение:
        out = autostart.decode_console(b"\xff\xfe\x00bad\x80\x81")
        self.assertIsInstance(out, str)


class TestTaskCommandAndSchtasks(unittest.TestCase):
    def test_build_task_command_frozen_uses_exe_itself(self):
        with patch.object(sys, "frozen", True, create=True), \
             patch.object(sys, "executable", r"C:\Apps\SpotifyGuard\SpotifyGuard.exe"):
            self.assertEqual(autostart._build_task_command(), '"C:\\Apps\\SpotifyGuard\\SpotifyGuard.exe"')

    def test_schtasks_called_hidden_without_shell(self):
        fake = subprocess.CompletedProcess(args=[], returncode=0, stdout="успех".encode("cp866"), stderr=b"")
        with patch("spotify_guard.autostart.subprocess.run", return_value=fake) as m_run:
            res = autostart._schtasks(["/Query", "/TN", "SpotifyGuard"])
            self.assertEqual(res.returncode, 0)
            self.assertEqual(res.stdout, "успех")
            args, kwargs = m_run.call_args
            self.assertEqual(args[0], ["schtasks.exe", "/Query", "/TN", "SpotifyGuard"])
            self.assertNotIn("shell", kwargs)  # shell=True не используется нигде
            self.assertTrue(kwargs["creationflags"] & autostart.CREATE_NO_WINDOW)
            self.assertEqual(kwargs["startupinfo"].wShowWindow, 0)

    def test_install_autostart_elevated_uses_onlogon_highest(self):
        fake = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"OK", stderr=b"")
        with patch("spotify_guard.autostart._schtasks", return_value=fake) as m_sch, \
             patch("spotify_guard.autostart._build_task_command", return_value='"C:\\Tools\\SpotifyGuard.exe"'):
            ok, msg = autostart.install_autostart_elevated()
            self.assertTrue(ok)
            self.assertIn("Автозагрузка включена", msg)
            sch_args = m_sch.call_args[0][0]
            self.assertEqual(
                sch_args,
                ["/Create", "/TN", "SpotifyGuard", "/SC", "ONLOGON", "/RL", "HIGHEST", "/F",
                 "/TR", '"C:\\Tools\\SpotifyGuard.exe"'],
            )

    def test_install_autostart_elevated_reports_readable_cp866_error(self):
        err = "Ошибка: Отказано в доступе.".encode("cp866")
        fake = subprocess.CompletedProcess(args=[], returncode=1, stdout=b"", stderr=err)
        with patch("spotify_guard.autostart._schtasks", return_value=fake), \
             patch("spotify_guard.autostart._build_task_command", return_value='"app.exe"'):
            ok, msg = autostart.install_autostart_elevated()
            self.assertFalse(ok)
            self.assertIn("Отказано в доступе", msg)


class TestElevatedAutostartBridge(unittest.TestCase):
    def test_cli_writes_result_json_and_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            res_file = Path(tmp) / "res.json"
            with patch("spotify_guard.__main__.install_autostart_elevated", return_value=(False, "Точная ошибка создания задачи")), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = cli_main(["--elevated-autostart", "install", "--elevated-autostart-result", str(res_file)])
            self.assertEqual(rc, 1)
            data = json.loads(res_file.read_text(encoding="utf-8"))
            self.assertEqual(data, {"ok": False, "message": "Точная ошибка создания задачи"})

            with patch("spotify_guard.__main__.uninstall_autostart_elevated", return_value=(True, "Автозагрузка выключена")), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = cli_main(["--elevated-autostart", "uninstall", "--elevated-autostart-result", str(res_file)])
            self.assertEqual(rc, 0)
            data = json.loads(res_file.read_text(encoding="utf-8"))
            self.assertEqual(data, {"ok": True, "message": "Автозагрузка выключена"})

    def test_non_admin_install_reads_helper_message_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            rdir = Path(tmp)
            captured = {}

            def fake_run_self_elevated(extra_args, wait=True, timeout_sec=90):
                self.assertEqual(extra_args[:2], ["--elevated-autostart", "install"])
                res_path = Path(extra_args[extra_args.index("--elevated-autostart-result") + 1])
                captured["res_path"] = res_path
                # Имитируем ответ привилегированного помощника:
                res_path.write_text(json.dumps({"ok": True, "message": "Автозагрузка включена (точный ответ)"}), encoding="utf-8")
                return True, "Выполнено с правами администратора"

            with patch("spotify_guard.autostart.is_admin", return_value=False), \
                 patch("spotify_guard.autostart.run_self_elevated", side_effect=fake_run_self_elevated):
                ok, msg = autostart.install_autostart(runtime_dir=rdir)

            self.assertTrue(ok)
            self.assertEqual(msg, "Автозагрузка включена (точный ответ)")
            self.assertFalse(captured["res_path"].exists(), "Временный JSON ответа должен удаляться")

    def test_non_admin_uac_cancel_returns_clear_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch("spotify_guard.autostart.is_admin", return_value=False), \
                 patch("spotify_guard.autostart.run_self_elevated", return_value=(False, "Окно UAC отменено пользователем")):
                ok, msg = autostart.install_autostart(runtime_dir=Path(tmp))
            self.assertFalse(ok)
            self.assertIn("отменено", msg)

    def test_admin_does_not_spawn_uac(self):
        with patch("spotify_guard.autostart.is_admin", return_value=True), \
             patch("spotify_guard.autostart.install_autostart_elevated", return_value=(True, "ok")) as m_inst, \
             patch("spotify_guard.autostart.run_self_elevated") as m_uac:
            ok, _ = autostart.install_autostart()
            self.assertTrue(ok)
            m_inst.assert_called_once()
            m_uac.assert_not_called()


if __name__ == "__main__":
    unittest.main()

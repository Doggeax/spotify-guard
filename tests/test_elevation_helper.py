"""Офлайновые тесты привилегированного помощника (без реального UAC и без системного hosts)."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from spotify_guard.__main__ import handle_elevated_apply
from spotify_guard.elevation import relaunch_self_as_admin


class TestElevatedApplyHelper(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.hosts = base / "hosts"
        self.original = (
            b"# comment\r\n"
            b"37.221.93.128 open.spotify.com\r\n"
            b"140.82.114.4 github.com\r\n"
            b"1.2.3.4 discord.com\r\n"
        )
        self.hosts.write_bytes(self.original)
        self.backups = base / "backups"
        self.req_path = base / "elevate_apply_test.json"
        self.res_path = base / "elevate_apply_test.result.json"
        self._patcher = patch("spotify_guard.__main__._flush_dns")
        self.m_flush = self._patcher.start()
        self.addCleanup(self._patcher.stop)

    def _run_request(self, **overrides) -> tuple[int, dict, bytes]:
        req = {
            "hosts_path": str(self.hosts),
            "backups_dir": str(self.backups),
            "ip": "31.25.239.132",
            "domains": ["open.spotify.com", "api.spotify.com"],
            "ping_ms": 120,
            "total_domains": 17,
            "keep_backups": 20,
            "flush_dns": False,
            "result_path": str(self.res_path),
        }
        req.update(overrides)
        self.req_path.write_text(json.dumps(req), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            rc = handle_elevated_apply(self.req_path)
        if not req.get("flush_dns", True):
            self.m_flush.assert_not_called()
        data = json.loads(self.res_path.read_text(encoding="utf-8"))
        return rc, data, self.hosts.read_bytes()

    def test_valid_request_writes_only_spotify_and_preserves_others(self):
        rc, data, raw = self._run_request()
        self.assertEqual(rc, 0)
        self.assertTrue(data["ok"])
        text = raw.decode("utf-8")
        self.assertIn("31.25.239.132 open.spotify.com", text)
        self.assertIn("31.25.239.132 api.spotify.com", text)
        # Старый IP 37.221.93.128 должен быть удалён, чтобы не затенять новый:
        self.assertNotIn("37.221.93.128", text)
        # Строки GitHub и Discord сохранены в исходном порядке:
        self.assertIn("140.82.114.4 github.com\r\n1.2.3.4 discord.com", text)
        self.assertTrue((self.backups / "hosts_clean_reference.bak").exists())

    def test_rejects_non_public_or_invalid_ip(self):
        for bad_ip in ("127.0.0.1", "192.168.1.10", "10.0.0.5", "not-an-ip", "0.0.0.0", "224.0.0.1"):
            with self.subTest(ip=bad_ip):
                self.hosts.write_bytes(self.original)
                rc, data, raw = self._run_request(ip=bad_ip)
                self.assertEqual(rc, 1)
                self.assertFalse(data["ok"])
                self.assertEqual(raw, self.original)

    def test_rejects_non_spotify_and_lookalike_domains(self):
        bad_lists = [
            ["open.spotify.com", "evil.com"],
            ["spotify.fls.jetbrains.com"],  # ловушка из чужих hosts-листов
            ["notspotify.com"],
            ["fakescdn.co"],
            [],
        ]
        for domains in bad_lists:
            with self.subTest(domains=domains):
                self.hosts.write_bytes(self.original)
                rc, data, raw = self._run_request(domains=domains)
                self.assertEqual(rc, 1)
                self.assertFalse(data["ok"])
                self.assertEqual(raw, self.original)

    def test_rejects_target_not_named_hosts(self):
        other = self.hosts.with_name("system.ini")
        other.write_bytes(self.original)
        rc, data, _ = self._run_request(hosts_path=str(other))
        self.assertEqual(rc, 1)
        self.assertFalse(data["ok"])
        self.assertEqual(other.read_bytes(), self.original)

    def test_flush_dns_respects_flag(self):
        self._run_request(flush_dns=True)
        self.m_flush.assert_called_once()
        self.m_flush.reset_mock()
        self._run_request(flush_dns=False)
        self.m_flush.assert_not_called()


class TestRelaunchSelfAsAdmin(unittest.TestCase):
    def test_forwards_custom_data_dir_and_hosts_path(self):
        with patch("spotify_guard.elevation.run_self_elevated", return_value=(True, "ok")) as m_run:
            ok, _ = relaunch_self_as_admin(Path(r"C:\Custom\Data"), Path(r"C:\Custom\hosts"))
            self.assertTrue(ok)
            args, kwargs = m_run.call_args
            extra = args[0]
            self.assertEqual(extra[0], "--from-elevation-restart")
            self.assertIn("--data-dir", extra)
            self.assertIn(r"C:\Custom\Data", extra)
            self.assertIn("--hosts-path", extra)
            self.assertIn(r"C:\Custom\hosts", extra)
            self.assertEqual(kwargs.get("wait"), False)

    def test_default_call_has_only_restart_flag(self):
        with patch("spotify_guard.elevation.run_self_elevated", return_value=(True, "ok")) as m_run:
            relaunch_self_as_admin()
            self.assertEqual(m_run.call_args[0][0], ["--from-elevation-restart"])


if __name__ == "__main__":
    unittest.main()

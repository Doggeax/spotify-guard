from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from spotify_guard.__main__ import handle_elevated_apply, main
from spotify_guard.checker import IpResult
from spotify_guard.service import GuardService


class TestServiceSafety(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.hosts = self.dir / "hosts"
        self.hosts.write_text(
            "162.159.135.232 discord.com\r\n140.82.114.4 github.com\r\n",
            encoding="utf-8",
        )
        self.data = self.dir / "data"
        self.data.mkdir()
        (self.data / "ips.txt").write_text("1.2.3.4\n5.6.7.8\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _make_service(self):
        svc = GuardService(
            data_dir=self.data,
            hosts_path=self.hosts,
            dry_run=False,
            create_config=False,
        )
        # Отключаем системный сброс DNS-кэша, чтобы тесты вообще не запускали системные утилиты:
        svc.config["hosts"]["flush_dns_on_change"] = False
        return svc

    def test_ips_txt_not_wiped_when_zero_working(self):
        svc = self._make_service()
        # Все проверенные IP дали меньше порога (<9 доменов):
        fake_results = [
            IpResult(ip="9.9.9.9", passed=["open.spotify.com"], codes={"open.spotify.com": 200}, ping_ms=50, total=17)
        ]
        with patch.object(svc, "_collect_candidates", return_value=["9.9.9.9"]), \
             patch.object(svc.checker, "scan", return_value=fake_results):
            summary = svc.full_scan_and_apply(reason="manual", allow_uac=False)

        self.assertEqual(summary.working, 0)
        self.assertFalse(summary.applied)
        # ips.txt остался исходным, hosts тоже:
        self.assertEqual((self.data / "ips.txt").read_text(encoding="utf-8"), "1.2.3.4\n5.6.7.8\n")
        self.assertNotIn("spotify", self.hosts.read_text(encoding="utf-8"))

    def test_ips_txt_updated_only_with_working_and_hosts_gets_passed_domains(self):
        svc = self._make_service()
        fake_results = [
            IpResult(
                ip="9.9.9.9",
                passed=["open.spotify.com", "api.spotify.com"],
                codes={"open.spotify.com": 200, "api.spotify.com": 401},
                ping_ms=120,
                total=17,
            ),
            IpResult(
                ip="8.8.8.8",
                passed=["open.spotify.com"] * 0 + [f"d{i}.spotify.com" for i in range(11)],
                codes={},
                ping_ms=50,
                total=17,
            ),
        ]
        with patch.object(svc, "_collect_candidates", return_value=["9.9.9.9", "8.8.8.8"]), \
             patch.object(svc.checker, "scan", return_value=fake_results), \
             patch.object(svc, "can_write_hosts_directly", return_value=True), \
             patch("spotify_guard.service.flush_dns_cache", return_value=True):
            summary = svc.full_scan_and_apply(reason="manual")

        self.assertTrue(summary.applied)
        self.assertTrue(summary.hosts_changed)
        self.assertEqual(summary.best_ip, "8.8.8.8")
        # ips.txt содержит только рабочие IP, отсортированные (8.8.8.8 первый):
        ips_text = (self.data / "ips.txt").read_text(encoding="utf-8")
        self.assertNotIn("9.9.9.9", ips_text)
        self.assertIn("8.8.8.8", ips_text)
        # В hosts записаны ТОЛЬКО прошедшие на выбранном IP домены:
        hosts_text = self.hosts.read_text(encoding="utf-8")
        self.assertIn("8.8.8.8 d0.spotify.com", hosts_text)
        self.assertIn("8.8.8.8 d10.spotify.com", hosts_text)
        self.assertNotIn("9.9.9.9", hosts_text)
        self.assertIn("discord.com", hosts_text)
        self.assertIn("github.com", hosts_text)

    def test_no_uac_when_hosts_already_has_best_ip(self):
        # Запишем IP в hosts заранее для всех прошедших доменов:
        passed = [f"d{i}.spotify.com" for i in range(11)]
        self.hosts.write_bytes(
            "".join(f"8.8.8.8 {d}\n" for d in passed).encode("utf-8")
        )
        svc = self._make_service()
        res = IpResult(
            ip="8.8.8.8",
            passed=passed,
            codes={d: 200 for d in passed},
            ping_ms=40,
            total=17,
        )
        with patch.object(svc, "_collect_candidates", return_value=["8.8.8.8"]), \
             patch.object(svc.checker, "scan", return_value=[res]), \
             patch.object(svc, "can_write_hosts_directly", return_value=False), \
             patch("spotify_guard.service.run_elevated_apply_and_wait") as mock_uac:
            summary = svc.full_scan_and_apply(reason="watchdog", allow_uac=True)

        self.assertTrue(summary.applied)
        self.assertFalse(summary.hosts_changed)
        mock_uac.assert_not_called()

    def test_remove_from_hosts_pauses_watchdog_session(self):
        svc = self._make_service()
        self.assertFalse(svc.manual_paused)
        ok, _ = svc.remove_spotify_from_hosts()
        self.assertTrue(ok)
        self.assertTrue(svc.manual_paused)
        self.assertIn("github.com", self.hosts.read_text(encoding="utf-8"))


class TestElevatedHelperValidation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.hosts = self.dir / "hosts"
        self.hosts.write_bytes(b"140.82.114.4 github.com\r\n")
        self.backups = self.dir / "backups"

    def tearDown(self):
        self.tmp.cleanup()

    def _write_req(self, payload: dict) -> Path:
        req = self.dir / "req.json"
        payload = {
            "hosts_path": str(self.hosts),
            "backups_dir": str(self.backups),
            "result_path": str(self.dir / "res.json"),
            "flush_dns": False,  # тесты не сбрасывают системный DNS
            "ping_ms": 50,
            "total_domains": 17,
            "keep_backups": 5,
            **payload,
        }
        req.write_text(json.dumps(payload), encoding="utf-8")
        return req

    def _run_helper(self, req: Path) -> int:
        with contextlib.redirect_stdout(io.StringIO()):
            return handle_elevated_apply(req)

    def test_valid_elevated_apply_on_temp_hosts(self):
        req = self._write_req({"ip": "31.25.239.132", "domains": ["open.spotify.com", "api.spotify.com"]})
        rc = self._run_helper(req)
        self.assertEqual(rc, 0)
        res = json.loads((self.dir / "res.json").read_text(encoding="utf-8"))
        self.assertTrue(res["ok"])
        self.assertIn("31.25.239.132 open.spotify.com", self.hosts.read_text(encoding="utf-8"))

    def test_rejects_foreign_domain_in_request(self):
        req = self._write_req({"ip": "31.25.239.132", "domains": ["discord.com"]})
        rc = self._run_helper(req)
        self.assertNotEqual(rc, 0)
        res = json.loads((self.dir / "res.json").read_text(encoding="utf-8"))
        self.assertFalse(res["ok"])
        # hosts остался побайтово нетронутым:
        self.assertEqual(self.hosts.read_bytes(), b"140.82.114.4 github.com\r\n")

    def test_rejects_non_ip_target(self):
        req = self._write_req({"ip": "127.0.0.1", "domains": ["open.spotify.com"]})
        rc = self._run_helper(req)
        self.assertNotEqual(rc, 0)


class TestCheckCliIsReadOnly(unittest.TestCase):
    def test_check_cli_writes_nothing_to_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            data = base / "fresh_data"
            hosts = base / "hosts"
            hosts.write_bytes(b"140.82.114.4 github.com\r\n")

            fake_res = [IpResult(ip="31.25.239.132", passed=[d["domain"] for d in __import__("spotify_guard.config", fromlist=["DEFAULT_CONFIG"]).DEFAULT_CONFIG["domains"]], codes={}, ping_ms=50, total=17)]
            # Мокаем только сетевой уровень — run_check_only, scan_candidates и _save_results работают по-настоящему!
            with patch("spotify_guard.service.GuardService._collect_candidates", return_value=["31.25.239.132"]), \
                 patch("spotify_guard.checker.Checker.scan", return_value=fake_res):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = main(["--check", "--data-dir", str(data), "--hosts-path", str(hosts)])

            self.assertEqual(rc, 0)  # 0 = рабочие IP найдены и показаны в stdout
            self.assertFalse(data.exists(), "--check не должен создавать ни папку данных, ни config.json/ips.txt/results.txt")
            self.assertEqual(hosts.read_bytes(), b"140.82.114.4 github.com\r\n")


if __name__ == "__main__":
    unittest.main()

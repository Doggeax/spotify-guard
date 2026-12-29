from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from spotify_guard import hostsfile
from spotify_guard.hostsfile import (
    CLEAN_REFERENCE_NAME,
    MARKER_END,
    MARKER_START,
    HostsFileError,
)


SAMPLE_HOSTS_CRLF = (
    "# Copyright (c) 1993-2009 Microsoft Corp.\r\n"
    "# Комментарий с кириллицей о том, как работает DNS\r\n"
    "\r\n"
    "127.0.0.1 localhost\r\n"
    "# Discord / zapret строки ниже не трогать:\r\n"
    "162.159.135.232 discord.com  # inline comment сохраняется\r\n"
    "162.159.135.232 discordapp.com\r\n"
    "140.82.114.4 github.com\r\n"
    "149.154.167.220 t.me\r\n"
    "37.221.93.128 open.spotify.com\r\n"
    "37.221.93.128 api.spotify.com\r\n"
    "37.221.93.128 accounts.spotify.com # старая запись от батника\r\n"
)


class TestHostsFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.hosts = self.dir / "hosts"
        self.backups = self.dir / "backups"
        self.hosts.write_bytes(SAMPLE_HOSTS_CRLF.encode("utf-8"))
        self.ips = ["open.spotify.com", "api.spotify.com", "i.scdn.co"]

    def tearDown(self):
        # Снимаем read-only со всех файлов на случай проверки атрибута, чтобы Windows удалил папку.
        for root, dirs, files in os.walk(self.dir):
            for name in files:
                try:
                    os.chmod(Path(root) / name, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
        self.tmp.cleanup()

    def test_apply_preserves_other_lines_crlf_and_removes_legacy_spotify(self):
        res = hostsfile.apply_ip(self.hosts, "31.25.239.132", self.ips, self.backups, ping_ms=88, total_domains=17)
        self.assertTrue(res.changed)
        self.assertEqual(res.lines_written, 3)

        raw = self.hosts.read_bytes()
        # Не появилось BOM, если его не было:
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        text = raw.decode("utf-8")

        # Все переносы строк — CRLF:
        self.assertNotIn("\n", text.replace("\r\n", ""))

        # Строки Discord/GitHub/комментарии на месте и в исходном порядке:
        self.assertIn("162.159.135.232 discord.com  # inline comment сохраняется\r\n", text)
        self.assertIn("140.82.114.4 github.com\r\n", text)
        self.assertIn("# Комментарий с кириллицей о том, как работает DNS", text)
        self.assertLess(text.index("discord.com"), text.index("github.com"))

        # Старые записи Spotify удалены — домен встречается ТОЛЬКО 1 раз и с новым IP:
        self.assertEqual(text.count("open.spotify.com"), 1)
        self.assertEqual(text.count("api.spotify.com"), 1)
        self.assertNotIn("37.221.93.128", text)

        # Записываются только те домены, которые прошли проверку:
        mapping = hostsfile.get_current_spotify_mapping(text)
        self.assertEqual(mapping, {d: "31.25.239.132" for d in self.ips})

        # Маркеры присутствуют ровно по одному разу:
        self.assertEqual(text.count(MARKER_START), 1)
        self.assertEqual(text.count(MARKER_END), 1)

    def test_idempotent_apply_does_not_create_extra_backups(self):
        r1 = hostsfile.apply_ip(self.hosts, "31.25.239.132", self.ips, self.backups)
        r2 = hostsfile.apply_ip(self.hosts, "31.25.239.132", self.ips, self.backups)
        self.assertTrue(r1.changed)
        self.assertFalse(r2.changed)

        baks = [p for p in self.backups.glob("hosts_*.bak") if p.name != CLEAN_REFERENCE_NAME]
        # Только один файл бэкапа: второй вызов не создавал копию (эталон в расчёт не берём).
        self.assertEqual(len(baks), 1)
        self.assertEqual(baks[0].read_bytes(), SAMPLE_HOSTS_CRLF.encode("utf-8"))

    def test_clean_reference_saved_once_and_not_overwritten(self):
        hostsfile.apply_ip(self.hosts, "31.25.239.132", self.ips, self.backups)
        ref_path = self.backups / CLEAN_REFERENCE_NAME
        self.assertTrue(ref_path.exists())
        ref_bytes = ref_path.read_bytes()
        ref_text = ref_bytes.decode("utf-8")
        self.assertNotIn("spotify.com", ref_text.lower())
        self.assertIn("discord.com", ref_text)  # строки zapret остаются и в эталоне!

        # Меняем IP второй и третий раз — эталон не должен измениться:
        hostsfile.apply_ip(self.hosts, "192.255.159.241", self.ips, self.backups, force=True)
        self.assertEqual(ref_path.read_bytes(), ref_bytes)

        # Восстановление эталона приводит hosts ровно к эталону:
        hostsfile.restore_clean_reference(self.hosts, self.backups)
        self.assertEqual(self.hosts.read_bytes(), ref_bytes)

    def test_remove_spotify_keeps_other_lines_and_is_reversible(self):
        res = hostsfile.remove_spotify(self.hosts, self.backups)
        self.assertTrue(res.changed)
        text = self.hosts.read_text(encoding="utf-8")
        self.assertNotIn("spotify", text.lower())
        self.assertIn("discord.com", text)
        self.assertIn("github.com", text)
        self.assertIn("t.me", text)

        # Повторное удаление — без изменений:
        res2 = hostsfile.remove_spotify(self.hosts, self.backups)
        self.assertFalse(res2.changed)

        # Бэкап позволяет вернуть ровно исходный файл:
        self.assertEqual(res.backup_path.read_bytes(), SAMPLE_HOSTS_CRLF.encode("utf-8"))

    def test_bom_and_utf8_cyrillic_preserved(self):
        content = "# Привет мир\r\n140.82.114.4 github.com\r\n"
        self.hosts.write_bytes(b"\xef\xbb\xbf" + content.encode("utf-8"))
        hostsfile.apply_ip(self.hosts, "37.221.93.128", ["open.spotify.com"], self.backups)
        raw = self.hosts.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        self.assertIn("Привет мир", raw.decode("utf-8-sig"))

    def test_cp1251_hosts_decoded_and_written_back(self):
        text = "# Привет 1251\r\n140.82.114.4 github.com\r\n37.221.93.128 open.spotify.com\r\n"
        self.hosts.write_bytes(text.encode("cp1251"))
        hostsfile.apply_ip(self.hosts, "31.25.239.132", ["open.spotify.com"], self.backups)
        decoded = self.hosts.read_bytes().decode("cp1251")
        self.assertIn("# Привет 1251\r\n", decoded)
        self.assertIn("31.25.239.132 open.spotify.com\r\n", decoded)

    def test_readonly_attribute_restored_after_write(self):
        if os.name != "nt":
            self.skipTest("Только Windows")
        os.chmod(self.hosts, stat.S_IREAD)
        try:
            hostsfile.apply_ip(self.hosts, "31.25.239.132", self.ips, self.backups, force=True)
            attrs = os.stat(self.hosts).st_file_attributes
            self.assertTrue(attrs & 1, "Атрибут read-only должен быть возвращён на hosts")
            self.assertIn("31.25.239.132", self.hosts.read_text(encoding="utf-8"))
        finally:
            os.chmod(self.hosts, stat.S_IWRITE | stat.S_IREAD)

    def test_refuses_invalid_domain_or_ip(self):
        with self.assertRaises(ValueError):
            hostsfile.apply_ip(self.hosts, "999.999.1.1", ["open.spotify.com"], self.backups)
        with self.assertRaises(hostsfile.HostsFileError):
            hostsfile.apply_ip(self.hosts, "31.25.239.132", [], self.backups)
        with self.assertRaises(hostsfile.HostsFileError):
            # Хотим записать чужой домен под видом IP — отклонится:
            hostsfile.apply_ip(self.hosts, "31.25.239.132", ["discord.com"], self.backups)


    def test_rotation_keeps_clean_reference_and_restore_backups(self):
        # Настроим keep_backups=2 и сделаем 5 изменений с force=True:
        for idx in range(5):
            ip = f"31.25.239.{130 + idx}"
            hostsfile.apply_ip(self.hosts, ip, self.ips, self.backups, keep_backups=2, force=True)
        import re

        pattern = re.compile(r"^hosts_\d{4}-\d{2}-\d{2}_\d{6}(?:_\d+)?\.bak$")
        timed_baks = [p for p in self.backups.iterdir() if pattern.match(p.name)]
        self.assertEqual(len(timed_baks), 2)
        self.assertTrue((self.backups / CLEAN_REFERENCE_NAME).exists())

        hostsfile.restore_clean_reference(self.hosts, self.backups)
        self.assertTrue((self.backups / CLEAN_REFERENCE_NAME).exists())

    def test_comment_mentioning_spotify_is_not_deleted(self):
        comment = "# spotify.com blocked by old rule (just a note)"
        self.hosts.write_bytes((comment + "\n" + SAMPLE_HOSTS_CRLF).encode("utf-8"))
        hostsfile.apply_ip(self.hosts, "31.25.239.132", ["open.spotify.com"], self.backups)
        text = self.hosts.read_bytes().decode("utf-8")
        self.assertIn(comment, text)


if __name__ == "__main__":
    unittest.main()

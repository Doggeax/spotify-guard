from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from spotify_guard.sources import (
    extract_ips_from_list_text,
    is_valid_candidate_ip,
    parse_hosts_text_for_ips,
    parse_ips_file_text,
    read_ips_file,
    write_ips_file,
)


class TestIpValidation(unittest.TestCase):
    def test_public_ips_accepted(self):
        for ip in ("37.221.93.128", "31.25.239.132", "8.8.8.8", "1.1.1.1"):
            self.assertTrue(is_valid_candidate_ip(ip), ip)

    def test_private_and_special_rejected(self):
        bad = [
            "0.1.2.3",
            "10.0.0.5",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.1",
            "192.168.1.50",
            "100.64.0.1",     # CGNAT
            "224.0.0.1",      # multicast
            "255.255.255.255",
            "0.0.0.0",
            "256.1.1.1",
            "1.2.3",
            "1.2.3.4.5",
            "abc",
            "",
            "1.2.3.4/24",
            "1.2.3.4:443",
        ]
        for ip in bad:
            self.assertFalse(is_valid_candidate_ip(ip), f"Должен быть отклонён: {ip}")

    def test_ipv6_rejected(self):
        self.assertFalse(is_valid_candidate_ip("2001:4860:4860::8888"))
        self.assertFalse(is_valid_candidate_ip("::1"))


class TestSourcesParsing(unittest.TestCase):
    def test_read_ips_file_accepts_bare_ips(self):
        text = """
        # комментарий
        188.130.251.99
          37.221.93.128   \r
        188.130.251.99  # дубликат
        999.999.1.1
        10.0.0.1
        31.25.239.132 some.spotify.com
        """
        ips = parse_ips_file_text(text)
        self.assertEqual(ips, ["188.130.251.99", "37.221.93.128", "31.25.239.132"])

    def test_github_hosts_lines_do_not_pick_foreign_domains(self):
        text = "\n".join([
            "# --- Discord ---",
            "162.159.135.232 discord.com",
            "140.82.114.4 github.com # github",
            "104.18.32.47 spotify.com open.spotify.com",
            "37.221.93.128\tapi.spotify.com\t# inline comment",
            "0.0.0.0 tracking.spotify.com # нулевой адрес отбрасывается",
            "не IP spotify.com",
        ])
        ips = extract_ips_from_list_text(text)
        self.assertEqual(ips, ["104.18.32.47", "37.221.93.128"])
        # Даже через общий парсер хостов чужие домены не попадут:
        self.assertEqual(parse_hosts_text_for_ips(text), ["104.18.32.47", "37.221.93.128"])

    def test_write_ips_file_never_writes_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ips.txt"
            write_ips_file(p, ["37.221.93.128", "31.25.239.132"])
            self.assertEqual(read_ips_file(p), ["37.221.93.128", "31.25.239.132"])

            with self.assertRaises(ValueError):
                write_ips_file(p, [])
            with self.assertRaises(ValueError):
                write_ips_file(p, ["10.0.0.1", "999.1.1.1"])
            # После неудачной записи файл остался прежним:
            self.assertEqual(read_ips_file(p), ["37.221.93.128", "31.25.239.132"])


if __name__ == "__main__":
    unittest.main()

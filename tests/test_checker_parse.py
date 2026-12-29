from __future__ import annotations

import unittest
from unittest.mock import patch

from spotify_guard.checker import Checker, build_curl_check_args, evaluate_curl_output
from spotify_guard.curl_runner import parse_json_objects


DOMAINS = [
    {"domain": "open.spotify.com", "path": "/", "expect": [200]},
    {"domain": "api.spotify.com", "path": "/v1/me", "expect": [401]},
    {"domain": "encore.scdn.co", "path": "/", "expect": [200, 403]},
]


class TestCurlParsing(unittest.TestCase):
    def test_parse_concatenated_json_without_separator(self):
        raw = '{"code":200,"tc":0.1,"ssl":0,"host":"a.com"}{"code":401,"tc":0.2,"ssl":0,"host":"b.com"}\n{"code":0,"tc":0,"ssl":0,"host":"c.com"}'
        objs = parse_json_objects(raw)
        self.assertEqual(len(objs), 3)
        self.assertEqual(objs[1]["code"], 401)

    def test_parse_handles_garbage_and_empty(self):
        self.assertEqual(parse_json_objects(""), [])
        self.assertEqual(parse_json_objects("<html>error</html>"), [])
        objs = parse_json_objects('garbage {"code":200,"ssl":0,"host":"x"} more {broken json}')
        self.assertEqual(len(objs), 1)
        self.assertEqual(objs[0]["host"], "x")

    def test_tls_failure_forces_zero_code(self):
        stdout = (
            '{"code":200,"tc":0.05,"ssl":0,"host":"open.spotify.com"}'
            '{"code":200,"tc":0.06,"ssl":19,"host":"api.spotify.com"}'  # SSL verify failed!
        )
        codes, times = evaluate_curl_output(stdout, DOMAINS)
        self.assertEqual(codes["open.spotify.com"], 200)
        self.assertEqual(codes["api.spotify.com"], 0, "При ошибке TLS код не должен засчитываться")
        self.assertEqual(codes["encore.scdn.co"], 0, "Отсутствующий в ответе домен = 0")

    def test_curl_args_never_use_insecure_flag_and_repeat_output_per_url(self):
        args = build_curl_check_args(DOMAINS, "1.2.3.4", 3, 6)
        self.assertNotIn("-k", args)
        self.assertNotIn("--insecure", args)
        self.assertIn("--resolve", args)
        self.assertIn("open.spotify.com:443:1.2.3.4", args)
        self.assertEqual(args.count("-o"), len(DOMAINS))
        self.assertEqual(args.count("NUL"), len(DOMAINS))


class TestCheckerLogic(unittest.TestCase):
    def _fake_probe(self, mapping):
        def _impl(domains, ip, connect_timeout=None, max_time=None):
            spec = mapping.get(ip, {})
            codes = {}
            times = {}
            for d in domains:
                dom = d["domain"]
                if dom in spec:
                    code, tc = spec[dom]
                else:
                    code, tc = 0, 0.0
                codes[dom] = code
                times[dom] = tc
            return codes, times
        return _impl

    def test_check_quick_and_full(self):
        checker = Checker(domains=DOMAINS)
        mapping = {
            "1.1.1.1": {
                "open.spotify.com": (200, 0.05),
                "api.spotify.com": (401, 0.06),
                "encore.scdn.co": (403, 0.04),
            },
            "2.2.2.2": {"open.spotify.com": (301, 0.1)},  # не 200 -> не проходит stage 1
        }
        with patch.object(checker, "probe_domains", side_effect=self._fake_probe(mapping)):
            self.assertEqual(checker.check_quick("1.1.1.1"), (True, 50))
            self.assertEqual(checker.check_quick("2.2.2.2")[0], False)

            full = checker.check_full_for_ip("1.1.1.1")
            self.assertEqual(full.passed_count, 3)
            self.assertEqual(full.ping_ms, 50)
            self.assertEqual(full.total, 3)

    def test_scan_skips_stage2_for_dead_ips_and_sorts(self):
        checker = Checker(domains=DOMAINS, workers=4)
        mapping = {
            "10.10.10.1": {"open.spotify.com": (200, 0.15), "api.spotify.com": (401, 0.1), "encore.scdn.co": (200, 0.1)},
            "10.10.10.2": {"open.spotify.com": (200, 0.05), "api.spotify.com": (401, 0.05), "encore.scdn.co": (200, 0.05)},
            "10.10.10.3": {"open.spotify.com": (200, 0.04)},  # мало доменов: 1/3 < порога 2
            "10.10.10.4": {},  # мёртвый на stage 1
        }
        stage2_ips = []
        orig_full = checker.check_full_for_ip

        def tracked_full(ip):
            stage2_ips.append(ip)
            return orig_full(ip)

        with patch.object(checker, "probe_domains", side_effect=self._fake_probe(mapping)), \
             patch.object(checker, "check_full_for_ip", side_effect=tracked_full):
            results = checker.scan(["10.10.10.1", "10.10.10.2", "10.10.10.3", "10.10.10.4"], min_passed=2)

        self.assertNotIn("10.10.10.4", stage2_ips, "Мёртвый IP не должен идти на этап 2")
        self.assertEqual([r.ip for r in results], ["10.10.10.2", "10.10.10.1", "10.10.10.3"])
        self.assertFalse(results[2].is_working(2))


if __name__ == "__main__":
    unittest.main()

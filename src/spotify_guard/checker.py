"""Быстрая параллельная проверка IP и доменов Spotify через curl.exe.

Этап 1 (быстрый фильтр): каждый IP проверяется на open.spotify.com (ожидается 200),
причём все IP проверяются одновременно через ThreadPoolExecutor — мёртвые адреса
не складываются по времени, как в последовательном .bat.

Этап 2 (полная проверка): для прошедших IP один процесс curl.exe с флагом `--parallel`
запрашивает все домены сразу, проверяя TLS-сертификат (без `-k`) и сверяя HTTP-коды.
"""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable

from .curl_runner import CurlNotFoundError, parse_json_objects, run_curl
from .domains import INTERNET_PROBE_URLS, LIGHT_CHECK_DOMAINS

logger = logging.getLogger("spotify_guard")


@dataclass
class IpResult:
    ip: str
    passed: list[str] = field(default_factory=list)
    codes: dict[str, int] = field(default_factory=dict)
    ping_ms: int = 0
    total: int = 17

    @property
    def passed_count(self) -> int:
        return len(self.passed)

    def is_working(self, min_passed: int) -> bool:
        return self.passed_count >= min_passed

    @property
    def sort_key(self) -> tuple[int, int]:
        return (-self.passed_count, self.ping_ms)


def build_curl_check_args(
    domains: list[dict],
    ip: str | None,
    connect_timeout: int,
    max_time: int,
    parallel: bool = True,
) -> list[str]:
    """Строит аргументы curl. Если ip=None — проверка идёт через обычный системный DNS."""
    args: list[str] = ["-4", "-sS", "--noproxy", "*"]
    if parallel and len(domains) > 1:
        args += ["--parallel", "--parallel-max", str(min(len(domains), 20))]
    args += ["--connect-timeout", str(connect_timeout), "--max-time", str(max_time)]

    for d in domains:
        domain = d["domain"]
        url = f"https://{domain}{d.get('path', '/')}"
        args += ["--resolve", f"{domain}:443:{ip}"] if ip else []
        # ВАЖНО: -o и -w указываем заново перед КАЖДЫМ URL, т.к. в curl они относятся
        # к следующему URL и без повтора тело второго ответа улетит в stdout.
        args += [
            "-o",
            "NUL",
            "-w",
            '{"code":%{http_code},"tc":%{time_connect},"ssl":%{ssl_verify_result},'
            '"host":"%{url.host}"}\n',
            url,
        ]
    return args


def evaluate_curl_output(stdout: str, domains: list[dict]) -> tuple[dict[str, int], dict[str, float]]:
    """Возвращает ({domain: http_code}, {domain: time_connect_sec}) для каждого запрошенного домена."""
    objs = parse_json_objects(stdout)
    by_host: dict[str, dict] = {}
    for obj in objs:
        host = str(obj.get("host", "")).lower()
        if host:
            by_host[host] = obj

    codes: dict[str, int] = {}
    times: dict[str, float] = {}
    for d in domains:
        dom = d["domain"].lower()
        obj = by_host.get(dom, {})
        try:
            code = int(obj.get("code", 0) or 0)
        except (TypeError, ValueError):
            code = 0
        try:
            tc = float(obj.get("tc", 0.0) or 0.0)
        except (TypeError, ValueError):
            tc = 0.0
        try:
            ssl_ok = int(obj.get("ssl", 1)) == 0
        except (TypeError, ValueError):
            ssl_ok = False

        # Если TLS-сертификат не прошёл проверку — считаем запрос неудачным,
        # даже если прокси вернул код 200.
        codes[d["domain"]] = code if ssl_ok else 0
        times[d["domain"]] = tc
    return codes, times


class Checker:
    def __init__(
        self,
        domains: list[dict] | None = None,
        connect_timeout_sec: int = 3,
        max_time_sec: int = 6,
        workers: int = 16,
        light_domains: list[dict] | None = None,
    ) -> None:
        self.domains = domains or []
        self.connect_timeout = connect_timeout_sec
        self.max_time = max_time_sec
        self.workers = max(1, workers)
        self.light_domains = light_domains or LIGHT_CHECK_DOMAINS

    def probe_domains(
        self,
        domains: list[dict],
        ip: str | None,
        connect_timeout: int | None = None,
        max_time: int | None = None,
    ) -> tuple[dict[str, int], dict[str, float]]:
        ct = connect_timeout or self.connect_timeout
        mt = max_time or self.max_time
        args = build_curl_check_args(domains, ip, ct, mt)
        # Внешний таймаут процесса с запасом над --max-time (плюс запас на параллельность).
        process_timeout = max(mt * 2.5, mt + 5)
        try:
            proc = run_curl(args, timeout=process_timeout)
        except CurlNotFoundError:
            # Отсутствие curl.exe — не сетевая ошибка, нельзя маскировать под «IP не работает».
            raise
        except Exception as exc:
            logger.debug("curl завершился с ошибкой для %s: %s", ip or "DNS", exc)
            return {d["domain"]: 0 for d in domains}, {}
        return evaluate_curl_output(proc.stdout, domains)

    def check_quick(self, ip: str) -> tuple[bool, int]:
        """Этап 1: быстрая проверка open.spotify.com == 200. Возвращает (ok, ping_ms)."""
        probe = [{"domain": "open.spotify.com", "path": "/", "expect": [200]}]
        codes, times = self.probe_domains(probe, ip)
        ok = codes.get("open.spotify.com") == 200
        ping = int(round(times.get("open.spotify.com", 0.0) * 1000))
        return ok, ping

    def check_full_for_ip(self, ip: str) -> IpResult:
        """Этап 2: проверка всех доменов для одного IP одним параллельным запуском curl."""
        codes, times = self.probe_domains(self.domains, ip)
        passed: list[str] = []
        for d in self.domains:
            dom = d["domain"]
            code = codes.get(dom, 0)
            if code in d["expect"]:
                passed.append(dom)

        ping = int(round(times.get("open.spotify.com", 0.0) * 1000))
        if ping <= 0 and times:
            positive = [int(round(t * 1000)) for t in times.values() if t > 0]
            ping = min(positive) if positive else 0

        return IpResult(
            ip=ip,
            passed=passed,
            codes=codes,
            ping_ms=ping,
            total=len(self.domains),
        )

    def scan(
        self,
        candidates: list[str],
        min_passed: int = 9,
        progress_cb: Callable[[str], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> list[IpResult]:
        """Полное сканирование списка кандидатов. Возвращает отсортированные результаты всех живых IP.

        Оптимизации планирования:
        - дубли IP убираются до старта (не проверяем один и тот же IP дважды);
        - `as_completed` вместо обхода futures в порядке отправки — результаты собираются
          по мере готовности и медленный/мёртвый первый адрес не тормозит обработку остальных;
        - один пул потоков на оба этапа и `cancel_futures=True` — при отмене или ошибке
          не запускаем сотни ожидающих в очереди проверок.
        """
        candidates = list(dict.fromkeys(candidates))
        if not candidates or (cancel_event and cancel_event.is_set()):
            return []
        if progress_cb:
            progress_cb(f"Проверяю open.spotify.com у {len(candidates)} адресов...")

        started = time.monotonic()
        alive: list[tuple[str, int]] = []
        results: list[IpResult] = []
        aborted = False
        pool = ThreadPoolExecutor(max_workers=self.workers)

        try:
            futures = {pool.submit(self.check_quick, ip): ip for ip in candidates}
            for fut in as_completed(futures):
                if cancel_event and cancel_event.is_set():
                    aborted = True
                    break
                ip = futures[fut]
                try:
                    ok, ping = fut.result()
                except CurlNotFoundError:
                    aborted = True
                    raise
                except Exception:
                    ok, ping = False, 0
                if ok:
                    alive.append((ip, ping))

            if aborted or (cancel_event and cancel_event.is_set()):
                return []

            if progress_cb:
                progress_cb(f"open.spotify.com открылся у {len(alive)} из {len(candidates)}. Полная проверка доменов...")

            futures2 = {pool.submit(self.check_full_for_ip, ip): ip for ip, _ in alive}
            for fut in as_completed(futures2):
                if cancel_event and cancel_event.is_set():
                    aborted = True
                    break
                try:
                    res = fut.result()
                except CurlNotFoundError:
                    aborted = True
                    raise
                except Exception as exc:
                    logger.debug("Ошибка полной проверки IP: %s", exc)
                    continue
                results.append(res)
        finally:
            # На обычном пути ждём завершения потоков; при отмене — снимаем очередь без ожидания.
            pool.shutdown(wait=not aborted, cancel_futures=True)

        if aborted:
            return []

        results.sort(key=lambda r: r.sort_key)
        elapsed = time.monotonic() - started
        if progress_cb:
            ok_n = sum(1 for r in results if r.is_working(min_passed))
            progress_cb(
                f"Сканирование за {elapsed:.1f} сек: рабочих {ok_n} из {len(candidates)} кандидатов"
            )
        return results

    def light_check(self, ip: str | None = None) -> bool:
        """Лёгкая проверка текущего состояния (3 домена одним вызовом curl)."""
        codes, _ = self.probe_domains(self.light_domains, ip)
        return all(codes.get(d["domain"], 0) in d["expect"] for d in self.light_domains)

    def internet_available(self) -> bool:
        """Проверка, что интернет в целом работает (для защиты от переключений при сбое Wi-Fi)."""
        args = ["-4", "-sS", "--noproxy", "*", "-o", "NUL", "--connect-timeout", "3", "--max-time", "5"]
        # Делаем параллельные запросы к 3 независимым сайтам в одном curl-процессе.
        args += ["--parallel", "--parallel-max", "3"]
        for url in INTERNET_PROBE_URLS:
            args += ["-w", '{"code":%{http_code},"ssl":%{ssl_verify_result},"host":"%{url.host}"}\n', url]
        try:
            proc = run_curl(args, timeout=10)
        except CurlNotFoundError:
            raise
        except Exception:
            return False
        objs = parse_json_objects(proc.stdout)
        return any(int(o.get("code", 0) or 0) > 0 for o in objs)

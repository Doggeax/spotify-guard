"""Оркестратор SpotifyGuard: связывает проверку IP, hosts, конфиг, сторож и UI.

Модуль не зависит от pystray, поэтому его можно использовать из консоли (`--check`,
`--apply`, `--remove`), тестов и трея одинаково.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

from . import hostsfile
from .checker import Checker, IpResult
from .config import load_config, save_config
from .curl_runner import CurlNotFoundError, find_curl
from .domains import LIGHT_CHECK_DOMAINS
from .elevation import (
    default_system_hosts_path,
    is_admin,
    run_elevated_apply_and_wait,
    run_self_elevated,
)
from .hostsfile import HostsFileError
from .sources import (
    fetch_remote_list_ips,
    is_valid_candidate_ip,
    parse_ips_file_text,
    read_ips_file,
    write_ips_file,
)
from .spotify_proc import restart_spotify

logger = logging.getLogger("spotify_guard")

CREATE_NO_WINDOW = 0x08000000


@dataclass
class ScanSummary:
    scanned: int = 0
    working: int = 0
    best_ip: str | None = None
    best_passed: int = 0
    best_total: int = 17
    best_ping_ms: int = 0
    hosts_changed: bool = False
    applied: bool = False
    needs_admin: bool = False
    elapsed_sec: float = 0.0
    message: str = ""
    results: list[IpResult] = field(default_factory=list)


def format_results_text(results: list[IpResult], min_passed: int) -> str:
    """Текст results.txt в привычном формате старого батника."""
    stamp = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
    total = results[0].total if results else 17
    lines = [f"Spotify IP - {stamp}", "", "Все проверенные IP:"]
    for r in results:
        status = "РАБОТАЕТ" if r.is_working(min_passed) else "не подходит"
        lines.append(f"{r.ip} - {r.passed_count}/{total} - пинг {r.ping_ms} мс - {status}")

    working = [r for r in results if r.is_working(min_passed)]
    lines += ["", "Рабочие IP:"]
    if working:
        for r in working:
            lines.append(f"{r.ip} - {r.passed_count}/{total} - пинг {r.ping_ms} мс")
    else:
        lines.append("Рабочие IP не найдены.")
    return "\n".join(lines) + "\n"


class GuardService:
    def __init__(
        self,
        data_dir: Path,
        hosts_path: Path | None = None,
        *,
        dry_run: bool = False,
        create_config: bool = True,
        on_update: Callable[[], None] | None = None,
        on_notify: Callable[[str, str], None] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.hosts_path = Path(hosts_path) if hosts_path else default_system_hosts_path()
        self.dry_run = dry_run
        self.create_config = create_config
        self.config_path = self.data_dir / "config.json"
        self.ips_path = self.data_dir / "ips.txt"
        self.results_path = self.data_dir / "results.txt"
        self.results_json_path = self.data_dir / "results.json"
        self.backups_dir = self.data_dir / "backups"
        self.runtime_dir = self.data_dir / "runtime"

        self.on_update = on_update
        self.on_notify = on_notify

        self._lock = threading.RLock()
        self._scan_lock = threading.Lock()
        self._checker_lock = threading.Lock()
        self._hosts_cache_key: tuple[int, int] | None = None
        self._hosts_cache_mapping: dict[str, str] = {}

        if create_config and not self.dry_run:
            try:
                self.data_dir.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                logger.warning("Не удалось создать папку данных %s: %s", self.data_dir, exc)
        self.config = load_config(self.config_path, create_if_missing=create_config and not self.dry_run)

        self._build_checker()

        # Состояние, отображаемое в трее.
        self.state = "starting"
        self.status_text = "Запуск..."
        self.current_ip: str | None = self.get_effective_ip()
        self.last_results: list[IpResult] = self._load_results_json()
        self.last_scan_at: float = 0.0
        self.manual_paused: bool = False
        self.pending_apply: dict | None = None
        self.is_scanning: bool = False
        self.watchdog = None  # назначается при старте в tray/__main__

        self._ensure_ips_file_seed()

    # ------------------------------------------------------------------ setup

    def _build_checker(self) -> None:
        self.checker = Checker(
            domains=self.config["domains"],
            connect_timeout_sec=int(self.config["connect_timeout_sec"]),
            max_time_sec=int(self.config["max_time_sec"]),
            workers=int(self.config["parallel_workers"]),
            light_domains=LIGHT_CHECK_DOMAINS,
        )

    def _ensure_ips_file_seed(self) -> None:
        """При самом первом запуске создаёт ips.txt с IP, которые уже стоят в hosts."""
        if not self.create_config or self.dry_run or self.ips_path.exists():
            return
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            seeds = self.get_hosts_spotify_ips()
            header = (
                "# SpotifyGuard: ваши резервные IP (по одному на строку)\n"
                "# Автоматически очищается только при успешной проверке (рабочие IP найдены).\n"
            )
            body = "\n".join(seeds) + "\n" if seeds else ""
            self.ips_path.write_text(header + body, encoding="utf-8")
        except OSError as exc:
            logger.warning("Не удалось создать начальный ips.txt: %s", exc)

    def _load_results_json(self) -> list[IpResult]:
        try:
            if not self.results_json_path.exists():
                return []
            data = json.loads(self.results_json_path.read_text(encoding="utf-8"))
            out = []
            for item in data.get("results", []):
                out.append(
                    IpResult(
                        ip=item["ip"],
                        passed=list(item.get("passed", [])),
                        codes={k: int(v) for k, v in item.get("codes", {}).items()},
                        ping_ms=int(item.get("ping_ms", 0)),
                        total=int(item.get("total", 17)),
                    )
                )
            return out
        except Exception:
            return []

    def _save_results(self, results: list[IpResult], elapsed_sec: float) -> None:
        if self.dry_run or not self.create_config:
            return
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            min_passed = int(self.config["min_passed_domains"])
            self.results_path.write_text(
                format_results_text(results, min_passed), encoding="utf-8"
            )
            payload = {
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "elapsed_sec": round(elapsed_sec, 2),
                "results": [
                    {
                        "ip": r.ip,
                        "passed": r.passed,
                        "passed_count": r.passed_count,
                        "total": r.total,
                        "ping_ms": r.ping_ms,
                        "codes": r.codes,
                    }
                    for r in results
                ],
            }
            self.results_json_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError as exc:
            logger.warning("Не удалось сохранить results: %s", exc)

    # ------------------------------------------------------------- host state

    def is_using_system_hosts(self) -> bool:
        try:
            return self.hosts_path.resolve() == default_system_hosts_path().resolve()
        except OSError:
            return self.hosts_path == default_system_hosts_path()

    def can_write_hosts_directly(self) -> bool:
        if self.is_using_system_hosts():
            return is_admin()
        return True

    def _invalidate_hosts_cache(self) -> None:
        with self._lock:
            self._hosts_cache_key = None
            self._hosts_cache_mapping = {}

    def _get_hosts_mapping(self) -> dict[str, str]:
        """Отображение домен→IP из hosts с кэшем по (mtime_ns, size).

        Файл `hosts` запрашивается треем, сторожем и подменю выбора IP десятки раз в минуту.
        Вместо чтения и regex-парсинга 700+ строк каждый раз делаем один дешёвый `stat()`,
        а перечитываем и парсим файл только когда он действительно изменился на диске.
        """
        try:
            st = self.hosts_path.stat()
            key = (st.st_mtime_ns, st.st_size)
        except OSError:
            with self._lock:
                self._hosts_cache_key = None
                self._hosts_cache_mapping = {}
            return {}

        with self._lock:
            if self._hosts_cache_key == key:
                return self._hosts_cache_mapping

        try:
            raw = self.hosts_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return {}
        mapping = hostsfile.get_current_spotify_mapping(raw)
        with self._lock:
            self._hosts_cache_key = key
            self._hosts_cache_mapping = mapping
        return mapping

    def _hosts_already_matches(self, ip: str, domains: list[str]) -> bool:
        """True, если hosts уже отображает все указанные домены на этот IP."""
        current = self._get_hosts_mapping()
        wanted = hostsfile.desired_mapping(ip, domains)
        return bool(wanted) and all(current.get(h) == target for h, target in wanted.items())

    def get_hosts_spotify_ips(self) -> list[str]:
        mapping = self._get_hosts_mapping()
        ips = list(dict.fromkeys(mapping.values()))
        return [ip for ip in ips if is_valid_candidate_ip(ip)]

    def get_effective_ip(self) -> str | None:
        """Какой IP сейчас реально используется для open.spotify.com в hosts."""
        ip = self._get_hosts_mapping().get("open.spotify.com")
        return ip if ip and is_valid_candidate_ip(ip) else None

    def _notify(self, title: str, message: str) -> None:
        logger.info("[%s] %s", title, message)
        if self.on_notify and self.config.get("notifications", {}).get("enabled", True):
            try:
                self.on_notify(title, message)
            except Exception as exc:
                logger.debug("Не удалось показать уведомление: %s", exc)

    def _set_state(self, state: str, text: str) -> None:
        # Сбрасываем кэш hosts перед обновлением состояния: после записи hosts мы всегда проходим здесь.
        self._invalidate_hosts_cache()
        ip = self.get_effective_ip()  # stat/чтение файла — вне блокировки _lock
        with self._lock:
            self.state = state
            self.status_text = text
            self.current_ip = ip
        if self.on_update:
            try:
                self.on_update()
            except Exception as exc:
                logger.debug("on_update ошибка: %s", exc)

    # --------------------------------------------------------- config / flags

    def watchdog_enabled(self) -> bool:
        return bool(self.config["watchdog"]["enabled"])

    def set_watchdog_enabled(self, enabled: bool) -> None:
        self.config["watchdog"]["enabled"] = bool(enabled)
        if enabled:
            self.manual_paused = False
        self.save_user_config()
        self._notify("SpotifyGuard", "Автосторож включён" if enabled else "Автосторож выключен")
        if self.watchdog is not None:
            self.watchdog.wake()
        self._refresh_idle_state()

    def toggle_auto_restart_spotify(self) -> None:
        cur = bool(self.config["watchdog"]["auto_restart_spotify"])
        self.config["watchdog"]["auto_restart_spotify"] = not cur
        self.save_user_config()
        self._refresh_idle_state()

    def toggle_notifications(self) -> None:
        cur = bool(self.config.get("notifications", {}).get("enabled", True))
        self.config.setdefault("notifications", {})["enabled"] = not cur
        self.save_user_config()

    def save_user_config(self) -> None:
        if not self.dry_run:
            try:
                save_config(self.config_path, self.config)
            except OSError as exc:
                logger.error("Не удалось сохранить config.json: %s", exc)

    def pause_session(self) -> None:
        self.manual_paused = True
        self._set_state("paused", "Приостановлено вручную")

    def resume_session(self) -> None:
        self.manual_paused = False
        self._refresh_idle_state()
        if self.watchdog is not None:
            self.watchdog.wake()

    def _refresh_idle_state(self) -> None:
        if not self.watchdog_enabled():
            self._set_state("paused", "Автосторож выключен")
        elif self.manual_paused:
            self._set_state("paused", "Приостановлено вручную")
        else:
            ip = self.get_effective_ip()
            suffix = f" (IP {ip})" if ip else " (без IP в hosts — прямое соединение)"
            self._set_state("ok", "Автосторож работает" + suffix)

    # ------------------------------------------------------------ light check

    def run_light_check(self) -> tuple[bool, str | None]:
        """Проверяет текущий IP из hosts (или прямое DNS-соединение, если IP там нет)."""
        find_curl()  # явная ошибка про curl, а не ложный «интернет пропал»
        ip = self.get_effective_ip()
        codes, _ = self.checker.probe_domains(self.checker.light_domains, ip)
        # Критерий быстрой проверки: главная страница открывается (200) и минимум 2 из 3 доменов в норме.
        passed = sum(1 for d in self.checker.light_domains if codes.get(d["domain"], 0) in d["expect"])
        open_ok = codes.get("open.spotify.com", 0) == 200
        ok = open_ok and passed >= 2
        return ok, ip

    def check_internet(self) -> bool:
        return self.checker.internet_available()

    # --------------------------------------------------------------- full scan

    def _collect_candidates(self, progress_cb: Callable[[str], None] | None = None) -> list[str]:
        local_ips = read_ips_file(self.ips_path)
        hosts_ips = self.get_hosts_spotify_ips()
        base = list(dict.fromkeys(local_ips + hosts_ips))

        remote_ips: list[str] = []
        if self.config.get("fetch_remote_lists", True):
            if progress_cb:
                progress_cb("Загружаю публичные списки IP с GitHub...")
            remote_ips, ok_lists = fetch_remote_list_ips(
                list(self.config["list_urls"]),
                timeout_sec=int(self.config.get("remote_lists_timeout_sec", 10)),
            )
            logger.info("С GitHub получено %d IP из %d доступных списков", len(remote_ips), ok_lists)

        all_ips = list(dict.fromkeys(base + remote_ips))
        logger.info(
            "Кандидаты: из ips.txt=%d, из hosts=%d, с GitHub=%d, итого уникальных=%d",
            len(local_ips),
            len(hosts_ips),
            len(remote_ips),
            len(all_ips),
        )
        return all_ips

    def scan_candidates(self, progress_cb: Callable[[str], None] | None = None) -> list[IpResult]:
        """Запускает полный поиск рабочих IP (потокобезопасно, повторный вызов во время сканирования игнорируется)."""
        acquired = self._scan_lock.acquire(blocking=False)
        if not acquired:
            logger.info("Сканирование уже выполняется — повторный запуск пропущен")
            return self.last_results

        started = time.monotonic()
        try:
            find_curl()  # быстрый отказ с понятным сообщением, если системный curl.exe отсутствует
            with self._lock:
                self.is_scanning = True
            self._set_state("scanning", "Идёт поиск рабочих IP...")

            candidates = self._collect_candidates(progress_cb)
            if not candidates:
                logger.warning("Нет ни одного IP-кандидата для проверки")
                return []

            min_passed = int(self.config["min_passed_domains"])
            results = self.checker.scan(candidates, min_passed=min_passed, progress_cb=progress_cb)
            working = [r for r in results if r.is_working(min_passed)]
            elapsed = time.monotonic() - started

            with self._lock:
                self.last_results = results
                self.last_scan_at = time.time()

            self._save_results(results, elapsed)
            logger.info(
                "Проверено %d кандидатов: рабочих %d (порог >=%d) за %.1f сек",
                len(candidates),
                len(working),
                min_passed,
                elapsed,
            )
            return results
        finally:
            with self._lock:
                self.is_scanning = False
            self._scan_lock.release()

    def run_check_only(self) -> list[IpResult]:
        """Режим `--check`: только смотрит. Не меняет hosts, ips.txt и не пишет файлы результатов."""
        return self.scan_candidates()

    def full_scan_and_apply(
        self,
        *,
        reason: str = "manual",
        force_apply: bool = False,
        allow_uac: bool = True,
        show_notifications: bool = True,
        target_ip: str | None = None,
    ) -> ScanSummary:
        """Полное сканирование + выбор лучшего IP + безопасное обновление hosts.

        ips.txt обновляется ТОЛЬКО если найден хотя бы один рабочий IP.
        hosts не меняется, если рабочих IP нет или интернет пропал.
        """
        summary = ScanSummary()
        started = time.monotonic()
        try:
            results = self.scan_candidates()
        except CurlNotFoundError as exc:
            summary.message = str(exc)
            self._set_state("error", summary.message)
            if show_notifications:
                self._notify("SpotifyGuard: нет curl.exe", summary.message)
            return summary
        summary.results = results
        summary.scanned = len(results)
        min_passed = int(self.config["min_passed_domains"])
        working = [r for r in results if r.is_working(min_passed)]
        # Сортируем сами: больше прошедших доменов -> меньше пинг (не полагаемся на порядок входа).
        working.sort(key=lambda r: r.sort_key)
        summary.working = len(working)
        summary.elapsed_sec = time.monotonic() - started

        # 1. Обновляем ips.txt только при успехе (защита от очистки списка при сбое сети).
        if working and not self.dry_run:
            old_ips = read_ips_file(self.ips_path)
            new_ips = [r.ip for r in working]
            removed = len(set(old_ips) - set(new_ips))
            try:
                write_ips_file(self.ips_path, new_ips)
                logger.info("ips.txt: удалено старых/нерабочих — %d, оставлено рабочих — %d", removed, len(new_ips))
            except OSError as exc:
                logger.error("Не удалось обновить ips.txt: %s", exc)
        elif not working:
            logger.info("Рабочих IP не найдено — ips.txt НЕ изменён (защита от очистки при сбое сети).")
            summary.message = "Рабочих IP не найдены. hosts и ips.txt не изменены."
            self.pending_apply = None
            self._set_state("error" if reason == "manual" else self.state, summary.message)
            if show_notifications:
                self._notify("SpotifyGuard: рабочих IP не найдены", summary.message)
            return summary

        # 2. Выбираем IP: либо указанный пользователем, либо лучший из рабочих.
        chosen: IpResult | None = None
        if target_ip is not None:
            # Проверяем выбранный вручную IP прямо сейчас, чтобы знать точный список рабочих доменов.
            chosen = self.checker.check_full_for_ip(target_ip)
            if not chosen.passed:
                summary.message = f"IP {target_ip} сейчас не прошёл ни одного домена. hosts не изменён."
                self._set_state("error", summary.message)
                if show_notifications:
                    self._notify("SpotifyGuard", summary.message)
                return summary
        else:
            chosen = working[0]

        summary.best_ip = chosen.ip
        summary.best_passed = chosen.passed_count
        summary.best_total = chosen.total
        summary.best_ping_ms = chosen.ping_ms

        keep_backups = int(self.config["hosts"]["keep_backups"])
        flush_dns = bool(self.config["hosts"]["flush_dns_on_change"])

        # 3. Применяем к hosts.
        try:
            if self.dry_run:
                summary.message = f"[Тестовый режим] Выбран IP {chosen.ip} ({chosen.passed_count}/{chosen.total}, {chosen.ping_ms} мс). Запись не выполнялась."
                summary.applied = False
                summary.hosts_changed = False
            else:
                if self.can_write_hosts_directly():
                    res = hostsfile.apply_ip(
                        self.hosts_path,
                        chosen.ip,
                        chosen.passed,
                        self.backups_dir,
                        ping_ms=chosen.ping_ms,
                        total_domains=chosen.total,
                        keep_backups=keep_backups,
                        force=force_apply,
                    )
                    summary.hosts_changed = res.changed
                    summary.applied = True
                    if res.changed and flush_dns:
                        flush_dns_cache()
                elif self._hosts_already_matches(chosen.ip, chosen.passed):
                    # Записывать нечего: hosts уже указывает на этот IP. UAC не нужен.
                    summary.applied = True
                    summary.hosts_changed = False
                elif allow_uac:
                    summary.needs_admin = True
                    ok, msg = run_elevated_apply_and_wait(
                        hosts_path=self.hosts_path,
                        backups_dir=self.backups_dir,
                        ip=chosen.ip,
                        domains=chosen.passed,
                        ping_ms=chosen.ping_ms,
                        total_domains=chosen.total,
                        keep_backups=keep_backups,
                        flush_dns=flush_dns,
                        runtime_dir=self.runtime_dir,
                    )
                    if ok:
                        summary.applied = True
                        summary.hosts_changed = True
                    else:
                        summary.applied = False
                        self.pending_apply = {
                            "ip": chosen.ip,
                            "domains": chosen.passed,
                            "ping_ms": chosen.ping_ms,
                            "total": chosen.total,
                        }
                        summary.message = (
                            f"IP {chosen.ip} ({chosen.passed_count}/{chosen.total}) найден, но hosts не обновлён: {msg}. "
                            "Используйте в трее «Применить найденный IP»."
                        )
                        self._set_state("needs_admin", summary.message)
                        if show_notifications:
                            self._notify("SpotifyGuard: нужны права администратора", summary.message)
                        return summary
                else:
                    summary.needs_admin = True
                    self.pending_apply = {
                        "ip": chosen.ip,
                        "domains": chosen.passed,
                        "ping_ms": chosen.ping_ms,
                        "total": chosen.total,
                    }
                    summary.applied = False
                    summary.message = (
                        f"Найден лучший IP {chosen.ip} ({chosen.passed_count}/{chosen.total}). "
                        "Нужны права администратора для записи в hosts."
                    )
                    self._set_state("needs_admin", summary.message)
                    if show_notifications:
                        self._notify("SpotifyGuard: найден IP, нужно подтверждение", summary.message)
                    return summary
        except HostsFileError as exc:
            summary.applied = False
            summary.message = f"Ошибка записи hosts: {exc}"
            self._set_state("error", summary.message)
            if show_notifications:
                self._notify("SpotifyGuard: ошибка hosts", summary.message)
            return summary

        # 4. Финальные действия при успешном применении.
        if summary.applied:
            self.pending_apply = None
            self.manual_paused = False

            if summary.hosts_changed and self.config["watchdog"].get("auto_restart_spotify", False):
                ok_restart, msg_restart = restart_spotify()
                logger.info("Автоперезапуск Spotify: %s", msg_restart)
            elif summary.hosts_changed and show_notifications:
                self._notify(
                    "SpotifyGuard: IP обновлён",
                    f"Выбран {chosen.ip} — {chosen.passed_count}/{chosen.total} доменов, пинг {chosen.ping_ms} мс. "
                    "Перезапустите Spotify, если он не играет (кнопка в меню трея).",
                )

            state = "ok" if self.watchdog_enabled() and not self.manual_paused else "paused"
            wd_text = "Автосторож работает" if state == "ok" else "Автосторож приостановлен"
            summary.message = (
                f"{wd_text}. Текущий IP: {chosen.ip} ({chosen.passed_count}/{chosen.total}, {chosen.ping_ms} мс)"
            )
            self._set_state(state, summary.message)

        summary.elapsed_sec = time.monotonic() - started
        logger.info("Итог применения (%s): %s", reason, summary.message)
        return summary

    def apply_specific_ip(self, ip: str, allow_uac: bool = True, force_apply: bool = True) -> ScanSummary:
        """Применяет конкретный IP (быстро: проверяет домены только на этом IP, не сканируя остальные)."""
        started = time.monotonic()
        summary = ScanSummary()
        if not is_valid_candidate_ip(ip):
            summary.message = f"Некорректный IP: {ip}"
            return summary

        if self.is_scanning:
            summary.message = "Дождитесь окончания текущего сканирования."
            return summary

        try:
            find_curl()
            chosen = self.checker.check_full_for_ip(ip)
        except CurlNotFoundError as exc:
            summary.message = str(exc)
            self._set_state("error", summary.message)
            return summary
        min_passed = int(self.config["min_passed_domains"])
        summary.results = [chosen]
        summary.scanned = 1
        summary.best_ip = chosen.ip
        summary.best_passed = chosen.passed_count
        summary.best_total = chosen.total
        summary.best_ping_ms = chosen.ping_ms
        summary.working = 1 if chosen.is_working(min_passed) else 0

        if not chosen.passed:
            summary.message = f"IP {ip} сейчас не отвечает ни на один домен. hosts не изменён."
            self._set_state("error", summary.message)
            return summary

        keep_backups = int(self.config["hosts"]["keep_backups"])
        flush_dns = bool(self.config["hosts"]["flush_dns_on_change"])

        try:
            if self.dry_run:
                summary.message = f"[Тест] IP {ip} подходит ({chosen.passed_count}/{chosen.total}), запись не выполнялась."
                return summary

            if self.can_write_hosts_directly():
                res = hostsfile.apply_ip(
                    self.hosts_path,
                    chosen.ip,
                    chosen.passed,
                    self.backups_dir,
                    ping_ms=chosen.ping_ms,
                    total_domains=chosen.total,
                    keep_backups=keep_backups,
                    force=force_apply,
                )
                summary.applied = True
                summary.hosts_changed = res.changed
                if res.changed and flush_dns:
                    flush_dns_cache()
            elif self._hosts_already_matches(chosen.ip, chosen.passed):
                summary.applied = True
                summary.hosts_changed = False
            elif allow_uac:
                already_matches = self._hosts_already_matches(chosen.ip, chosen.passed)
                ok, msg = run_elevated_apply_and_wait(
                    hosts_path=self.hosts_path,
                    backups_dir=self.backups_dir,
                    ip=chosen.ip,
                    domains=chosen.passed,
                    ping_ms=chosen.ping_ms,
                    total_domains=chosen.total,
                    keep_backups=keep_backups,
                    flush_dns=flush_dns,
                    runtime_dir=self.runtime_dir,
                )
                if not ok:
                    summary.needs_admin = True
                    summary.message = f"IP {ip} не применён: {msg}"
                    self._set_state("needs_admin", summary.message)
                    return summary
                summary.applied = True
                summary.hosts_changed = not already_matches
            else:
                summary.needs_admin = True
                summary.message = f"Для записи IP {ip} нужны права администратора."
                self._set_state("needs_admin", summary.message)
                return summary
        except HostsFileError as exc:
            summary.message = f"Ошибка записи hosts: {exc}"
            self._set_state("error", summary.message)
            return summary

        if summary.applied and summary.hosts_changed and self.config["watchdog"].get("auto_restart_spotify", False):
            restart_spotify()

        summary.elapsed_sec = time.monotonic() - started
        wd_text = "Автосторож работает" if self.watchdog_enabled() else "Автосторож выключен"
        summary.message = f"{wd_text}. IP {chosen.ip} применён ({chosen.passed_count}/{chosen.total}, {chosen.ping_ms} мс)"
        self._refresh_idle_state()
        return summary

    def apply_pending(self) -> tuple[bool, str]:
        """Применяет ранее найденный IP из `pending_apply` (кнопка в трее)."""
        pending = self.pending_apply
        if not pending:
            return False, "Нет ожидающего применения IP — сначала выполните проверку"

        if self.dry_run:
            return False, "Тестовый режим (dry-run)"

        keep_backups = int(self.config["hosts"]["keep_backups"])
        flush_dns = bool(self.config["hosts"]["flush_dns_on_change"])

        changed = True
        try:
            if self.can_write_hosts_directly():
                res = hostsfile.apply_ip(
                    self.hosts_path,
                    pending["ip"],
                    pending["domains"],
                    self.backups_dir,
                    ping_ms=pending["ping_ms"],
                    total_domains=pending["total"],
                    keep_backups=keep_backups,
                    force=True,
                )
                changed = res.changed
                if res.changed and flush_dns:
                    flush_dns_cache()
            else:
                already_matches = self._hosts_already_matches(pending["ip"], pending["domains"])
                ok, msg = run_elevated_apply_and_wait(
                    hosts_path=self.hosts_path,
                    backups_dir=self.backups_dir,
                    ip=pending["ip"],
                    domains=pending["domains"],
                    ping_ms=pending["ping_ms"],
                    total_domains=pending["total"],
                    keep_backups=keep_backups,
                    flush_dns=flush_dns,
                    runtime_dir=self.runtime_dir,
                )
                if not ok:
                    return False, msg
                changed = not already_matches
        except HostsFileError as exc:
            return False, str(exc)

        self.pending_apply = None
        self.manual_paused = False
        self._refresh_idle_state()
        if changed and self.config["watchdog"].get("auto_restart_spotify", False):
            restart_spotify()
        return True, f"IP {pending['ip']} применён в hosts"

    def _run_elevated_cli(self, mode_flag: str) -> tuple[bool, str]:
        """Один раз поднимает права через UAC для --remove или --restore на целевом hosts.

        Читает точный текст ошибки/успеха от дочернего процесса через временный JSON,
        чтобы пользователь видел причину сбоя (например, отмену бэкапа или блок антивируса).
        """
        import tempfile

        stamp = f"{os.getpid()}_{int(time.time() * 1000)}"
        res_path = Path(tempfile.gettempdir()) / f"sg_cli_elevated_{stamp}.result.json"
        extra = [
            mode_flag,
            "--hosts-path",
            str(self.hosts_path),
            "--data-dir",
            str(self.data_dir),
            "--elevated-result",
            str(res_path),
        ]
        try:
            ok, msg = run_self_elevated(extra, wait=True, timeout_sec=120)
            if res_path.exists():
                try:
                    data = json.loads(res_path.read_text(encoding="utf-8"))
                    if "message" in data:
                        return bool(data.get("ok")), str(data["message"])
                except (OSError, ValueError):
                    pass
            if ok and self.config["hosts"]["flush_dns_on_change"]:
                # На всякий случай сбрасываем кэш и здесь (ребёнок тоже делает flushdns).
                flush_dns_cache()
            return ok, msg
        finally:
            self._invalidate_hosts_cache()
            try:
                if res_path.exists():
                    res_path.unlink()
            except OSError:
                pass

    def remove_spotify_from_hosts(self) -> tuple[bool, str]:
        """Полностью убирает записи Spotify из hosts и ставит автосторож на паузу, чтобы он не вернул их обратно."""
        if self.dry_run:
            return False, "Тестовый режим (dry-run)"
        try:
            if self.can_write_hosts_directly():
                res = hostsfile.remove_spotify(
                    self.hosts_path,
                    self.backups_dir,
                    keep_backups=int(self.config["hosts"]["keep_backups"]),
                )
                if res.changed and self.config["hosts"]["flush_dns_on_change"]:
                    flush_dns_cache()
            else:
                ok, msg = self._run_elevated_cli("--remove")
                if not ok:
                    return False, f"Не удалось удалить Spotify из hosts: {msg}"
        except HostsFileError as exc:
            return False, str(exc)

        # Важно: не переключаем config.json навсегда, но в текущей сессии ставим на паузу,
        # чтобы пользовательское «убери Spotify из hosts» не отменялось сторожем через минуту.
        self.manual_paused = True
        self._set_state("paused", "Записи Spotify удалены из hosts. Автосторож на паузе до ручного запуска.")
        return True, "Записи Spotify удалены из hosts. Чтобы включить обратно — нажмите «Проверить и обновить сейчас» или включите автосторож."

    def restore_reference(self) -> tuple[bool, str]:
        if self.dry_run:
            return False, "Тестовый режим (dry-run)"
        try:
            if not self.can_write_hosts_directly():
                ok, msg = self._run_elevated_cli("--restore")
                if not ok:
                    return False, f"Не удалось восстановить hosts: {msg}"
            else:
                res = hostsfile.restore_clean_reference(
                    self.hosts_path,
                    self.backups_dir,
                    keep_backups=int(self.config["hosts"]["keep_backups"]),
                )
                if res.changed and self.config["hosts"]["flush_dns_on_change"]:
                    flush_dns_cache()
        except HostsFileError as exc:
            return False, str(exc)

        self.manual_paused = True
        self._set_state("paused", "Восстановлен чистый hosts. Автосторож на паузе.")
        return True, "hosts восстановлен из чистого эталона."

    def restart_spotify_action(self) -> tuple[bool, str]:
        return restart_spotify()


def flush_dns_cache() -> bool:
    """Сбрасывает DNS-кэш Windows скрыто."""
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = 0
    try:
        subprocess.run(
            ["ipconfig.exe", "/flushdns"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
            startupinfo=startupinfo,
        )
        logger.info("DNS-кэш сброшен (ipconfig /flushdns)")
        return True
    except Exception as exc:
        logger.warning("Не удалось сбросить DNS-кэш: %s", exc)
        return False

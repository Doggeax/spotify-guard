"""Автосторож: фоновый контроль доступности Spotify и самостоятельная починка IP.

Потребление ресурсов в простое — 0% CPU (поток спит на threading.Event, а не крутит цикл)
и минимум трафика (раз в `interval_sec` один параллельный curl к 3 лёгким эндпоинтам).

Защиты от ложных срабатываний:
- несколько подряд неудачных проверок (`fail_threshold`) перед выводом о поломке;
- обязательная проверка «а интернет в принципе жив?» — если интернета нет, hosts и ips.txt не трогаем;
- пауза (cooldown) между автоматическими сменами IP и между неудачными полными сканированиями;
- ручное удаление Spotify из hosts автоматически ставит сторож на паузу, чтобы он не «воевал» с пользователем.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from .curl_runner import CurlNotFoundError

logger = logging.getLogger("spotify_guard")


class Watchdog:
    def __init__(
        self,
        service,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.service = service
        self.clock = clock or time.monotonic

        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._tick_lock = threading.Lock()

        self.failures = 0
        self.last_switch_ok_at = 0.0
        self.last_full_scan_at = 0.0
        self.next_check_at = self.clock() + 5.0  # первая проверка через 5 сек после старта
        self._last_logged_state: str | None = None

        # Связываем с сервисом, чтобы меню трея могло будить сторож при смене настроек.
        service.watchdog = self

    # --------------------------------------------------------------- controls

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="SpotifyGuard-Watchdog", daemon=True)
        self._thread.start()
        logger.info("Поток автосторожа запущен")

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=5)
        logger.info("Поток автосторожа остановлен")

    def wake(self) -> None:
        """Просыпается сразу (например, после изменения настроек в трее)."""
        self._wake_event.set()

    def _log_state_once(self, state_key: str, message: str, level: int = logging.INFO) -> None:
        """Пишет в журнал только при смене состояния, чтобы не дублировать одну строку каждую минуту."""
        if self._last_logged_state != state_key:
            logger.log(level, "%s", message)
            self._last_logged_state = state_key

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.tick()
            except Exception as exc:
                logger.exception("Неожиданная ошибка в цикле автосторожа: %s", exc)

            try:
                wd = self.service.config.get("watchdog", {})
                interval = max(5, int(wd.get("interval_sec", 60)))
            except Exception:
                interval = 60
            wait_sec = max(1.0, min(float(interval), self.next_check_at - self.clock()))
            self._wake_event.wait(timeout=wait_sec)
            self._wake_event.clear()

    # -------------------------------------------------------------------- tick

    def tick(self) -> None:
        with self._tick_lock:
            if not self.service.watchdog_enabled():
                self.next_check_at = self.clock()
                return
            if self.service.manual_paused or self.service.is_scanning:
                return
            if self.clock() < self.next_check_at:
                return

            wd = self.service.config["watchdog"]
            interval = max(5, int(wd.get("interval_sec", 60)))
            retry_on_fail = max(5, int(wd.get("retry_on_fail_sec", 15)))
            offline_retry = max(10, int(wd.get("offline_retry_sec", 30)))
            threshold = max(1, int(wd.get("fail_threshold", 3)))
            now = self.clock()

            try:
                ok, ip = self.service.run_light_check()
            except CurlNotFoundError as exc:
                # Нет curl.exe — это не поломка IP Spotify. hosts не трогаем, просто сообщаем.
                self.failures = 0
                self.service._set_state("error", str(exc))
                self._log_state_once("no_curl", str(exc), logging.ERROR)
                self.next_check_at = now + interval
                return

            if ok:
                self.failures = 0
                next_at = now + interval
                text = f"Всё работает (IP {ip}, проверка раз в {interval} сек)" if ip else f"Прямое соединение работает (проверка раз в {interval} сек)"
                self.service._set_state("ok", text)
                self._log_state_once("ok", f"Лёгкая проверка пройдена ({ip or 'прямой DNS'})")
                self.next_check_at = next_at
                return

            # Лёгкая проверка не прошла — проверяем, жив ли интернет вообще.
            if not self.service.check_internet():
                self.failures = 0
                self.service._set_state("offline", "Нет интернета — hosts не трогаю, жду сеть...")
                self._log_state_once("offline", "Лёгкая проверка провалена, но интернет недоступен — ждём сеть без действий")
                self.next_check_at = now + offline_retry
                return

            self.failures += 1
            logger.log(
                logging.WARNING if self.failures == 1 else logging.INFO,
                "Лёгкая проверка Spotify не прошла (попытка %d/%d), интернет доступен",
                self.failures,
                threshold,
            )

            if self.failures < threshold:
                self.service._set_state("suspect", f"Сбой связи? Проверка {self.failures}/{threshold}...")
                self.next_check_at = now + retry_on_fail
                return

            # Подтверждённый сбой. Проверяем паузы (cooldown), чтобы не молотить сеть и hosts.
            cooldown_sec = int(wd.get("cooldown_sec", 900))
            failed_cooldown_sec = int(wd.get("failed_scan_cooldown_sec", 600))

            since_switch = now - self.last_switch_ok_at if self.last_switch_ok_at else float("inf")
            if since_switch < cooldown_sec:
                remaining = int(cooldown_sec - since_switch)
                self.service._set_state("cooldown", f"Пауза между сменами IP (осталось {remaining // 60} мин)")
                self._log_state_once("cooldown_switch", f"Смена IP отложена из-за паузы (ещё {remaining} сек)")
                self.next_check_at = now + max(30, min(interval, remaining))
                return

            since_failed_scan = now - self.last_full_scan_at if self.last_full_scan_at else float("inf")
            if since_failed_scan < failed_cooldown_sec:
                remaining = int(failed_cooldown_sec - since_failed_scan)
                self._log_state_once("cooldown_scan", f"Повторное сканирование отложено (прошлый поиск не дал результата, пауза {remaining} сек)")
                self.next_check_at = now + max(20, min(interval, remaining))
                return

            self.last_full_scan_at = now
            self.service._set_state("scanning", "Spotify недоступен — ищу рабочий IP...")

            if not wd.get("auto_apply_hosts", True):
                self.service._notify("SpotifyGuard: Spotify недоступен", "Обнаружен сбой соединения, но авто-смена IP выключена в настройках.")
                self.failures = 0
                self.next_check_at = now + failed_cooldown_sec
                return

            summary = self.service.full_scan_and_apply(
                reason="watchdog",
                allow_uac=bool(wd.get("auto_prompt_uac", False)),
                show_notifications=True,
            )

            self.failures = 0
            if summary.applied:
                self.last_switch_ok_at = now
                self.next_check_at = now + interval
            else:
                # Сканирование не смогло починить — следующая полная попытка не раньше failed_scan_cooldown_sec.
                # За это время продолжаем редкие лёгкие проверки: вдруг связь восстановилась сама.
                self.next_check_at = now + min(interval, failed_cooldown_sec)

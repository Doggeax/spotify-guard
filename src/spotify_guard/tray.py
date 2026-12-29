"""Иконка в системном трее (pystray): меню, статусы и уведомления Windows."""

from __future__ import annotations

import ctypes
import logging
import os
import threading
import time
from pathlib import Path

import pystray
from pystray import Menu, MenuItem

from . import autostart
from .elevation import is_admin, relaunch_self_as_admin
from .icons import draw_status_icon, icon_cache_key
from .service import GuardService

logger = logging.getLogger("spotify_guard")


def _clip(text: str, limit: int) -> str:
    text = str(text or "").replace("\n", " ")
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _confirm_dialog(title: str, message: str) -> bool:
    """Нативное окно Да/Нет (MessageBoxW) для подтверждения действий с hosts."""
    MB_YESNO = 0x00000004
    MB_ICONQUESTION = 0x00000020
    IDYES = 6
    try:
        rc = ctypes.windll.user32.MessageBoxW(None, message, title, MB_YESNO | MB_ICONQUESTION)
        return rc == IDYES
    except Exception:
        return False


class TrayApp:
    def __init__(self, service: GuardService) -> None:
        self.service = service
        self.icon: pystray.Icon | None = None
        self._last_icon_key: str | None = None
        self._last_ui_snapshot: tuple | None = None
        self._icon_images: dict[str, object] = {}
        self._closed = False
        self._autostart_cache: bool = False
        self._autostart_cache_at: float = 0.0
        self._autostart_refreshing: bool = False
        self._autostart_lock = threading.Lock()

        # Подписываемся на обновления от сервиса.
        prev_notify = self.service.on_notify
        self.service.on_notify = self._on_notify
        self.service.on_update = self._on_update
        self._prev_notify_cb = prev_notify

    # ----------------------------------------------------------------- notify

    def _on_notify(self, title: str, message: str) -> None:
        if self.icon is None:
            return
        try:
            # Windows ограничивает szInfo 255 символами, а szInfoTitle 63 символами —
            # превышение вызывает ValueError в ctypes. Обрезаем с запасом.
            self.icon.notify(_clip(message, 250), _clip(title, 60))
        except Exception as exc:
            logger.debug("notify() не сработал: %s", exc)

    def _icon_for_state(self, state: str):
        key = icon_cache_key(state)
        if key not in self._icon_images:
            self._icon_images[key] = draw_status_icon(key)
        return self._icon_images[key]

    def _on_update(self) -> None:
        if self.icon is None or self._closed:
            return
        try:
            snapshot = (
                icon_cache_key(self.service.state),
                self.service.status_text,
                self.service.current_ip,
                self.service.manual_paused,
                self.service.pending_apply is not None,
                self.service.watchdog_enabled(),
                bool(self.service.config.get("watchdog", {}).get("auto_restart_spotify", False)),
                bool(self.service.config.get("notifications", {}).get("enabled", True)),
                self._autostart_cache,
            )
            # pystray перестраивает Win32 HMENU на каждый update_menu() — пропускаем, если ничего не изменилось.
            if snapshot == self._last_ui_snapshot:
                return

            key = snapshot[0]
            if key != self._last_icon_key:
                self.icon.icon = self._icon_for_state(self.service.state)
                self._last_icon_key = key
            ip_part = f"IP {self.service.current_ip}" if self.service.current_ip else "без IP в hosts"
            self.icon.title = _clip(f"SpotifyGuard — {self.service.status_text} | {ip_part}", 125)
            self.icon.update_menu()
            self._last_ui_snapshot = snapshot
        except Exception as exc:
            self._last_ui_snapshot = None
            logger.warning("Ошибка обновления иконки трея: %s", exc, exc_info=True)

    # ------------------------------------------------------------- background

    def _run_in_thread(self, target, *args) -> None:
        def _wrapped():
            try:
                target(*args)
            except Exception as exc:
                logger.exception("Ошибка фоновой операции %s: %s", getattr(target, "__name__", target), exc)
                self._on_notify("SpotifyGuard: ошибка операции", str(exc) or type(exc).__name__)
                self._on_update()

        t = threading.Thread(target=_wrapped, daemon=True)
        t.start()

    def _bg_full_scan(self) -> None:
        summary = self.service.full_scan_and_apply(reason="manual")
        self._notify_summary(summary.message)
        self._on_update()

    def _bg_light_check(self) -> None:
        ok, ip = self.service.run_light_check()
        if ok:
            self.service._set_state("ok", f"Быстрая проверка пройдена (IP {ip or 'прямой DNS'})")
            self._on_notify("SpotifyGuard: проверка пройдена", f"Соединение с Spotify работает ({ip or 'прямой DNS'}).")
        else:
            self._on_notify("SpotifyGuard: проблема связи", "Быстрая проверка не прошла. Запускаю полный поиск...")
            self.service.full_scan_and_apply(reason="manual")

    def _bg_apply_specific(self, ip: str) -> None:
        summary = self.service.apply_specific_ip(ip)
        self._notify_summary(summary.message)
        self._on_update()

    def _bg_apply_pending(self) -> None:
        ok, msg = self.service.apply_pending()
        if ok:
            self._on_notify("SpotifyGuard", msg)
        else:
            self._on_notify("SpotifyGuard: не удалось применить IP", msg)
        self._on_update()

    def _notify_summary(self, message: str) -> None:
        # Сообщение обычно уже отправлено сервисом; при успехе без смены hosts шлём сами.
        self.service._notify("SpotifyGuard", message)

    # -------------------------------------------------------------- menu items

    def _build_menu(self) -> Menu:
        return Menu(
            MenuItem(lambda item: _clip(f"Статус: {self.service.status_text}", 70), None, enabled=False),
            MenuItem(
                lambda item: f"IP в hosts: {self.service.current_ip or 'не задан (прямой DNS)'}",
                None,
                enabled=False,
            ),
            MenuItem(lambda item: f"Автосторож: {'включён' if self.service.watchdog_enabled() else 'выключен'}", None, enabled=False),
            Menu.SEPARATOR,

            MenuItem("Проверить и обновить сейчас", lambda icon, item: self._run_in_thread(self._bg_full_scan), default=True),
            MenuItem("Быстрая проверка связи", lambda icon, item: self._run_in_thread(self._bg_light_check)),
            MenuItem("Применить найденный IP", lambda icon, item: self._run_in_thread(self._bg_apply_pending),
                     visible=lambda item: self.service.pending_apply is not None),
            MenuItem(
                "Выбрать IP из последнего сканирования",
                Menu(lambda: self._working_ip_menu_items()),
            ),
            Menu.SEPARATOR,

            MenuItem(
                "Автосторож (фоновая проверка)",
                self._toggle_watchdog,
                checked=lambda item: self.service.watchdog_enabled(),
            ),
            MenuItem(
                "Приостановить до ручного запуска",
                self._toggle_pause,
                checked=lambda item: self.service.manual_paused,
            ),
            MenuItem(
                "Перезапускать Spotify при смене IP",
                lambda icon, item: self.service.toggle_auto_restart_spotify(),
                checked=lambda item: bool(self.service.config["watchdog"].get("auto_restart_spotify", False)),
            ),
            MenuItem(
                "Уведомления Windows",
                lambda icon, item: self.service.toggle_notifications(),
                checked=lambda item: bool(self.service.config.get("notifications", {}).get("enabled", True)),
            ),
            Menu.SEPARATOR,

            MenuItem("Перезапустить Spotify", lambda icon, item: self._run_in_thread(self._do_restart_spotify)),
            MenuItem("Убрать Spotify из hosts (отключить обход)", self._remove_hosts_action),
            MenuItem("Восстановить чистый эталон hosts…", self._restore_hosts_action),
            Menu.SEPARATOR,

            MenuItem(
                "Автозагрузка с Windows (без UAC)",
                self._toggle_autostart,
                checked=lambda item: self._is_autostart_cached(),
            ),
            MenuItem(
                "Перезапустить программу с правами администратора",
                self._elevate_app_action,
                visible=lambda item: not is_admin(),
            ),
            MenuItem("Открыть папку программы и настроек", lambda icon, item: self._open_path(self.service.data_dir)),
            MenuItem("Открыть журнал (лог)", lambda icon, item: self._open_path(self.service.data_dir / "logs" / "spotify-guard.log")),
            Menu.SEPARATOR,
            MenuItem("Выход", self._quit),
        )

    def _working_ip_menu_items(self):
        min_passed = int(self.service.config["min_passed_domains"])
        working = [r for r in self.service.last_results if r.is_working(min_passed)]
        if not working:
            yield MenuItem("Рабочие IP ещё не найдены — запустите проверку", None, enabled=False)
            return
        # Определяем текущий IP один раз на всё подменю, а не 15 раз (по разу на галочку пункта).
        current_ip = self.service.current_ip or self.service.get_effective_ip()
        for r in working[:15]:
            label = f"{r.ip} — {r.passed_count}/{r.total} доменов, {r.ping_ms} мс"
            yield MenuItem(label, self._make_ip_picker(r.ip), radio=True, checked=self._make_ip_checker(r.ip, current_ip))

    def _make_ip_picker(self, ip: str):
        def _cb(icon, item):
            self._run_in_thread(self._bg_apply_specific, ip)
        return _cb

    def _make_ip_checker(self, ip: str, current_ip: str | None = None):
        def _chk(item):
            return current_ip == ip
        return _chk

    def _toggle_watchdog(self, icon, item) -> None:
        self.service.set_watchdog_enabled(not self.service.watchdog_enabled())
        self._on_update()

    def _toggle_pause(self, icon, item) -> None:
        if self.service.manual_paused:
            self.service.resume_session()
            if self.service.watchdog is not None:
                self.service.watchdog.wake()
        else:
            self.service.pause_session()
        self._on_update()

    def _do_restart_spotify(self) -> None:
        ok, msg = self.service.restart_spotify_action()
        self._on_notify("SpotifyGuard", msg)

    def _remove_hosts_action(self, icon, item) -> None:
        if not _confirm_dialog(
            "SpotifyGuard — отключить обход",
            "Удалить записи Spotify из файла hosts?\n\n"
            "Строки Discord/GitHub и других программ НЕ будут затронуты.\n"
            "Автосторож будет поставлен на паузу, чтобы не вернуть записи обратно.",
        ):
            return

        def _job():
            ok, msg = self.service.remove_spotify_from_hosts()
            self._on_notify("SpotifyGuard" if ok else "SpotifyGuard: ошибка", msg)
            self._on_update()

        self._run_in_thread(_job)

    def _restore_hosts_action(self, icon, item) -> None:
        if not _confirm_dialog(
            "SpotifyGuard — восстановление hosts",
            "Восстановить чистый эталонный hosts?\n\n"
            "Текущий hosts перед этим будет сохранён в папку backups/.\n"
            "Автосторож будет поставлен на паузу.",
        ):
            return

        def _job():
            ok, msg = self.service.restore_reference()
            self._on_notify("SpotifyGuard" if ok else "SpotifyGuard: ошибка", msg)
            self._on_update()

        self._run_in_thread(_job)

    def _refresh_autostart_async(self) -> None:
        """Обновляет кэш автозагрузки в фоне (schtasks.exe никогда не запускается в UI-потоке меню)."""
        with self._autostart_lock:
            if self._autostart_refreshing:
                return
            self._autostart_refreshing = True

        def _job():
            try:
                installed = autostart.is_autostart_installed()
                self._autostart_cache = bool(installed)
                self._autostart_cache_at = time.monotonic()
                if self.icon is not None and not self._closed:
                    self._on_update()
            except Exception as exc:
                logger.debug("Не удалось проверить автозагрузку: %s", exc)
            finally:
                with self._autostart_lock:
                    self._autostart_refreshing = False

        threading.Thread(target=_job, name="SpotifyGuard-AutostartCheck", daemon=True).start()

    def _is_autostart_cached(self) -> bool:
        now = time.monotonic()
        if now - self._autostart_cache_at > 60:
            if self.icon is None:
                # Иконка ещё не создана (например, юнит-тест без реального трея) — простой кэш.
                return self._autostart_cache
            self._refresh_autostart_async()
        return self._autostart_cache

    def _toggle_autostart(self, icon, item) -> None:
        def _job():
            rdir = self.service.runtime_dir
            if self._is_autostart_cached():
                ok, msg = autostart.uninstall_autostart(runtime_dir=rdir)
            else:
                ok, msg = autostart.install_autostart(runtime_dir=rdir)
            self._autostart_cache = autostart.is_autostart_installed()
            self._autostart_cache_at = time.monotonic()
            self._on_notify("SpotifyGuard — автозагрузка", msg)
            self._on_update()

        self._run_in_thread(_job)

    def _elevate_app_action(self, icon, item) -> None:
        # Вызываем в рабочем потоке: ShellExecuteExW("runas") ждёт ответа пользователя в окне UAC,
        # и не должен замораживать цикл сообщений иконки в трее.
        def _job():
            ok, msg = relaunch_self_as_admin(self.service.data_dir, self.service.hosts_path)
            if ok:
                # Закрываем текущую (непривилегированную) копию, освобождая mutex для новой.
                self._quit(icon, item)
            else:
                self._on_notify("SpotifyGuard — права администратора", msg)

        self._run_in_thread(_job)

    def _open_path(self, path: Path) -> None:
        try:
            target = Path(path)
            if target.is_file():
                os.startfile(str(target))
            else:
                target.mkdir(parents=True, exist_ok=True)
                os.startfile(str(target))
        except OSError as exc:
            logger.warning("Не удалось открыть %s: %s", path, exc)

    def _quit(self, icon, item) -> None:
        if self._closed:
            return
        self._closed = True
        logger.info("Выход по запросу пользователя (hosts остаётся в текущем рабочем состоянии)")
        if self.service.watchdog is not None:
            self.service.watchdog.stop()
        try:
            icon.stop()
        except Exception:
            pass

    # ------------------------------------------------------------------- run

    def run(self) -> None:
        icon = pystray.Icon(
            "SpotifyGuard",
            icon=self._icon_for_state(self.service.state),
            title=_clip("SpotifyGuard", 125),
            menu=self._build_menu(),
        )
        self.icon = icon

        def _setup(ic: pystray.Icon) -> None:
            ic.visible = True
            # Заранее прогреваем кэш автозагрузки в фоне, чтобы первое открытие меню было мгновенным.
            self._refresh_autostart_async()
            self.service._refresh_idle_state()
            self._last_ui_snapshot = None
            self._on_update()
            if self.service.watchdog is not None and self.service.watchdog_enabled() and not self.service.manual_paused:
                self.service.watchdog.start()
            logger.info("Иконка в трее запущена (админ: %s, автосторож: %s)", is_admin(), self.service.watchdog_enabled())

        icon.run(setup=_setup)
        self._closed = True

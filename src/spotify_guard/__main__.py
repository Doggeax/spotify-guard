"""Точка входа SpotifyGuard: режим трея (по умолчанию) и консольные команды."""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, hostsfile
from .autostart import install_autostart_elevated, uninstall_autostart_elevated
from .curl_runner import CurlNotFoundError
from .domains import is_allowed_managed_domain
from .elevation import default_system_hosts_path, is_admin
from .logging_setup import setup_logging
from .service import GuardService
from .sources import is_valid_candidate_ip

logger = logging.getLogger("spotify_guard")

_MUTEX_HANDLE = None


def default_data_dir() -> Path:
    """Папка с данными рядом с .exe (или в корне проекта рядом со SpotifyGuard.py при запуске из исходников)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def is_dir_writable(path: Path) -> bool:
    """Честная проверка записи: реально создаём и удаляем временный файл (os.access может врать из-за UAC)."""
    path = Path(path)
    try:
        path.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".sg_write_test_", dir=str(path))
        try:
            os.close(fd)
        finally:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        return True
    except OSError:
        return False


def resolve_data_dir(explicit: Path | None, *, allow_writes: bool = True) -> Path:
    """Выбирает рабочую папку: рядом с .exe, а если она только для чтения — в %LOCALAPPDATA%\\SpotifyGuard.

    Явно переданный пользователем `--data-dir` всегда уважается без изменений.
    """
    if explicit is not None:
        return Path(explicit).resolve()

    candidate = default_data_dir().resolve()
    if not allow_writes or is_dir_writable(candidate):
        return candidate

    local_appdata = os.environ.get("LOCALAPPDATA")
    fallbacks: list[Path] = []
    if local_appdata:
        fallbacks.append(Path(local_appdata) / "SpotifyGuard")
    fallbacks.append(Path(tempfile.gettempdir()) / "SpotifyGuard")

    for fb in fallbacks:
        if is_dir_writable(fb):
            return fb.resolve()
    return candidate


def acquire_single_instance_mutex(retry_seconds: float = 0.0) -> bool:
    """Named mutex — защита от запуска двух копий трея одновременно."""
    global _MUTEX_HANDLE
    if os.name != "nt":
        return True
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p

    deadline = time.monotonic() + retry_seconds
    while True:
        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(None, True, r"Local\SpotifyGuardTrayMutex")
        last_error = ctypes.get_last_error()
        _MUTEX_HANDLE = handle
        if last_error != 183:  # ERROR_ALREADY_EXISTS
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.4)


def _flush_dns() -> None:
    import subprocess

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
            creationflags=0x08000000,  # CREATE_NO_WINDOW
            startupinfo=startupinfo,
        )
    except Exception:
        pass


def handle_elevated_apply(request_file: Path) -> int:
    """Выполняется в дочернем процессе с правами администратора (запись hosts без сети)."""
    try:
        req = json.loads(request_file.read_text(encoding="utf-8"))
        ip = str(req["ip"])
        domains = list(req["domains"])
        hosts_path = Path(req["hosts_path"])
        backups_dir = Path(req["backups_dir"])
        result_path = Path(req["result_path"])
    except Exception as exc:
        print(f"Некорректный файл запроса: {exc}", file=sys.stderr)
        return 2

    ok = False
    message = ""
    try:
        if not is_valid_candidate_ip(ip):
            raise hostsfile.HostsFileError(f"Недопустимый IP: {ip}")
        if not domains or not all(is_allowed_managed_domain(d) for d in domains):
            raise hostsfile.HostsFileError("В запросе домены, не относящиеся к Spotify — запись отклонена")
        if hosts_path.name.lower() != "hosts":
            raise hostsfile.HostsFileError("Целевой файл должен называться hosts")

        res = hostsfile.apply_ip(
            hosts_path,
            ip,
            domains,
            backups_dir,
            ping_ms=int(req.get("ping_ms", 0)),
            total_domains=int(req.get("total_domains", 17)),
            keep_backups=int(req.get("keep_backups", 20)),
            force=True,
        )
        if res.changed and req.get("flush_dns", True):
            _flush_dns()
        ok = True
        message = f"IP {ip} записан в hosts ({res.lines_written} доменов)"
    except Exception as exc:
        ok = False
        message = str(exc)

    try:
        result_path.write_text(
            json.dumps({"ok": ok, "message": message}, ensure_ascii=False),
            encoding="utf-8",
        )
    except OSError:
        pass

    print(message)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="SpotifyGuard",
        description="Автоподбор рабочих IP для Spotify и безопасное управление hosts с автосторожем.",
    )
    parser.add_argument("--version", action="version", version=f"SpotifyGuard {__version__}")

    # Основные режимы
    parser.add_argument("--check", action="store_true", help="Только проверить IP и показать список (ничего не меняет)")
    parser.add_argument("--apply", action="store_true", help="Проверить IP и сразу применить лучший в hosts")
    parser.add_argument("--pick", metavar="IP", help="Проверить конкретный IP и применить его в hosts")
    parser.add_argument("--remove", action="store_true", help="Удалить записи Spotify из hosts (другие строки сохраняются)")
    parser.add_argument("--restore", action="store_true", help="Восстановить чистый эталон hosts из бэкапа")
    parser.add_argument("--status", action="store_true", help="Показать текущий IP в hosts, права и автозагрузку")
    parser.add_argument("--console", action="store_true", help="Запустить автосторож в консоли без иконки в трее (Ctrl+C для выхода)")

    # Пути и режимы безопасности
    parser.add_argument("--hosts-path", type=Path, default=None, help="Путь к файлу hosts (по умолчанию системный)")
    parser.add_argument("--data-dir", type=Path, default=None, help="Папка для config.json, ips.txt, бэкапов и логов")
    parser.add_argument("--dry-run", action="store_true", help="Ничего не писать на диск (ни hosts, ни ips.txt)")

    # Служебные флаги (вызываются программой самой собой)
    parser.add_argument("--elevated-apply", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--elevated-result", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--elevated-autostart", choices=["install", "uninstall"], default=None, help=argparse.SUPPRESS)
    parser.add_argument("--elevated-autostart-result", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--from-elevation-restart", action="store_true", help=argparse.SUPPRESS)
    return parser


def _ensure_utf8_stdio() -> None:
    """Гарантирует читаемый русский UTF-8 в stdout/stderr (в т.ч. у --windowed .exe)."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    # --- Привилегированные помощники (работают один раз и сразу выходят) ---
    if args.elevated_apply is not None:
        setup_logging(None, verbose_console=False)
        return handle_elevated_apply(args.elevated_apply)

    if args.elevated_autostart is not None:
        setup_logging(None, verbose_console=False)
        if args.elevated_autostart == "install":
            ok, msg = install_autostart_elevated()
        else:
            ok, msg = uninstall_autostart_elevated()
        if args.elevated_autostart_result is not None:
            try:
                args.elevated_autostart_result.write_text(
                    json.dumps({"ok": ok, "message": msg}, ensure_ascii=False),
                    encoding="utf-8",
                )
            except OSError:
                pass
        print(msg)
        return 0 if ok else 1

    is_console_mode = any([args.check, args.apply, args.pick, args.remove, args.restore, args.status, args.console])
    # Только `--check` / `--status` / `--dry-run` могут вообще не создавать файлы на диске.
    read_only_mode = args.check or args.status or args.dry_run
    data_dir = resolve_data_dir(args.data_dir, allow_writes=not read_only_mode)
    hosts_path = (args.hosts_path or default_system_hosts_path()).resolve()

    if is_console_mode or read_only_mode:
        # В консольных командах и read-only режимах выводим чистый результат через print и не пишем лог на диск.
        setup_logging(None, verbose_console=False)
    else:
        setup_logging(data_dir / "logs" / "spotify-guard.log", verbose_console=False)

    service = GuardService(
        data_dir=data_dir,
        hosts_path=hosts_path,
        dry_run=args.dry_run,
        create_config=not read_only_mode,
    )

    try:
        return _run_dispatched(args, service, data_dir, hosts_path, is_console_mode)
    except CurlNotFoundError as exc:
        print(f"Ошибка: {exc}")
        logger.error("%s", exc)
        if not is_console_mode and os.name == "nt":
            ctypes.windll.user32.MessageBoxW(None, str(exc), "SpotifyGuard — нет curl.exe", 0x00000010)
        return 1


def _write_optional_result(result_path: Path | None, ok: bool, message: str) -> None:
    if result_path is None:
        return
    try:
        Path(result_path).write_text(
            json.dumps({"ok": ok, "message": message}, ensure_ascii=False),
            encoding="utf-8",
        )
    except OSError:
        pass


def _run_dispatched(
    args: argparse.Namespace,
    service: GuardService,
    data_dir: Path,
    hosts_path: Path,
    is_console_mode: bool,
) -> int:

    if args.status:
        mapping = {}
        try:
            mapping = hostsfile.get_current_spotify_mapping(hosts_path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
        from .autostart import is_autostart_installed

        print(f"SpotifyGuard {__version__}")
        print(f"Папка данных:     {data_dir}")
        print(f"Файл hosts:       {hosts_path}")
        print(f"Права администратора: {'да' if is_admin() else 'нет'}")
        print(f"Автозагрузка:         {'включена' if is_autostart_installed() else 'выключена'}")
        print(f"Автосторож (в конфиге): {'включён' if service.watchdog_enabled() else 'выключен'}")
        print(f"Доменов Spotify в hosts: {len(mapping)}")
        if mapping:
            ip_counts: dict[str, int] = {}
            for ip in mapping.values():
                ip_counts[ip] = ip_counts.get(ip, 0) + 1
            for ip, cnt in sorted(ip_counts.items(), key=lambda kv: -kv[1]):
                print(f"  {ip} — {cnt} доменов")
        return 0

    if args.check:
        results = service.run_check_only()
        from .service import format_results_text

        print(format_results_text(results, int(service.config["min_passed_domains"])))
        return 0 if results else 2

    if args.remove:
        ok, msg = service.remove_spotify_from_hosts()
        _write_optional_result(args.elevated_result, ok, msg)
        print(msg)
        return 0 if ok else 1

    if args.restore:
        ok, msg = service.restore_reference()
        _write_optional_result(args.elevated_result, ok, msg)
        print(msg)
        return 0 if ok else 1

    if args.pick:
        summary = service.apply_specific_ip(args.pick, allow_uac=not args.dry_run)
        print(summary.message)
        return 0 if summary.applied or (args.dry_run and summary.best_passed > 0) else 1

    if args.apply:
        summary = service.full_scan_and_apply(reason="manual")
        print(summary.message)
        return 0 if summary.applied or (args.dry_run and summary.best_ip) else 1

    if args.console:
        from .watchdog import Watchdog

        print(f"SpotifyGuard {__version__} — автосторож в консоли. Ctrl+C для выхода.")
        print("Внимание: для записи в системный hosts без UAC запустите консоль от имени администратора.")

        def on_notify(title: str, msg: str) -> None:
            print(f"[УВЕДОМЛЕНИЕ] {title}: {msg}")

        service.on_notify = on_notify
        wd = Watchdog(service)
        wd.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nОстановка...")
            wd.stop()
        return 0

    # --- Обычный запуск: иконка в трее ---
    retry_mutex = 20.0 if args.from_elevation_restart else 0.0
    if not acquire_single_instance_mutex(retry_seconds=retry_mutex):
        ctypes.windll.user32.MessageBoxW(
            None,
            "SpotifyGuard уже запущен. Найдите его иконку в системном трее (рядом с часами).",
            "SpotifyGuard",
            0x00000040,  # MB_ICONINFORMATION
        )
        return 0

    from .tray import TrayApp
    from .watchdog import Watchdog

    service._set_state("starting", "Запускаю автосторож...")
    Watchdog(service)  # стартует в TrayApp._setup после появления иконки
    app = TrayApp(service)
    try:
        app.run()
    except Exception as exc:
        # Оконное приложение не имеет консоли: показываем ошибку окном, чтобы она не прошла незамеченной.
        logger.exception("Критическая ошибка трея: %s", exc)
        if os.name == "nt":
            ctypes.windll.user32.MessageBoxW(
                None,
                f"SpotifyGuard столкнулся с ошибкой:\n{exc}\n\nПодробности в журнале:\n{data_dir / 'logs' / 'spotify-guard.log'}",
                "SpotifyGuard — ошибка",
                0x00000010,
            )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

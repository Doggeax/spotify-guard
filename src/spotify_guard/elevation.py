"""Работа с правами администратора и повышение привилегий (UAC) только по необходимости.

Проверки сети и работа трея идут без админа. Запись в системный `hosts` требует админа:
- если процесс уже с правами администратора — пишет напрямую и молча;
- если нет — запускает САМУ СЕБЯ с специальным флагом через ShellExecuteExW("runas")
  и ждёт завершения, получая честный код возврата (в т.ч. «пользователь отменил UAC»).
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

logger = logging.getLogger("spotify_guard")

SEE_MASK_NOCLOSEPROCESS = 0x00000040
ERROR_CANCELLED = 1223
SW_SHOWNORMAL = 1


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


_IS_ADMIN_CACHE: bool | None = None


def is_admin() -> bool:
    """Права текущего процесса на его время жизни не меняются — кэшируем результат проверки токена."""
    global _IS_ADMIN_CACHE
    if os.name != "nt":
        return False
    if _IS_ADMIN_CACHE is None:
        try:
            _IS_ADMIN_CACHE = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return _IS_ADMIN_CACHE


def default_system_hosts_path() -> Path:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"


def find_root_launcher() -> Path | None:
    """Ищет SpotifyGuard.py в корне проекта относительно этого файла (не зависит от cwd)."""
    # .../src/spotify_guard/elevation.py -> parents[2] = корень проекта
    candidate = Path(__file__).resolve().parents[2] / "SpotifyGuard.py"
    if candidate.is_file():
        return candidate
    # Вдруг запущено из установленного пакета или другой раскладки — берём argv[0], если это .py
    argv0 = Path(sys.argv[0]).resolve()
    if argv0.suffix.lower() == ".py" and argv0.is_file():
        return argv0
    return None


def build_self_command(extra_args: list[str]) -> tuple[str, str]:
    """Возвращает (путь_к_программе, строка_аргументов) для текущего .exe или скрипта."""
    if getattr(sys, "frozen", False):
        exe = sys.executable
        args = list(extra_args)
    else:
        # При запуске из исходников используем pythonw.exe, чтобы не было чёрного окна.
        exe_dir = Path(sys.executable).parent
        pythonw = exe_dir / "pythonw.exe"
        exe = str(pythonw) if pythonw.is_file() else sys.executable
        launcher = find_root_launcher()
        if launcher is not None:
            args = [str(launcher), *extra_args]
        else:
            args = ["-m", "spotify_guard", *extra_args]

    return exe, subprocess.list2cmdline(args)


def run_self_elevated(extra_args: list[str], wait: bool = True, timeout_sec: int = 90) -> tuple[bool, str]:
    """Запускает копию программы с повышением прав через UAC.

    Возвращает (успех, сообщение). Отмена UAC пользователем обрабатывается без исключений.
    """
    if os.name != "nt":
        return False, "Повышение прав через UAC поддерживается только в Windows"

    file_path, params = build_self_command(extra_args)
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = file_path
    sei.lpParameters = params
    sei.nShow = SW_SHOWNORMAL

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL

    ctypes.set_last_error(0)
    ok = shell32.ShellExecuteExW(ctypes.byref(sei))
    if not ok:
        last_error = ctypes.get_last_error()
        if last_error == ERROR_CANCELLED:
            return False, "Окно UAC отменено пользователем"
        return False, f"Не удалось запросить права администратора (код ошибки {last_error})"

    if not sei.hProcess:
        return False, "UAC не вернул дескриптор процесса"

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    try:
        if not wait:
            return True, "Запущено с повышением прав"

        WAIT_OBJECT_0 = 0
        WAIT_TIMEOUT = 0x00000102
        rc = kernel32.WaitForSingleObject(sei.hProcess, int(timeout_sec * 1000))
        if rc == WAIT_TIMEOUT:
            return False, "Превышено время ожидания подтверждения UAC"
        if rc != WAIT_OBJECT_0:
            return False, "Не удалось дождаться завершения привилегированного процесса"

        exit_code = wintypes.DWORD(1)
        kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code))
        if exit_code.value == 0:
            return True, "Выполнено с правами администратора"
        return False, f"Привилегированная операция завершилась с кодом {exit_code.value}"
    finally:
        kernel32.CloseHandle(sei.hProcess)


def run_elevated_apply_and_wait(
    *,
    hosts_path: Path,
    backups_dir: Path,
    ip: str,
    domains: list[str],
    ping_ms: int,
    total_domains: int,
    keep_backups: int,
    flush_dns: bool,
    runtime_dir: Path,
    timeout_sec: int = 120,
) -> tuple[bool, str]:
    """Создаёт JSON-запрос, запускает привилегированного помощника и читает его ответ."""
    candidates = [Path(runtime_dir)]
    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        candidates.append(Path(local_appdata) / "SpotifyGuard" / "runtime")
    import tempfile

    candidates.append(Path(tempfile.gettempdir()) / "SpotifyGuard-runtime")

    runtime_dir = None
    last_err: OSError | None = None
    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            probe = cand / f".write_test_{os.getpid()}"
            probe.write_text("ok", encoding="ascii")
            probe.unlink()
            runtime_dir = cand
            break
        except OSError as exc:
            last_err = exc
            continue

    if runtime_dir is None:
        return False, f"Нет доступной папки для временных файлов запроса прав ({last_err})"

    stamp = f"{os.getpid()}_{int(time.time() * 1000)}"
    req_path = runtime_dir / f"elevate_apply_{stamp}.json"
    res_path = runtime_dir / f"elevate_apply_{stamp}.result.json"

    request = {
        "hosts_path": str(hosts_path),
        "backups_dir": str(backups_dir),
        "ip": ip,
        "domains": domains,
        "ping_ms": ping_ms,
        "total_domains": total_domains,
        "keep_backups": keep_backups,
        "flush_dns": flush_dns,
        "result_path": str(res_path),
    }
    try:
        req_path.write_text(json.dumps(request, ensure_ascii=False), encoding="utf-8")
    except OSError as exc:
        return False, f"Не удалось записать файл запроса прав: {exc}"

    try:
        ok, msg = run_self_elevated(["--elevated-apply", str(req_path)], wait=True, timeout_sec=timeout_sec)
        result_data = None
        if res_path.exists():
            try:
                result_data = json.loads(res_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                result_data = None

        if result_data is not None:
            if result_data.get("ok"):
                return True, str(result_data.get("message", "hosts обновлён"))
            return False, str(result_data.get("message", "Ошибка записи hosts"))
        return ok, msg
    finally:
        for p in (req_path, res_path):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass


def relaunch_self_as_admin(
    data_dir: Path | None = None,
    hosts_path: Path | None = None,
) -> tuple[bool, str]:
    """Запускает новую копию программы от администратора (текущую можно закрыть после успеха).

    Сохраняет пользовательские --data-dir и --hosts-path, если они были заданы.
    """
    extra = ["--from-elevation-restart"]
    if data_dir is not None:
        extra.extend(["--data-dir", str(data_dir)])
    if hosts_path is not None:
        extra.extend(["--hosts-path", str(hosts_path)])
    return run_self_elevated(extra, wait=False)

"""Поиск и аккуратный перезапуск десктопного Spotify.exe на Windows.

Путь к exe и список процессов получаем через Toolhelp32 API (ctypes), без запуска
PowerShell/WMI — работает мгновенно и не требует сторонних библиотек.
"""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import time
import winreg
from ctypes import wintypes
from pathlib import Path

logger = logging.getLogger("spotify_guard")

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
CREATE_NO_WINDOW = 0x08000000


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def _kernel32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.OpenProcess.restype = wintypes.HANDLE
    k.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k.Process32FirstW.restype = wintypes.BOOL
    k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k.Process32NextW.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    return k


def _query_process_path(kernel32, pid: int) -> str | None:
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        buf_size = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(buf_size.value)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_size)):
            return buf.value
        return None
    finally:
        kernel32.CloseHandle(handle)


def find_spotify_processes() -> list[tuple[int, str | None]]:
    """Возвращает список (pid, путь_к_exe) всех процессов Spotify.exe."""
    if os.name != "nt":
        return []
    kernel32 = _kernel32()
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    invalid_handle = wintypes.HANDLE(-1).value
    if snapshot in (None, 0, invalid_handle):
        return []

    result: list[tuple[int, str | None]] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        has_next = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while has_next:
            if entry.szExeFile.lower() == "spotify.exe":
                pid = int(entry.th32ProcessID)
                result.append((pid, _query_process_path(kernel32, pid)))
            has_next = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return result


def find_spotify_exe() -> str | None:
    """Ищет путь к Spotify.exe: у запущенных процессов -> реестр App Paths -> стандартные пути."""
    for _, path in find_spotify_processes():
        if path and os.path.isfile(path):
            return path

    if os.name == "nt":
        for hive, key_path in (
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\App Paths\Spotify.exe"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Spotify.exe"),
        ):
            try:
                with winreg.OpenKey(hive, key_path) as key:
                    val, _ = winreg.QueryValueEx(key, "")
                    if val and os.path.isfile(val):
                        return val
            except OSError:
                pass

    appdata = os.environ.get("APPDATA", "")
    localappdata = os.environ.get("LOCALAPPDATA", "")
    candidates = [
        Path(appdata) / "Spotify" / "Spotify.exe" if appdata else None,
        Path(localappdata) / "Microsoft" / "WindowsApps" / "Spotify.exe" if localappdata else None,
    ]
    for c in candidates:
        if c is not None and c.is_file():
            return str(c)
    return None


def is_spotify_running() -> bool:
    return len(find_spotify_processes()) > 0


def _run_hidden(args: list[str], timeout: float = 10) -> None:
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = 0
    subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
        startupinfo=startupinfo,
    )


def restart_spotify(graceful_wait_sec: float = 4.0) -> tuple[bool, str]:
    """Пытается мягко закрыть Spotify, при необходимости завершает процессы и запускает заново."""
    exe_path = find_spotify_exe()
    running = is_spotify_running()

    if running:
        try:
            # Без /F taskkill сначала пробует закрыть окна штатно.
            _run_hidden(["taskkill", "/IM", "Spotify.exe"], timeout=8)
        except Exception as exc:
            logger.debug("taskkill (мягкий) ошибка: %s", exc)

        deadline = time.monotonic() + graceful_wait_sec
        while time.monotonic() < deadline and is_spotify_running():
            time.sleep(0.25)

        if is_spotify_running():
            try:
                _run_hidden(["taskkill", "/F", "/IM", "Spotify.exe"], timeout=8)
            except Exception as exc:
                logger.debug("taskkill /F ошибка: %s", exc)
            time.sleep(0.6)

    if not exe_path or not os.path.isfile(exe_path):
        return False, "Не удалось найти путь к Spotify.exe для повторного запуска"

    try:
        subprocess.Popen(
            [exe_path],
            cwd=str(Path(exe_path).parent),
            creationflags=0x00000008,  # DETACHED_PROCESS — независим от нашего процесса
        )
        logger.info("Spotify перезапущен: %s", exe_path)
        return True, "Spotify перезапущен"
    except OSError as exc:
        logger.error("Не удалось запустить Spotify: %s", exc)
        return False, f"Ошибка запуска Spotify: {exc}"

"""Низкоуровневый запуск системного curl.exe без всплывающих окон консоли.

Почему curl.exe, а не requests:
- `curl --resolve` изолирован внутри одного процесса и не меняет глобальный DNS процесса;
- проверка TLS-сертификата включена по умолчанию (никакого `-k`);
- одна команда `curl --parallel` проверяет сразу пачку доменов на указанном IP;
- curl.exe входит в состав Windows 10 и Windows 11.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from functools import lru_cache
from typing import Iterable

CREATE_NO_WINDOW = 0x08000000
STARTF_USESHOWWINDOW = 0x00000001
SW_HIDE = 0


class CurlNotFoundError(RuntimeError):
    pass


@lru_cache(maxsize=4)
def _find_curl_cached(path_env: str, system_root: str) -> str:
    """Ищет curl.exe один раз на конфигурацию PATH (shutil.which сканирует все папки PATH — дорого в цикле)."""
    found = shutil.which("curl.exe") or shutil.which("curl")
    if found:
        return found
    candidate = os.path.join(system_root, "System32", "curl.exe")
    if os.path.isfile(candidate):
        return candidate
    raise CurlNotFoundError(
        "Не найден системный curl.exe. Нужна Windows 10 (1803+) или Windows 11 — "
        "curl.exe входит в состав Windows (обычно C:\\Windows\\System32\\curl.exe)."
    )


def find_curl() -> str:
    path_env = os.environ.get("PATH", "")
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    found = _find_curl_cached(path_env, system_root)
    if not os.path.isfile(found):
        # Например, пользователь удалили/переместили портативный curl — перепроверим пути.
        _find_curl_cached.cache_clear()
        found = _find_curl_cached(path_env, system_root)
    return found


find_curl.cache_clear = _find_curl_cached.cache_clear  # type: ignore[attr-defined]


def run_curl(args: Iterable[str], timeout: float = 20.0) -> subprocess.CompletedProcess:
    """Запускает curl.exe скрыто и возвращает CompletedProcess (stdout/stderr в utf-8)."""
    cmd = [find_curl(), *args]
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = SW_HIDE

    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
        startupinfo=startupinfo,
    )


def parse_json_objects(text: str) -> list[dict]:
    """Извлекает подряд идущие JSON-объекты, даже если между ними нет переноса строки.

    curl при `--parallel` может вывести `{...}{...}` без разделителей, а при сбоях —
    мусор в stderr (который мы не читаем). Используем raw_decode, чтобы разбирать
    любые варианты склейки безопасно.
    """
    decoder = json.JSONDecoder()
    results: list[dict] = []
    idx = 0
    length = len(text)
    while idx < length:
        start = text.find("{", idx)
        if start == -1:
            break
        try:
            obj, end = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            idx = start + 1
            continue
        if isinstance(obj, dict):
            results.append(obj)
        idx = end
    return results

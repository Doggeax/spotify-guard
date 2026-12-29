"""Автозагрузка через Планировщик заданий Windows (schtasks.exe).

Почему Планировщик, а не папка «Автозагрузка» в реестре:
- задача создаётся с `/RL HIGHEST` — программа стартует сразу с правами администратора
  для работы с hosts, БЕЗ ежедневных всплывающих окон UAC;
- полностью прозрачно: задачу видно в `taskschd.msc`, удаляется одной командой;
- ничего не создаётся без явного клика пользователя по пункту меню.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import tempfile
import time
from pathlib import Path

from .elevation import is_admin, run_self_elevated

logger = logging.getLogger("spotify_guard")

TASK_NAME = "SpotifyGuard"
CREATE_NO_WINDOW = 0x08000000


def _text_plausibility_score(text: str) -> int:
    """Оценивает, насколько строка похожа на обычный русский/английский консольный текст.

    Когда CP1251 ошибочно декодируют как CP866, появляются символы псевдографики (╬, ═) и значки (°),
    которые в обычных сообщениях schtasks не встречаются.
    """
    import unicodedata

    score = 0
    for ch in text:
        code = ord(ch)
        if 0x0400 <= code <= 0x04FF:  # кириллица
            score += 3
        elif 32 <= code < 127 or ch in "\r\n\t":  # ASCII текст и переводы строк
            score += 1
        else:
            cat = unicodedata.category(ch)
            if cat.startswith("S") or cat.startswith("C"):  # символы/управляющие/псевдографика
                score -= 4
            else:
                score -= 1
    return score


def decode_console(data: bytes | str | None) -> str:
    """schtasks.exe на русской Windows может выводить CP866 (OEM), CP1251 (ANSI) или UTF-8.

    Выбираем декодирование, дающее наиболее естественный текст, а не мусор из псевдографики.
    """
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    # 1. Валидный UTF-8 однозначен: русский текст в CP866 содержит одиночные байты 0x80-0x9F,
    # которые никогда не образуют корректную последовательность UTF-8.
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # 2. Иначе различаем OEM (CP866) и ANSI (CP1251) по отсутствию псевдографики и мусора.
    best_text = None
    best_score = -10**9
    for enc in ("cp866", "cp1251"):
        try:
            candidate = data.decode(enc)
        except UnicodeDecodeError:
            continue
        score = _text_plausibility_score(candidate)
        if score > best_score:
            best_score = score
            best_text = candidate
    if best_text is not None:
        return best_text
    return data.decode("utf-8", errors="replace")


def _schtasks(args: list[str], timeout: int = 25) -> subprocess.CompletedProcess:
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = 0
    raw = subprocess.run(
        ["schtasks.exe", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
        startupinfo=startupinfo,
    )
    return subprocess.CompletedProcess(
        args=raw.args,
        returncode=raw.returncode,
        stdout=decode_console(raw.stdout),
        stderr=decode_console(raw.stderr),
    )


def _build_task_command() -> str:
    import sys

    from .elevation import find_root_launcher

    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    exe_dir = Path(sys.executable).parent
    pythonw = exe_dir / "pythonw.exe"
    py_exe = str(pythonw) if pythonw.is_file() else sys.executable
    launcher = find_root_launcher()
    if launcher is not None:
        return f'"{py_exe}" "{launcher}"'
    return f'"{py_exe}" -m spotify_guard'


def is_autostart_installed() -> bool:
    try:
        proc = _schtasks(["/Query", "/TN", TASK_NAME])
        return proc.returncode == 0
    except Exception:
        return False


def install_autostart_elevated() -> tuple[bool, str]:
    """Должно вызываться с правами администратора (или напрямую из теста на временной задаче)."""
    cmd = _build_task_command()
    proc = _schtasks(
        ["/Create", "/TN", TASK_NAME, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F", "/TR", cmd]
    )
    if proc.returncode != 0:
        raw_msg = proc.stderr if (proc.stderr and len(proc.stderr) > 0) else (proc.stdout or "")
        msg = decode_console(raw_msg).strip()
        logger.error("schtasks /Create ошибка: %s", msg)
        return False, f"Не удалось создать задачу автозагрузки: {msg[:200]}"
    logger.info("Автозагрузка установлена (задача %s -> %s)", TASK_NAME, cmd)
    return True, "Автозагрузка включена (запуск при входе с правами администратора, без UAC)"


def uninstall_autostart_elevated() -> tuple[bool, str]:
    proc = _schtasks(["/Delete", "/TN", TASK_NAME, "/F"])
    if proc.returncode != 0:
        # Код 1 и «не существует» — задача и так отсутствует.
        logger.info("schtasks /Delete: задача уже удалена или отсутствует")
    logger.info("Автозагрузка отключена")
    return True, "Автозагрузка выключена"


def _run_elevated_autostart(
    mode: str,
    runtime_dir: Path | None = None,
    timeout_sec: int = 120,
) -> tuple[bool, str]:
    """Запускает привилегированную установку/удаление задачи через UAC и получает её точный ответ."""
    rdir = Path(runtime_dir) if runtime_dir is not None else Path(tempfile.gettempdir())
    try:
        rdir.mkdir(parents=True, exist_ok=True)
    except OSError:
        rdir = Path(tempfile.gettempdir())
        try:
            rdir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return False, f"Нет доступной временной папки для автозагрузки: {exc}"
    stamp = f"{os.getpid()}_{int(time.time() * 1000)}"
    res_path = rdir / f"elevate_autostart_{stamp}.result.json"
    try:
        ok, fallback_msg = run_self_elevated(
            ["--elevated-autostart", mode, "--elevated-autostart-result", str(res_path)],
            wait=True,
            timeout_sec=timeout_sec,
        )
        if res_path.exists():
            try:
                data = json.loads(res_path.read_text(encoding="utf-8"))
                return bool(data.get("ok")), str(data.get("message", fallback_msg))
            except (OSError, ValueError):
                pass
        return ok, fallback_msg
    finally:
        try:
            if res_path.exists():
                res_path.unlink()
        except OSError:
            pass


def install_autostart(runtime_dir: Path | None = None) -> tuple[bool, str]:
    if is_admin():
        return install_autostart_elevated()
    return _run_elevated_autostart("install", runtime_dir=runtime_dir)


def uninstall_autostart(runtime_dir: Path | None = None) -> tuple[bool, str]:
    if is_admin():
        return uninstall_autostart_elevated()
    return _run_elevated_autostart("uninstall", runtime_dir=runtime_dir)

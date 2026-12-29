"""Настройка журнала с ограничением размера (не раздувается бесконечно)."""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path


def setup_logging(log_path: Path | None, verbose_console: bool = False) -> logging.Logger:
    logger = logging.getLogger("spotify_guard")
    logger.setLevel(logging.DEBUG if verbose_console else logging.INFO)
    logger.propagate = False

    # Закрываем старые обработчики (полезно при повторной инициализации в тестах).
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")

    file_ok = False
    if log_path is not None:
        try:
            log_path = Path(log_path)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.handlers.RotatingFileHandler(
                log_path,
                maxBytes=256 * 1024,  # 256 КБ на файл
                backupCount=2,        # максимум ~768 КБ суммарно
                encoding="utf-8",
            )
            file_handler.setFormatter(fmt)
            file_handler.setLevel(logging.INFO)
            logger.addHandler(file_handler)
            file_ok = True
        except OSError as exc:
            # Журнал никогда не должен мешать запуску программы (например, папка только для чтения).
            if sys.stderr is not None:
                sys.stderr.write(f"SpotifyGuard: не удалось открыть файл журнала ({exc})\n")

    if verbose_console:
        console = logging.StreamHandler(sys.stderr) if sys.stderr is not None else logging.NullHandler()
        console.setFormatter(fmt)
        console.setLevel(logging.DEBUG)
        logger.addHandler(console)

    if not file_ok and not verbose_console:
        # Не даём logging.lastResort сыпать сообщениями в stderr (например, в тестах).
        logger.addHandler(logging.NullHandler())

    return logger

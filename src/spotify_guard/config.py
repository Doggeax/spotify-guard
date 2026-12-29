"""Конфигурация приложения: значения по умолчанию, загрузка и сохранение."""

from __future__ import annotations

import copy
import json
import logging
import os
from pathlib import Path
from typing import Any

from .domains import DEFAULT_DOMAINS, DEFAULT_LIST_URLS, is_spotify_hostname

logger = logging.getLogger("spotify_guard")

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 1,
    "min_passed_domains": 9,
    "parallel_workers": 16,
    "connect_timeout_sec": 3,
    "max_time_sec": 6,
    "fetch_remote_lists": True,
    "remote_lists_timeout_sec": 10,
    "list_urls": DEFAULT_LIST_URLS,
    "domains": DEFAULT_DOMAINS,
    "hosts": {
        "keep_backups": 20,
        "flush_dns_on_change": True,
    },
    "watchdog": {
        # Автосторож включён по умолчанию.
        "enabled": True,
        # Как часто делать лёгкую проверку (сек).
        "interval_sec": 60,
        # Сколько подряд неудачных проверок считать сбоем (защита от мигания сети).
        "fail_threshold": 3,
        # Интервал повторной быстрой проверки при неудаче, чтобы подтвердить сбой (сек).
        "retry_on_fail_sec": 15,
        # Интервал повторной проверки, когда пропал сам интернет (сек).
        "offline_retry_sec": 30,
        # Минимальная пауза между автоматическими сменами IP (сек).
        "cooldown_sec": 900,
        # Пауза перед повторным полным сканированием, если рабочих IP не нашлось (сек).
        "failed_scan_cooldown_sec": 600,
        # Пытается ли автосторож сам переписывать hosts (если False — только уведомляет).
        "auto_apply_hosts": True,
        # Если программа запущена без прав администратора — автоматически всплывать ли UAC при сбое.
        # По умолчанию False (чтобы не выскакивало окно UAC во время игры): автосторож найдёт IP,
        # уведомит и предложит кнопку «Применить найденный IP» в трее. При автозагрузке через
        # Планировщик заданий программа и так работает с правами администратора (UAC не нужен).
        "auto_prompt_uac": False,
        # Перезапускать ли Spotify.exe после смены IP (по умолчанию выкл., чтобы не сбивать музыку).
        "auto_restart_spotify": False,
    },
    "notifications": {
        "enabled": True,
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _safe_int(value: Any, default: int, min_v: int, max_v: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(min_v, min(max_v, value))


def _safe_bool(value: Any, default: bool) -> bool:
    return value if isinstance(value, bool) else default


def _safe_domains(value: Any) -> list[dict]:
    """Проверяет список доменов из конфига: только Spotify-домены и корректные HTTP-коды."""
    if not isinstance(value, list):
        return copy.deepcopy(DEFAULT_DOMAINS)
    out: list[dict] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, dict):
            continue
        dom = str(item.get("domain", "")).strip().lower()
        if not dom or dom in seen or not is_spotify_hostname(dom):
            continue
        path = item.get("path", "/")
        if not isinstance(path, str) or not path.startswith("/"):
            path = "/"
        raw_expect = item.get("expect")
        if not isinstance(raw_expect, list):
            continue
        expect = [
            c for c in raw_expect
            if isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599
        ]
        if not expect:
            continue
        seen.add(dom)
        out.append({"domain": dom, "path": path, "expect": expect})
    return out if out else copy.deepcopy(DEFAULT_DOMAINS)


def normalize_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Приводит настройки к безопасным типам и диапазонам, чтобы опечатка в JSON не роняла программу."""
    result = _deep_merge(DEFAULT_CONFIG, cfg if isinstance(cfg, dict) else {})

    result["domains"] = _safe_domains(result.get("domains"))
    total_domains = len(result["domains"])
    result["min_passed_domains"] = _safe_int(
        result.get("min_passed_domains"), DEFAULT_CONFIG["min_passed_domains"], 1, total_domains
    )
    result["parallel_workers"] = _safe_int(result.get("parallel_workers"), 16, 1, 64)
    result["connect_timeout_sec"] = _safe_int(result.get("connect_timeout_sec"), 3, 1, 60)
    result["max_time_sec"] = _safe_int(result.get("max_time_sec"), 6, 1, 120)
    result["fetch_remote_lists"] = _safe_bool(result.get("fetch_remote_lists"), True)
    result["remote_lists_timeout_sec"] = _safe_int(result.get("remote_lists_timeout_sec"), 10, 2, 60)

    urls = result.get("list_urls")
    if isinstance(urls, list):
        clean_urls = [u.strip() for u in urls if isinstance(u, str) and u.strip().startswith("https://")]
        result["list_urls"] = clean_urls
    else:
        result["list_urls"] = list(DEFAULT_LIST_URLS)

    hosts_cfg = result.get("hosts") if isinstance(result.get("hosts"), dict) else {}
    result["hosts"] = {
        "keep_backups": _safe_int(hosts_cfg.get("keep_backups"), 20, 1, 500),
        "flush_dns_on_change": _safe_bool(hosts_cfg.get("flush_dns_on_change"), True),
    }

    wd_default = DEFAULT_CONFIG["watchdog"]
    wd_in = result.get("watchdog") if isinstance(result.get("watchdog"), dict) else {}
    result["watchdog"] = {
        "enabled": _safe_bool(wd_in.get("enabled"), wd_default["enabled"]),
        "interval_sec": _safe_int(wd_in.get("interval_sec"), wd_default["interval_sec"], 5, 86400),
        "fail_threshold": _safe_int(wd_in.get("fail_threshold"), wd_default["fail_threshold"], 1, 20),
        "retry_on_fail_sec": _safe_int(wd_in.get("retry_on_fail_sec"), wd_default["retry_on_fail_sec"], 5, 3600),
        "offline_retry_sec": _safe_int(wd_in.get("offline_retry_sec"), wd_default["offline_retry_sec"], 10, 3600),
        "cooldown_sec": _safe_int(wd_in.get("cooldown_sec"), wd_default["cooldown_sec"], 0, 86400),
        "failed_scan_cooldown_sec": _safe_int(
            wd_in.get("failed_scan_cooldown_sec"), wd_default["failed_scan_cooldown_sec"], 30, 86400
        ),
        "auto_apply_hosts": _safe_bool(wd_in.get("auto_apply_hosts"), wd_default["auto_apply_hosts"]),
        "auto_prompt_uac": _safe_bool(wd_in.get("auto_prompt_uac"), wd_default["auto_prompt_uac"]),
        "auto_restart_spotify": _safe_bool(
            wd_in.get("auto_restart_spotify"), wd_default["auto_restart_spotify"]
        ),
    }

    notif_in = result.get("notifications") if isinstance(result.get("notifications"), dict) else {}
    result["notifications"] = {
        "enabled": _safe_bool(notif_in.get("enabled"), True),
    }
    return result


def load_config(config_path: Path, create_if_missing: bool = True) -> dict[str, Any]:
    config_path = Path(config_path)
    if not config_path.exists():
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        if create_if_missing:
            try:
                save_config(config_path, cfg)
            except OSError as exc:
                logger.warning("Не удалось создать config.json: %s", exc)
        return cfg

    try:
        raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
        if not isinstance(raw, dict):
            raise ValueError("config.json должен содержать JSON-объект")
        return normalize_config(raw)
    except (OSError, ValueError) as exc:
        logger.error("Ошибка чтения config.json (%s) — использую настройки по умолчанию", exc)
        return copy.deepcopy(DEFAULT_CONFIG)


def save_config(config_path: Path, cfg: dict[str, Any]) -> None:
    """Атомарная запись конфига (через временный файл уникального PID и замену)."""
    config_path = Path(config_path)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = config_path.with_name(f"{config_path.name}.{os.getpid()}.tmp")
    try:
        tmp_path.write_text(
            json.dumps(cfg, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        tmp_path.replace(config_path)
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass

"""Сбор IP-кандидатов: локальный ips.txt, текущий hosts и публичные списки на GitHub.

Списки с GitHub скачиваются ТОЛЬКО как текст и парсятся — ничего из скачанного
не сохраняется как исполняемый файл и не запускается.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from typing import Iterable

from .curl_runner import run_curl
from .domains import is_spotify_hostname

logger = logging.getLogger("spotify_guard")


@lru_cache(maxsize=32768)
def _is_global_ipv4_clean(value: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    # is_global == False отсекает 0.0.0.0/8, 10/8, 127/8, 169.254/16, 172.16/12,
    # 192.168/16, CGNAT 100.64/10, multicast и зарезервированные сети.
    return bool(addr.is_global and not addr.is_multicast)


def is_valid_candidate_ip(value: str) -> bool:
    """Строгая проверка IPv4: только публичные unicast-адреса, без локальных/служебных.

    Результат кэшируется: публичные списки сильно пересекаются, и на сканировании
    сотни одних и тех же адресов проверяются многократно.
    """
    clean = value.strip()
    return _is_global_ipv4_clean(clean) if clean else False


def parse_hosts_text_for_ips(text: str) -> list[str]:
    """Достаёт IP из строк hosts-файла, где есть домены Spotify.

    Учитывает несколько доменов на одной строке, табы и комментарии после `#`.
    Сначала проверяем имена доменов (быстро) и только потом валидируем IP —
    так строки Discord/GitHub/Telegram отбрасываются без создания IPv4Address.
    """
    found: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        tokens = line.split()
        if len(tokens) < 2:
            continue
        if not any(is_spotify_hostname(h) for h in tokens[1:]):
            continue
        ip = tokens[0]
        if is_valid_candidate_ip(ip):
            found.append(ip)
    return found


def dedup_keep_order(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def parse_ips_file_text(text: str) -> list[str]:
    """Читает ips.txt: понимает и голые IP на строке, и строки вида `IP домен`."""
    result: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        first_token = line.split()[0]
        if is_valid_candidate_ip(first_token):
            result.append(first_token)
    return dedup_keep_order(result)


def read_ips_file(path: Path) -> list[str]:
    path = Path(path)
    if not path.exists():
        return []
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        logger.warning("Не удалось прочитать %s: %s", path, exc)
        return []
    return parse_ips_file_text(text)


def write_ips_file(path: Path, ips: list[str]) -> None:
    """Перезаписывает ips.txt списком рабочих IP (вызывающий код сам проверяет, что он непустой!)."""
    if not ips:
        raise ValueError("Запрещено записывать пустой ips.txt (защита от очистки при сбое)")
    clean = dedup_keep_order(ip for ip in ips if is_valid_candidate_ip(ip))
    if not clean:
        raise ValueError("Нет валидных IP для записи в ips.txt")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    header = "# SpotifyGuard: рабочие IP (обновляются автоматически только при удачной проверке)\n"
    content = header + "\n".join(clean) + "\n"
    tmp = path.with_suffix(".txt.tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


_IP_RE = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")


def extract_ips_from_list_text(text: str) -> list[str]:
    """То же, что parse_hosts_text_for_ips, но дополнительно пропускает строки без IP в начале.

    Один проход с дедупликацией по ходу (без повторного разбора каждой строки) —
    заметно быстрее на списках в десятки и сотни тысяч строк.
    """
    seen: set[str] = set()
    out: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        tokens = line.split()
        if len(tokens) < 2 or not _IP_RE.match(tokens[0]):
            continue
        ip = tokens[0]
        if ip in seen:
            continue
        if not any(is_spotify_hostname(h) for h in tokens[1:]):
            continue
        if not is_valid_candidate_ip(ip):
            continue
        seen.add(ip)
        out.append(ip)
    return out


def fetch_remote_list_ips(
    urls: list[str],
    timeout_sec: int = 10,
    max_workers: int = 8,
) -> tuple[list[str], int]:
    """Скачивает публичные списки параллельно. Возвращает (IP, число успешно скачанных списков)."""
    if not urls:
        return [], 0

    def _fetch(url: str) -> list[str]:
        try:
            proc = run_curl(
                [
                    "-4",
                    "-sS",
                    "-L",
                    "--noproxy",
                    "*",
                    "--max-time",
                    str(timeout_sec),
                    url,
                ],
                timeout=timeout_sec + 5,
            )
            if proc.returncode != 0:
                return []
            return extract_ips_from_list_text(proc.stdout)
        except Exception as exc:  # сеть/таймаут не должны ронять программу
            logger.debug("Список %s недоступен: %s", url, exc)
            return []

    collected: list[str] = []
    ok_lists = 0
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for ips in pool.map(_fetch, urls):
            if ips:
                ok_lists += 1
                collected.extend(ips)

    return dedup_keep_order(collected), ok_lists

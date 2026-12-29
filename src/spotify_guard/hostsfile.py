"""Безопасная работа с файлом hosts.

Правила безопасности:
1. Управляем только своим блоком между маркерами SPOTIFY-GUARD и строками с доменами
   Spotify/SCDN. Строки Discord, Telegram, GitHub, Roblox и комментарии не трогаются
   и сохраняются в исходном порядке, кодировке и с теми же переносами строк (CRLF/LF).
2. Перед любой записью делается точный побайтовый бэкап в backups/.
   Отдельно хранится `hosts_clean_reference.bak` — чистый эталон (текущий hosts без
   строк Spotify и маркеров, но со всеми записями других программ). Он создаётся один
   раз и сам не перезаписывается.
3. Никогда не записываем пустой или потерявший все строки hosts по ошибке.
4. Удаляем старые «безмаркерные» записи Spotify (оставленные старыми .bat-скриптами),
   чтобы они не перекрывали наш блок — в Windows первая строка для домена выигрывает.
5. Если атрибут «Только чтение» стоял на hosts — снимаем его на время записи и
   обязательно возвращаем обратно.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .domains import is_spotify_hostname

logger = logging.getLogger("spotify_guard")

MARKER_START = "# SPOTIFY-GUARD START"
MARKER_END = "# SPOTIFY-GUARD END"
CLEAN_REFERENCE_NAME = "hosts_clean_reference.bak"


class HostsFileError(RuntimeError):
    pass


@dataclass
class WriteResult:
    changed: bool
    backup_path: Path | None = None
    lines_written: int = 0


def _decode_hosts(raw: bytes) -> tuple[str, str, bool]:
    """Возвращает (текст, кодировка_для_записи, наличие_BOM)."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8", True
    try:
        return raw.decode("utf-8"), "utf-8", False
    except UnicodeDecodeError:
        return raw.decode("cp1251", errors="replace"), "cp1251", False


def _encode_hosts(text: str, encoding: str, has_bom: bool) -> bytes:
    if has_bom:
        return b"\xef\xbb\xbf" + text.encode("utf-8")
    return text.encode(encoding, errors="replace")


def _detect_eol(text: str) -> str:
    crlf = text.count("\r\n")
    lf = text.count("\n") - crlf
    return "\r\n" if crlf >= lf else "\n"


def _is_marker_start(line: str) -> bool:
    return line.strip().startswith(MARKER_START)


def _is_marker_end(line: str) -> bool:
    return line.strip().startswith(MARKER_END)


def _is_spotify_mapping_line(line: str) -> bool:
    """Строка вида `<IP> домен...` (не комментарий), содержащая домен Spotify."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return False
    body = stripped.split("#", 1)[0].strip()
    tokens = body.split()
    if len(tokens) < 2:
        return False
    # Сначала дешёвая проверка имён доменов — ipaddress.ip_address() зовём только для строк Spotify.
    if not any(is_spotify_hostname(tok) for tok in tokens[1:]):
        return False
    try:
        ipaddress.ip_address(tokens[0])
    except ValueError:
        return False
    return True


def clean_lines(lines: list[str]) -> list[str]:
    """Убирает наш управляемый блок и все строки с доменами Spotify, оставляя остальное."""
    out: list[str] = []
    in_block = False
    for line in lines:
        if _is_marker_start(line):
            in_block = True
            continue
        if in_block:
            if _is_marker_end(line):
                in_block = False
            continue
        if _is_marker_end(line):
            # Одиночный закрывающий маркер без открывающего тоже убираем.
            continue
        if _is_spotify_mapping_line(line):
            continue
        out.append(line)

    # Обрезаем пустые строки только в самом конце файла, чтобы блок лёг аккуратно.
    while out and not out[-1].strip():
        out.pop()
    return out


def get_current_spotify_mapping(text: str) -> dict[str, str]:
    """Возвращает фактическое отображение домен→IP (первое вхождение домена, как в Windows)."""
    mapping: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = stripped.split("#", 1)[0].split()
        if len(tokens) < 2:
            continue
        # Отбираем только новые Spotify-домены с этой строки; если их нет — IP не парсим вовсе.
        new_hosts = []
        for host in tokens[1:]:
            h = host.lower()
            if h not in mapping and is_spotify_hostname(h) and h not in new_hosts:
                new_hosts.append(h)
        if not new_hosts:
            continue
        try:
            ipaddress.ip_address(tokens[0])
        except ValueError:
            continue
        for h in new_hosts:
            mapping[h] = tokens[0]
    return mapping


def desired_mapping(ip: str, domains: list[str]) -> dict[str, str]:
    clean_ip = str(ipaddress.IPv4Address(ip))
    result: dict[str, str] = {}
    for d in domains:
        h = d.strip().lower().rstrip(".")
        if h and is_spotify_hostname(h):
            result[h] = clean_ip
    return result


def build_content(
    original_text: str,
    eol: str,
    ip: str | None = None,
    domains: list[str] | None = None,
    ping_ms: int = 0,
    total_domains: int = 17,
) -> tuple[str, int]:
    """Формирует новое содержимое hosts. Если ip=None — просто удаляет Spotify-записи."""
    kept = clean_lines(original_text.splitlines())
    block_lines: list[str] = []
    count = 0

    if ip is not None and domains:
        valid_domains: list[str] = []
        seen: set[str] = set()
        for d in domains:
            h = d.strip().lower()
            if is_spotify_hostname(h) and h not in seen:
                seen.add(h)
                valid_domains.append(h)
        if not valid_domains:
            raise HostsFileError("Список доменов для записи пуст или не относится к Spotify")

        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        block_lines.append(f"{MARKER_START} - не редактировать вручную")
        block_lines.append(f"# Обновлено: {stamp} | доменов: {len(valid_domains)}/{total_domains} | TCP: {ping_ms} мс")
        for h in valid_domains:
            block_lines.append(f"{ip} {h}")
            count += 1
        block_lines.append(MARKER_END)

    all_lines = list(kept)
    if block_lines:
        all_lines.append("")
        all_lines.extend(block_lines)

    text = eol.join(all_lines) + eol if all_lines else ""
    return text, count


def _read_raw_and_meta(hosts_path: Path) -> tuple[bytes, str, str, bool, str, bool]:
    """Возвращает (raw_bytes, текст, eol, has_bom, encoding, is_readonly)."""
    try:
        raw = hosts_path.read_bytes()
    except OSError as exc:
        raise HostsFileError(f"Не удалось прочитать {hosts_path}: {exc}") from exc

    try:
        text, enc, bom = _decode_hosts(raw)
    except Exception as exc:
        raise HostsFileError(f"Не удалось декодировать {hosts_path}: {exc}") from exc

    eol = _detect_eol(text)
    st = hosts_path.stat()
    is_readonly = bool(st.st_mode & stat.S_IREAD) and not bool(st.st_mode & stat.S_IWRITE)
    # На Windows флаг «Только чтение» надёжнее проверять через FILE_ATTRIBUTE_READONLY.
    if os.name == "nt":
        try:
            attrs = os.stat(hosts_path).st_file_attributes  # type: ignore[attr-defined]
            is_readonly = bool(attrs & 1)
        except (AttributeError, OSError):
            pass
    return raw, text, eol, bom, enc, is_readonly


def _make_backups(
    raw: bytes,
    clean_text: str,
    eol: str,
    bom: bool,
    enc: str,
    backups_dir: Path,
    keep_backups: int,
) -> Path:
    backups_dir = Path(backups_dir)
    try:
        backups_dir.mkdir(parents=True, exist_ok=True)

        stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        backup_path = backups_dir / f"hosts_{stamp}.bak"
        counter = 1
        while backup_path.exists():
            backup_path = backups_dir / f"hosts_{stamp}_{counter}.bak"
            counter += 1
        backup_path.write_bytes(raw)

        # Эталонный чистый hosts сохраняем только один раз — он не перезаписывается дальше.
        ref_path = backups_dir / CLEAN_REFERENCE_NAME
        if not ref_path.exists() and clean_text.strip():
            ref_path.write_bytes(_encode_hosts(clean_text + (eol if not clean_text.endswith(eol) else ""), enc, bom))
    except OSError as exc:
        raise HostsFileError(
            f"Не удалось создать резервную копию в {backups_dir} ({exc}). "
            "Запись hosts отменена ради безопасности."
        ) from exc

    # Удаляем старые бэкапы сверх лимита. Строгий regex гарантирует, что эталон
    # `hosts_clean_reference.bak` и ручные `hosts_before_restore_*.bak` сюда не попадут.
    pattern = re.compile(r"^hosts_\d{4}-\d{2}-\d{2}_\d{6}(?:_\d+)?\.bak$")
    backups = sorted(
        (p for p in backups_dir.iterdir() if p.is_file() and pattern.match(p.name)),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for old in backups[max(1, keep_backups):]:
        try:
            old.unlink()
        except OSError:
            pass

    return backup_path


def _write_raw_preserving_attributes(hosts_path: Path, payload: bytes, is_readonly: bool) -> None:
    if not payload.strip():
        raise HostsFileError("Защита: попытка записать пустой hosts отклонена")

    if is_readonly and os.name == "nt":
        try:
            os.chmod(hosts_path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
    try:
        with open(hosts_path, "wb") as fh:
            fh.write(payload)
            fh.flush()
    except OSError as exc:
        raise HostsFileError(
            f"Не удалось записать {hosts_path} ({exc}). Нужны права администратора."
        ) from exc
    finally:
        if is_readonly and os.name == "nt":
            try:
                os.chmod(hosts_path, stat.S_IREAD)
            except OSError:
                pass


def apply_ip(
    hosts_path: Path,
    ip: str,
    domains: list[str],
    backups_dir: Path,
    *,
    ping_ms: int = 0,
    total_domains: int = 17,
    keep_backups: int = 20,
    force: bool = False,
) -> WriteResult:
    """Записывает IP и прошедшие домены в hosts. Если всё уже так — ничего не пишет."""
    hosts_path = Path(hosts_path)
    ip = str(ipaddress.IPv4Address(ip))
    wanted = desired_mapping(ip, domains)
    if not wanted:
        raise HostsFileError("Пустой список доменов — запись отменена")

    raw, text, eol, bom, enc, is_readonly = _read_raw_and_meta(hosts_path)
    current = get_current_spotify_mapping(text)

    if not force and current == wanted:
        logger.info("hosts уже указывает на %s (%d доменов) — запись не требуется", ip, len(wanted))
        return WriteResult(changed=False, lines_written=len(wanted))

    clean_text = eol.join(clean_lines(text.splitlines()))
    new_text, count = build_content(
        text,
        eol,
        ip=ip,
        domains=[d for d in wanted.keys()],
        ping_ms=ping_ms,
        total_domains=total_domains,
    )
    payload = _encode_hosts(new_text, enc, bom)

    backup = _make_backups(raw, clean_text, eol, bom, enc, Path(backups_dir), keep_backups)
    _write_raw_preserving_attributes(hosts_path, payload, is_readonly)

    logger.info(
        "hosts обновлён: IP %s, доменов %d/%d (бэкап: %s)",
        ip,
        count,
        total_domains,
        backup.name,
    )
    return WriteResult(changed=True, backup_path=backup, lines_written=count)


def remove_spotify(
    hosts_path: Path,
    backups_dir: Path,
    *,
    keep_backups: int = 20,
) -> WriteResult:
    """Убирает все записи Spotify и блок маркеров из hosts, сохраняя остальные строки."""
    hosts_path = Path(hosts_path)
    raw, text, eol, bom, enc, is_readonly = _read_raw_and_meta(hosts_path)
    new_text, _ = build_content(text, eol, ip=None)
    payload = _encode_hosts(new_text, enc, bom)

    if payload == raw:
        return WriteResult(changed=False)

    clean_text = eol.join(clean_lines(text.splitlines()))
    backup = _make_backups(raw, clean_text, eol, bom, enc, Path(backups_dir), keep_backups)
    _write_raw_preserving_attributes(hosts_path, payload, is_readonly)
    logger.info("Из hosts удалены записи Spotify (бэкап: %s)", backup.name)
    return WriteResult(changed=True, backup_path=backup)


def restore_clean_reference(
    hosts_path: Path,
    backups_dir: Path,
    *,
    keep_backups: int = 20,
) -> WriteResult:
    """Восстанавливает эталонный чистый hosts (с предварительным бэкапом текущего)."""
    hosts_path = Path(hosts_path)
    ref_path = Path(backups_dir) / CLEAN_REFERENCE_NAME
    if not ref_path.exists():
        raise HostsFileError("Эталонный бэкап ещё не создан (он появляется после первого изменения hosts)")

    try:
        ref_raw = ref_path.read_bytes()
    except OSError as exc:
        raise HostsFileError(f"Не удалось прочитать эталонный бэкап: {exc}") from exc
    if not ref_raw.strip():
        raise HostsFileError("Эталонный бэкап пуст — восстановление отменено")

    try:
        current_raw = hosts_path.read_bytes()
    except OSError as exc:
        raise HostsFileError(f"Не удалось прочитать текущий hosts: {exc}") from exc
    if ref_raw == current_raw:
        return WriteResult(changed=False)

    _, _, _, _, _, is_readonly = _read_raw_and_meta(hosts_path)
    # Эталон сам не перезаписываем — но бэкап текущего состояния создаём.
    try:
        backups_dir = Path(backups_dir)
        backups_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        backup_path = backups_dir / f"hosts_before_restore_{stamp}.bak"
        counter = 1
        while backup_path.exists():
            backup_path = backups_dir / f"hosts_before_restore_{stamp}_{counter}.bak"
            counter += 1
        backup_path.write_bytes(current_raw)
    except OSError as exc:
        raise HostsFileError(
            f"Не удалось сохранить бэкап текущего hosts перед восстановлением ({exc}). Операция отменена."
        ) from exc

    _write_raw_preserving_attributes(hosts_path, ref_raw, is_readonly)
    logger.info("hosts восстановлен из чистого эталона (бэкап: %s)", backup_path.name)
    return WriteResult(changed=True, backup_path=backup_path)

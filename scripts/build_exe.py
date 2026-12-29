"""Сборка одиночного SpotifyGuard.exe через PyInstaller.

Запуск из корня репозитория (после `pip install -r requirements-dev.txt`):
    python scripts/build_exe.py

Результат: dist/SpotifyGuard.exe (один файл, без консольного окна, с иконкой).
Все рабочие файлы PyInstaller (build/, *.spec) лежат в .gitignore.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _ensure_utf8_stdio() -> None:
    """Гарантирует печать русских сообщений при любой системной локали (включая cp1252 на EN Windows)."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def make_version_file(version: str, build_dir: Path) -> Path:
    """Создаёт Windows VERSIONINFO, чтобы у .exe были нормальные свойства в Проводнике."""
    parts = (version.split(".") + ["0", "0"])[:4]
    filevers = ", ".join(parts)
    content = f"""VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=({filevers}),
    prodvers=({filevers}),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
        StringTable(
          '041904B0',
          [
            StringStruct('CompanyName', 'SpotifyGuard contributors (based on mreclick/zapret-spotify-ipfinder)'),
            StringStruct('FileDescription', 'SpotifyGuard - автоподбор IP для Spotify и автосторож'),
            StringStruct('FileVersion', '{version}'),
            StringStruct('InternalName', 'SpotifyGuard'),
            StringStruct('LegalCopyright', 'Apache-2.0; Original project Copyright 2026 mreclick (github.com/mreclick/zapret-spotify-ipfinder)'),
            StringStruct('OriginalFilename', 'SpotifyGuard.exe'),
            StringStruct('ProductName', 'SpotifyGuard'),
            StringStruct('ProductVersion', '{version}'),
          ]
        )
      ]
    ),
    VarFileInfo([VarStruct('Translation', [0x0419, 1200])])
  ]
)
"""
    build_dir.mkdir(parents=True, exist_ok=True)
    path = build_dir / "version_info.txt"
    path.write_text(content, encoding="utf-8")
    return path


def main() -> int:
    _ensure_utf8_stdio()
    sys.path.insert(0, str(ROOT / "src"))
    from spotify_guard import __version__

    # 1. Свежая иконка
    child_env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "make_icon.py")],
        check=True,
        cwd=str(ROOT),
        env=child_env,
    )

    icon_path = ROOT / "assets" / "icon.ico"
    version_file = make_version_file(__version__, ROOT / "build")

    import PyInstaller.__main__

    args = [
        str(ROOT / "SpotifyGuard.py"),
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "SpotifyGuard",
        "--icon",
        str(icon_path),
        "--version-file",
        str(version_file),
        "--paths",
        str(ROOT / "src"),
        "--hidden-import",
        "pystray._win32",
        "--hidden-import",
        "PIL.Image",
        "--hidden-import",
        "PIL.ImageDraw",
        # Размер и скорость старта: PyInstaller по умолчанию тянет ВСЕ бинарные кодеки Pillow.
        # SpotifyGuard рисует иконки в памяти кодом (без AVIF/WebP/шрифтов/CMYK/TK) —
        # отключаем неиспользуемые .pyd, чтобы exe весил заметно меньше (~-5 МБ) и быстрее распаковывался.
        "--exclude-module",
        "PIL._avif",
        "--exclude-module",
        "PIL._webp",
        "--exclude-module",
        "PIL._imagingft",
        "--exclude-module",
        "PIL._imagingcms",
        "--exclude-module",
        "PIL._imagingtk",
        "--exclude-module",
        "PIL.AvifImagePlugin",
        "--exclude-module",
        "PIL.WebPImagePlugin",
        "--distpath",
        str(ROOT / "dist"),
        "--workpath",
        str(ROOT / "build" / "pyinstaller"),
        "--specpath",
        str(ROOT / "build"),
    ]
    print("Запуск PyInstaller со следующими аргументами:")
    print(" ".join(args))
    PyInstaller.__main__.run(args)

    exe = ROOT / "dist" / "SpotifyGuard.exe"
    if not exe.is_file():
        print("Ошибка: SpotifyGuard.exe не был создан!", file=sys.stderr)
        return 1
    print(f"\nГотово: {exe} ({exe.stat().st_size / 1024 / 1024:.2f} МБ)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

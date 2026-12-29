"""Список проверяемых доменов Spotify, ожидаемые HTTP-коды и источники IP.

Атрибуция первоисточника:
Список из 17 доменов/путей и ожидаемых HTTP-кодов, источники GitHub-списков и идея
двухэтапной проверки (open.spotify.com -> все домены, сортировка «больше доменов, меньше
TCP-пинг») взяты из проекта mreclick/zapret-spotify-ipfinder (`check_spotify.bat`),
автор **mreclick**: https://github.com/mreclick/zapret-spotify-ipfinder (Apache-2.0).
В настоящем проекте список и логика адаптированы (добавлена параллельная проверка,
строгая проверка TLS через ssl_verify_result, строгие суффиксы доменов).

Проверка идёт через `curl.exe --resolve` без отключения проверки TLS-сертификата,
поэтому код 401/404 на некоторых эндпоинтах означает, что запрос действительно
доехал до настоящих серверов Spotify.
"""

from __future__ import annotations

DEFAULT_DOMAINS: list[dict] = [
    {"domain": "spotify.com", "path": "/", "expect": [301, 302, 303, 307, 308]},
    {"domain": "www.spotify.com", "path": "/", "expect": [301, 302, 303, 307, 308]},
    {"domain": "api.spotify.com", "path": "/v1/me", "expect": [401]},
    {"domain": "login5.spotify.com", "path": "/", "expect": [404]},
    {"domain": "encore.scdn.co", "path": "/", "expect": [200, 403]},
    {
        "domain": "gew1-spclient.spotify.com",
        "path": "/metadata/4/track/3n3Ppam7vgaVa1iaRUc9Lp",
        "expect": [401],
    },
    {
        "domain": "spclient.wg.spotify.com",
        "path": "/metadata/4/track/3n3Ppam7vgaVa1iaRUc9Lp",
        "expect": [401],
    },
    {"domain": "api-partner.spotify.com", "path": "/pathfinder/v1/query", "expect": [401]},
    {"domain": "aet.spotify.com", "path": "/", "expect": [404]},
    {"domain": "accounts.spotify.com", "path": "/login", "expect": [200, 307]},
    {"domain": "open.spotify.com", "path": "/", "expect": [200]},
    {"domain": "accounts.scdn.co", "path": "/", "expect": [200, 403]},
    {"domain": "gew1-dealer.spotify.com", "path": "/", "expect": [401]},
    {"domain": "www-growth.scdn.co", "path": "/", "expect": [200, 403]},
    {"domain": "scdn.co", "path": "/", "expect": [200, 403]},
    {"domain": "www.scdn.co", "path": "/", "expect": [200, 403]},
    {
        "domain": "i.scdn.co",
        "path": "/image/ab67616d00001e02ff9ca10b55ce82ae553c8228",
        "expect": [200],
    },
]

# Домены для быстрой фоновой проверки в режиме «автосторож» (1 запуск curl на все).
# Пути и коды взяты из проверенного списка check_spotify.bat.
LIGHT_CHECK_DOMAINS: list[dict] = [
    {"domain": "open.spotify.com", "path": "/", "expect": [200]},
    {"domain": "api.spotify.com", "path": "/v1/me", "expect": [401]},
    {"domain": "accounts.spotify.com", "path": "/login", "expect": [200, 307]},
]

DEFAULT_LIST_URLS: list[str] = [
    "https://raw.githubusercontent.com/ImMALWARE/dns.malw.link/master/hosts",
    "https://raw.githubusercontent.com/Internet-Helper/GeoHideDNS/main/hosts/hosts",
    "https://raw.githubusercontent.com/Internet-Helper/GeoHideDNS/main/hosts/eu/hosts",
    "https://raw.githubusercontent.com/Internet-Helper/GeoHideDNS/main/hosts/us/hosts",
    "https://raw.githubusercontent.com/StressOzz/Zapret-Manager/main/files/GeoHide_hosts_EU",
    "https://raw.githubusercontent.com/StressOzz/Zapret-Manager/main/files/GeoHide_hosts_RU",
    "https://raw.githubusercontent.com/StressOzz/Zapret-Manager/main/files/GeoHide_hosts_US",
]

# Суффиксы доменов, которые мы имеем право записывать в hosts и удалять оттуда.
# Намеренно узкие, чтобы никогда не задеть Discord/Telegram/GitHub и т.д.
SPOTIFY_SUFFIXES: tuple[str, ...] = (
    "spotify.com",
    "scdn.co",
    "spotifycdn.com",
    "spotifycdn.net",
)

# Независимые сайты для проверки «а интернет вообще жив?».
# Достаточно любого HTTP-ответа (даже 403/404) — значит TCP и TLS работают.
INTERNET_PROBE_URLS: list[str] = [
    "https://ya.ru/",
    "https://www.microsoft.com/",
    "https://www.cloudflare.com/",
]


def is_spotify_hostname(hostname: str) -> bool:
    """True, если имя хоста относится к Spotify и его можно менять в hosts."""
    h = hostname.strip().lower().rstrip(".")
    for suffix in SPOTIFY_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return True
    return False


def is_allowed_managed_domain(hostname: str) -> bool:
    """Проверка для привилегированного помощника: разрешены только домены Spotify."""
    h = hostname.strip().lower()
    if not h or " " in h or "\t" in h or "/" in h or "\\" in h or "#" in h:
        return False
    return is_spotify_hostname(h)

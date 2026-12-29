"""SpotifyGuard — автоматический подбор IP для Spotify и управление hosts."""

import logging

__version__ = "1.0.0"

# Чтобы пакет не писал в stderr через lastResort, если логирование ещё не настроено (например, в тестах).
logging.getLogger(__name__).addHandler(logging.NullHandler())

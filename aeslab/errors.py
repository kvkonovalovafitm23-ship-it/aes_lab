"""Ієрархія помилок криптомодуля."""


class AesLabError(Exception):
    """Базовий клас усіх помилок модуля."""


class ConfigError(AesLabError):
    """Некоректні параметри шифрування."""


class KeyStoreError(AesLabError):
    """Помилка сховища ключів (невірна парольна фраза, відкликаний ключ, ліміт використань...)."""


class KeyReuseError(KeyStoreError):
    """Виявлено повторне використання salt/ключа."""


class FormatError(AesLabError):
    """Файл не є коректним контейнером AESL або має недопустимі параметри."""


class AuthenticationError(AesLabError):
    """Тег автентифікації / MAC не збігається: дані, заголовок або ключ змінено."""

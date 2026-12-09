"""Структуроване (JSON Lines) журналювання подій шифрування.

У журнал НІКОЛИ не потрапляють: ключі, парольні фрази, відкритий текст, повні шляхи.
"""
from __future__ import annotations

import getpass
import json
import logging
import os
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

_FORBIDDEN = {"key", "password", "passphrase", "plaintext", "master", "secret", "kek"}


class EventLog:
    def __init__(self, path: str, max_bytes: int = 5_000_000, backups: int = 5):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self._lg = logging.getLogger("aeslab.log." + os.path.abspath(path))
        self._lg.setLevel(logging.DEBUG)
        self._lg.propagate = False
        if not self._lg.handlers:
            h = RotatingFileHandler(path, maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
            h.setFormatter(logging.Formatter("%(message)s"))
            self._lg.addHandler(h)
        try:
            self._user = getpass.getuser()
        except Exception:
            self._user = "unknown"

    def event(self, name: str, level: str = "INFO", **fields) -> None:
        bad = _FORBIDDEN & {k.lower() for k in fields}
        if bad:
            raise ValueError(f"refusing to log sensitive field(s): {sorted(bad)}")
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
               "level": level, "event": name, "user": self._user}
        rec.update({k: v for k, v in fields.items() if v is not None})
        self._lg.log(getattr(logging, level), json.dumps(rec, ensure_ascii=False))


class NullLog:
    path = None

    def event(self, *a, **k) -> None:
        pass

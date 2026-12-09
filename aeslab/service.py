"""Високорівневий сервіс: конфігурація (з динамічною зміною режиму) + журналювання."""
from __future__ import annotations

import dataclasses
import os
import time
from typing import Optional

from . import container
from .config import EncryptionConfig
from .errors import (AesLabError, AuthenticationError, ConfigError, FormatError, KeyStoreError)
from .logger import NullLog

_REASONS = ((AuthenticationError, "AUTH_TAG_MISMATCH", "CRITICAL"),
            (FormatError, "BAD_FORMAT", "ERROR"),
            (KeyStoreError, "KEY_ERROR", "ERROR"),
            (ConfigError, "BAD_CONFIG", "ERROR"),
            (OSError, "IO_ERROR", "ERROR"))


def _classify(exc: BaseException):
    for cls, reason, level in _REASONS:
        if isinstance(exc, cls):
            return reason, level
    return "UNEXPECTED", "ERROR"


class CryptoService:
    def __init__(self, keystore, log=None, config: Optional[EncryptionConfig] = None):
        self.ks = keystore
        self.log = log or NullLog()
        self._cfg = (config or EncryptionConfig()).validate()

    @property
    def config(self) -> EncryptionConfig:
        return self._cfg

    def set_config(self, **changes) -> EncryptionConfig:
        """Динамічна зміна параметрів без перезапуску застосунку."""
        new = dataclasses.replace(self._cfg, **changes).validate()
        old, self._cfg = self._cfg, new
        self.log.event("CONFIG_CHANGED", "INFO", previous_mode=old.mode, mode=new.mode,
                       key_bits=new.key_bits, padding=new.effective_padding)
        return new

    def encrypt_file(self, src: str, dst: Optional[str] = None,
                     config: Optional[EncryptionConfig] = None) -> dict:
        cfg = config or self._cfg
        dst = dst or src + ".aesl"
        t0 = time.perf_counter()
        try:
            st = container.encrypt_file(src, dst, self.ks, cfg)
        except (AesLabError, OSError) as e:
            reason, level = _classify(e)
            self.log.event("ENCRYPT_FAIL", level, file=os.path.basename(src), mode=cfg.mode,
                           reason=reason, detail=str(e))
            raise
        st["seconds"] = time.perf_counter() - t0
        self.log.event("ENCRYPT_OK", "INFO", file=os.path.basename(src), mode=st["mode"],
                       key_bits=st["key_bits"], key_id=st["key_id"], padding=st["padding"],
                       bytes_in=st["bytes_in"], bytes_out=st["bytes_out"],
                       ms=round(st["seconds"] * 1000, 2))
        return st

    def decrypt_file(self, src: str, dst: Optional[str] = None, allow_insecure: bool = False) -> dict:
        if dst is None:
            dst = src[:-5] if src.endswith(".aesl") else src + ".dec"
        ctx: dict = {}
        t0 = time.perf_counter()
        try:
            st = container.decrypt_file(src, dst, self.ks, allow_insecure=allow_insecure,
                                        chunk_size=self._cfg.chunk_size, ctx=ctx)
        except (AesLabError, OSError) as e:
            reason, level = _classify(e)
            self.log.event("DECRYPT_FAIL", level, file=os.path.basename(src), reason=reason,
                           detail=str(e), mode=ctx.get("mode"), key_id=ctx.get("key_id"))
            raise
        st["seconds"] = time.perf_counter() - t0
        self.log.event("DECRYPT_OK", "INFO", file=os.path.basename(src), mode=st["mode"],
                       key_bits=st["key_bits"], key_id=st["key_id"], bytes_in=st["bytes_in"],
                       bytes_out=st["bytes_out"], ms=round(st["seconds"] * 1000, 2))
        return st

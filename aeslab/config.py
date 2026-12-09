"""Інтерфейс налаштування параметрів шифрування."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .errors import ConfigError
from .modes import BLOCK_BITS, Mode, get_mode

KEY_BITS_ALLOWED = (128, 192, 256)


@dataclass(frozen=True)
class EncryptionConfig:
    mode: str = "gcm"
    key_bits: int = 256
    padding: str = "pkcs7"            # ігнорується режимами без паддінгу (gcm, ctr-hmac)
    iv_len: Optional[int] = None      # None -> типове значення режиму
    iv: Optional[bytes] = None        # ЛИШЕ для тестів; у штатній роботі IV генерується випадково
    block_bits: int = BLOCK_BITS      # AES: завжди 128 (параметр лишено для явної перевірки)
    chunk_size: int = 1 << 20
    allow_insecure: bool = False      # дозвіл на cbc-raw (тільки для демонстрацій)

    # --- обчислювані значення
    @property
    def mode_obj(self) -> Mode:
        return get_mode(self.mode)

    @property
    def effective_padding(self) -> str:
        m = self.mode_obj
        return self.padding if "none" not in m.paddings else "none"

    @property
    def effective_iv_len(self) -> int:
        return self.iv_len or self.mode_obj.default_iv_len

    def validate(self) -> "EncryptionConfig":
        if self.block_bits != BLOCK_BITS:
            raise ConfigError("AES block size is fixed at 128 bits")
        if self.key_bits not in KEY_BITS_ALLOWED:
            raise ConfigError(f"key_bits must be one of {KEY_BITS_ALLOWED}")
        m = self.mode_obj
        if m.insecure and not self.allow_insecure:
            raise ConfigError(f"mode '{m.name}' is insecure; set allow_insecure=True (demo only)")
        if "none" not in m.paddings and self.padding not in m.paddings:
            raise ConfigError(f"padding '{self.padding}' not supported by {m.name}: {m.paddings}")
        if self.effective_iv_len not in m.iv_lens:
            raise ConfigError(f"iv_len must be one of {m.iv_lens} for {m.name}")
        if self.iv is not None and len(self.iv) != self.effective_iv_len:
            raise ConfigError("explicit IV length does not match iv_len")
        if not (4096 <= self.chunk_size <= 64 * 1024 * 1024) or self.chunk_size % 16:
            raise ConfigError("chunk_size must be 4 KiB..64 MiB and a multiple of 16")
        return self

    def describe(self) -> str:
        return (f"mode={self.mode} key={self.key_bits}bit block={self.block_bits}bit "
                f"padding={self.effective_padding} iv={self.effective_iv_len}B "
                f"chunk={self.chunk_size}")

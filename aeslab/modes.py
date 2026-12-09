"""Режими роботи AES (реєстр, що розширюється).

Кожен режим реалізує потоковий інтерфейс:
    enc = mode.make_encryptor(keys, iv, header, padding)
    enc.update(chunk) -> bytes ;  enc.finalize() -> (tail_bytes, tag)
    dec = mode.make_decryptor(keys, iv, header, padding, tag)
    dec.update(chunk) -> bytes ;  dec.finalize() -> bytes

Щоб додати новий режим достатньо успадкувати `Mode` і викликати `register_mode`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives import padding as sympad
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers import modes as cmodes

from .errors import AuthenticationError, ConfigError, FormatError

BLOCK_BITS = 128          # AES завжди має 128-бітний блок
BLOCK_BYTES = BLOCK_BITS // 8
PAD_IDS = {"none": 0, "pkcs7": 1, "x923": 2}
PAD_NAMES = {v: k for k, v in PAD_IDS.items()}


@dataclass(frozen=True)
class DerivedKeys:
    enc: bytes
    mac: bytes


def _padding_ctx(name: str):
    if name == "pkcs7":
        return sympad.PKCS7(BLOCK_BITS)
    if name == "x923":
        return sympad.ANSIX923(BLOCK_BITS)
    raise ConfigError(f"unsupported padding '{name}'")


def _hmac_over(mac_key: bytes, header: bytes, ct_iter: Iterable[bytes]) -> hmac.HMAC:
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(header)
    for chunk in ct_iter:
        h.update(chunk)
    return h


class Mode:
    name = ""
    mode_id = 0
    authenticated = True
    insecure = False
    tag_len = 0
    paddings: Tuple[str, ...] = ("none",)
    default_padding = "none"
    iv_lens: Tuple[int, ...] = (16,)
    default_iv_len = 16
    block_aligned = False     # довжина шифртексту має бути кратна 16
    preverify = False         # перевірити MAC ДО розшифрування
    description = ""

    def make_encryptor(self, keys, iv, header, padding):
        raise NotImplementedError

    def make_decryptor(self, keys, iv, header, padding, tag):
        raise NotImplementedError

    def verify(self, keys, header, ct_iter, tag):
        """Лише для preverify-режимів."""


# ---------------------------------------------------------------- GCM
class _GcmEnc:
    def __init__(self, keys, iv, header):
        self._c = Cipher(algorithms.AES(keys.enc), cmodes.GCM(iv)).encryptor()
        self._c.authenticate_additional_data(header)   # заголовок входить до AAD

    def update(self, data):
        return self._c.update(data)

    def finalize(self):
        tail = self._c.finalize()
        return tail, self._c.tag


class _GcmDec:
    def __init__(self, keys, iv, header, tag):
        self._c = Cipher(algorithms.AES(keys.enc), cmodes.GCM(iv, tag)).decryptor()
        self._c.authenticate_additional_data(header)

    def update(self, data):
        return self._c.update(data)       # відкритий текст ще НЕ верифіковано

    def finalize(self):
        try:
            return self._c.finalize()
        except InvalidTag:
            raise AuthenticationError("GCM authentication tag mismatch") from None


class Gcm(Mode):
    name = "gcm"
    mode_id = 1
    tag_len = 16
    iv_lens = (12, 16)
    default_iv_len = 12
    description = "AES-GCM (AEAD): конфіденційність + автентичність, теґ 128 біт"

    def make_encryptor(self, keys, iv, header, padding):
        return _GcmEnc(keys, iv, header)

    def make_decryptor(self, keys, iv, header, padding, tag):
        return _GcmDec(keys, iv, header, tag)


# ---------------------------------------------------------------- CBC + HMAC
class _CbcEnc:
    def __init__(self, keys, iv, header, padding, with_mac):
        self._pad = _padding_ctx(padding).padder()
        self._c = Cipher(algorithms.AES(keys.enc), cmodes.CBC(iv)).encryptor()
        self._mac = None
        if with_mac:
            self._mac = hmac.HMAC(keys.mac, hashes.SHA256())
            self._mac.update(header)

    def update(self, data):
        ct = self._c.update(self._pad.update(data))
        if self._mac:
            self._mac.update(ct)
        return ct

    def finalize(self):
        ct = self._c.update(self._pad.finalize()) + self._c.finalize()
        if self._mac:
            self._mac.update(ct)
            return ct, self._mac.finalize()
        return ct, b""


class _CbcDec:
    def __init__(self, keys, iv, padding, generic_error):
        self._c = Cipher(algorithms.AES(keys.enc), cmodes.CBC(iv)).decryptor()
        self._unpad = _padding_ctx(padding).unpadder()
        self._generic = generic_error

    def update(self, data):
        return self._unpad.update(self._c.update(data))

    def finalize(self):
        try:
            return self._unpad.update(self._c.finalize()) + self._unpad.finalize()
        except ValueError:
            if self._generic:       # дані вже автентифіковано: це не повинно траплятись
                raise AuthenticationError("authentication failed") from None
            raise FormatError("invalid padding") from None   # padding-oracle (лише cbc-raw)


class CbcHmac(Mode):
    name = "cbc-hmac"
    mode_id = 2
    tag_len = 32
    paddings = ("pkcs7", "x923")
    default_padding = "pkcs7"
    block_aligned = True
    preverify = True
    description = "AES-CBC + HMAC-SHA256 (Encrypt-then-MAC), MAC перевіряється до розшифрування"

    def make_encryptor(self, keys, iv, header, padding):
        return _CbcEnc(keys, iv, header, padding, with_mac=True)

    def verify(self, keys, header, ct_iter, tag):
        h = _hmac_over(keys.mac, header, ct_iter)
        try:
            h.verify(tag)                       # константний час
        except InvalidSignature:
            raise AuthenticationError("HMAC mismatch") from None

    def make_decryptor(self, keys, iv, header, padding, tag):
        return _CbcDec(keys, iv, padding, generic_error=True)


class CbcRaw(Mode):
    """НЕБЕЗПЕЧНИЙ режим — лише для демонстрації атак (CBC без автентифікації)."""
    name = "cbc-raw"
    mode_id = 254
    authenticated = False
    insecure = True
    tag_len = 0
    paddings = ("pkcs7", "x923")
    default_padding = "pkcs7"
    block_aligned = True
    description = "AES-CBC без MAC (НЕБЕЗПЕЧНО, тільки для демонстрації атак)"

    def make_encryptor(self, keys, iv, header, padding):
        return _CbcEnc(keys, iv, header, padding, with_mac=False)

    def make_decryptor(self, keys, iv, header, padding, tag):
        return _CbcDec(keys, iv, padding, generic_error=False)


# ---------------------------------------------------------------- CTR + HMAC
class _CtrEnc:
    def __init__(self, keys, iv, header):
        self._c = Cipher(algorithms.AES(keys.enc), cmodes.CTR(iv)).encryptor()
        self._mac = hmac.HMAC(keys.mac, hashes.SHA256())
        self._mac.update(header)

    def update(self, data):
        ct = self._c.update(data)
        self._mac.update(ct)
        return ct

    def finalize(self):
        return self._c.finalize(), self._mac.finalize()


class _CtrDec:
    def __init__(self, keys, iv):
        self._c = Cipher(algorithms.AES(keys.enc), cmodes.CTR(iv)).decryptor()

    def update(self, data):
        return self._c.update(data)

    def finalize(self):
        return self._c.finalize()


class CtrHmac(Mode):
    name = "ctr-hmac"
    mode_id = 3
    tag_len = 32
    preverify = True
    description = "AES-CTR + HMAC-SHA256 (Encrypt-then-MAC) — приклад розширення реєстру режимів"

    def make_encryptor(self, keys, iv, header, padding):
        return _CtrEnc(keys, iv, header)

    def verify(self, keys, header, ct_iter, tag):
        try:
            _hmac_over(keys.mac, header, ct_iter).verify(tag)
        except InvalidSignature:
            raise AuthenticationError("HMAC mismatch") from None

    def make_decryptor(self, keys, iv, header, padding, tag):
        return _CtrDec(keys, iv)


# ---------------------------------------------------------------- реєстр
_BY_NAME: Dict[str, Mode] = {}
_BY_ID: Dict[int, Mode] = {}


def register_mode(mode: Mode) -> Mode:
    if mode.name in _BY_NAME or mode.mode_id in _BY_ID:
        raise ValueError(f"mode '{mode.name}'/{mode.mode_id} already registered")
    _BY_NAME[mode.name] = mode
    _BY_ID[mode.mode_id] = mode
    return mode


for _m in (Gcm(), CbcHmac(), CtrHmac(), CbcRaw()):
    register_mode(_m)


def get_mode(name: str) -> Mode:
    try:
        return _BY_NAME[name]
    except KeyError:
        raise ConfigError(f"unknown mode '{name}'. Available: {', '.join(_BY_NAME)}") from None


def get_mode_by_id(mode_id: int) -> Mode:
    try:
        return _BY_ID[mode_id]
    except KeyError:
        raise FormatError(f"unknown mode id {mode_id}") from None


def available_modes(include_insecure: bool = False):
    return [m for m in _BY_NAME.values() if include_insecure or not m.insecure]

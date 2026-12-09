"""Формат контейнера AESL та потокове шифрування/дешифрування файлів.

Структура файла:
    [ header ][ ciphertext ... ][ tag/MAC ]
header = magic "AESL" | ver | mode_id | pad_id | key_len | key_id(4) | salt(16) | iv_len | iv
Увесь header автентифікується (AAD у GCM, перший вхід у HMAC) -> підміна mode/key_id/salt/iv виявляється.
Ключі файла: HKDF(master, salt=file_salt, info="AESL/v1/<mode>/<keylen>/<enc|mac>") -> кожен файл має унікальні ключі.
"""
from __future__ import annotations

import os
import struct
import tempfile
from dataclasses import dataclass
from typing import Iterator, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import EncryptionConfig
from .errors import ConfigError, FormatError
from .modes import DerivedKeys, PAD_IDS, PAD_NAMES, get_mode_by_id

MAGIC = b"AESL"
VERSION = 1
FIXED = struct.Struct(">4sBBBBI16sB")     # 29 байтів
SALT_LEN = 16


@dataclass(frozen=True)
class Header:
    mode_id: int
    pad_id: int
    key_len: int
    key_id: int
    salt: bytes
    iv: bytes
    raw: bytes

    @property
    def size(self) -> int:
        return len(self.raw)


def build_header(mode, padding: str, key_len: int, key_id: int, salt: bytes, iv: bytes) -> bytes:
    return FIXED.pack(MAGIC, VERSION, mode.mode_id, PAD_IDS[padding], key_len,
                      key_id, salt, len(iv)) + iv


def parse_header(f) -> Header:
    fixed = f.read(FIXED.size)
    if len(fixed) < FIXED.size:
        raise FormatError("file too short")
    magic, ver, mode_id, pad_id, key_len, key_id, salt, iv_len = FIXED.unpack(fixed)
    if magic != MAGIC or ver != VERSION:
        raise FormatError("not an AESL v1 container")
    mode = get_mode_by_id(mode_id)
    if pad_id not in PAD_NAMES or PAD_NAMES[pad_id] not in mode.paddings:
        raise FormatError("invalid padding id for this mode")
    if key_len not in (16, 24, 32):
        raise FormatError("invalid key length")
    if iv_len not in mode.iv_lens:
        raise FormatError("invalid IV length")
    iv = f.read(iv_len)
    if len(iv) != iv_len:
        raise FormatError("truncated header")
    return Header(mode_id, pad_id, key_len, key_id, salt, iv, fixed + iv)


def derive_keys(master: bytes, salt: bytes, mode_name: str, key_len: int) -> DerivedKeys:
    def hk(label: str, n: int) -> bytes:
        info = f"AESL/v1/{mode_name}/{key_len}/{label}".encode()
        return HKDF(hashes.SHA256(), n, salt, info).derive(master)
    return DerivedKeys(enc=hk("enc", key_len), mac=hk("mac", 32))


def _iter_range(f, start: int, length: int, chunk: int) -> Iterator[bytes]:
    f.seek(start)
    remaining = length
    while remaining > 0:
        data = f.read(min(chunk, remaining))
        if not data:
            raise FormatError("unexpected end of file")
        remaining -= len(data)
        yield data


def _tmp_in(dst: str):
    d = os.path.dirname(os.path.abspath(dst))
    return tempfile.mkstemp(dir=d, prefix=".aeslab-")


def _check_distinct(src: str, dst: str) -> None:
    if os.path.exists(dst) and os.path.samefile(src, dst):
        raise ConfigError("source and destination must differ")


def encrypt_file(src: str, dst: str, keystore, cfg: EncryptionConfig) -> dict:
    cfg.validate()
    _check_distinct(src, dst)
    mode = cfg.mode_obj
    padding = cfg.effective_padding
    key_len = cfg.key_bits // 8
    key_id, master = keystore.acquire_encryption_key()
    salt = os.urandom(SALT_LEN)
    keystore.register_salt(key_id, salt)                       # захист від повторного salt
    iv = cfg.iv if cfg.iv is not None else os.urandom(cfg.effective_iv_len)
    header = build_header(mode, padding, key_len, key_id, salt, iv)
    keys = derive_keys(master, salt, mode.name, key_len)
    fd, tmp = _tmp_in(dst)
    try:
        with open(src, "rb") as fi, os.fdopen(fd, "wb") as fo:
            fo.write(header)
            enc = mode.make_encryptor(keys, iv, header, padding)
            while True:
                chunk = fi.read(cfg.chunk_size)
                if not chunk:
                    break
                fo.write(enc.update(chunk))
            tail, tag = enc.finalize()
            fo.write(tail)
            fo.write(tag)
            fo.flush()
            os.fsync(fo.fileno())
        os.replace(tmp, dst)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return {"bytes_in": os.path.getsize(src), "bytes_out": os.path.getsize(dst),
            "mode": mode.name, "key_bits": cfg.key_bits, "key_id": key_id, "padding": padding}


def decrypt_file(src: str, dst: str, keystore, allow_insecure: bool = False,
                 chunk_size: int = 1 << 20, ctx: Optional[dict] = None) -> dict:
    """Розшифровує файл. Параметри беруться із заголовка, а не з поточної конфігурації.
    Вихідний файл з'являється ЛИШЕ після успішної перевірки автентичності."""
    ctx = ctx if ctx is not None else {}
    _check_distinct(src, dst)
    with open(src, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        hdr = parse_header(f)
        mode = get_mode_by_id(hdr.mode_id)
        ctx.update(mode=mode.name, key_id=hdr.key_id, key_bits=hdr.key_len * 8)
        if mode.insecure and not allow_insecure:
            raise FormatError("insecure (unauthenticated) mode refused — possible downgrade attack")
        ct_len = size - hdr.size - mode.tag_len
        if ct_len < 0:
            raise FormatError("file too short")
        if mode.block_aligned and (ct_len == 0 or ct_len % 16):
            raise FormatError("ciphertext length is not block aligned")
        f.seek(size - mode.tag_len)
        tag = f.read(mode.tag_len) if mode.tag_len else b""

        master = keystore.get_decryption_key(hdr.key_id)
        keys = derive_keys(master, hdr.salt, mode.name, hdr.key_len)
        padding = PAD_NAMES[hdr.pad_id]

        if mode.preverify:                                     # MAC перевіряється ДО розшифрування
            mode.verify(keys, hdr.raw, _iter_range(f, hdr.size, ct_len, chunk_size), tag)

        dec = mode.make_decryptor(keys, hdr.iv, hdr.raw, padding, tag)
        fd, tmp = _tmp_in(dst)
        try:
            with os.fdopen(fd, "wb") as fo:
                for chunk in _iter_range(f, hdr.size, ct_len, chunk_size):
                    fo.write(dec.update(chunk))
                fo.write(dec.finalize())                       # GCM: тут перевіряється тег
                fo.flush()
                os.fsync(fo.fileno())
            os.replace(tmp, dst)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)                                 # неверифікований вивід знищується
            raise
    return {"bytes_in": size, "bytes_out": os.path.getsize(dst), "mode": mode.name,
            "key_bits": hdr.key_len * 8, "key_id": hdr.key_id, "padding": padding}

"""Сховище ключів: PBKDF2 -> KEK -> AES-GCM-обгортка майстер-ключів.

Життєвий цикл ключа:  active -> retired (rotate) -> revoked (знищено матеріал ключа).
  * active  : використовується для шифрування та розшифрування
  * retired : лише розшифрування (старі файли)
  * revoked : матеріал ключа знищено (crypto-shredding), файли недешифровані
Прострочений (expires < now) active-ключ не може шифрувати — потрібен rotate.

Захист:
  * парольна фраза -> PBKDF2-HMAC-SHA256 (>=100k ітерацій, типово 600k) + випадковий salt 128 біт
  * KEK -> HKDF -> окремі ключі для обгортки та MAC метаданих (розділення ключів)
  * майстер-ключі зберігаються лише у вигляді AES-256-GCM (AAD = key_id|created)
  * метадані (status, uses, expiry) захищені HMAC -> підміна статусу виявляється
  * файл пишеться атомарно з правами 0600
  * реєстр використаних salt (<ks>.salts) запобігає повторному використанню похідного ключа
"""
from __future__ import annotations

import base64
import hashlib
import hmac as pyhmac
import json
import os
import secrets
import tempfile
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .errors import KeyReuseError, KeyStoreError

FORMAT = "AESL-KEYSTORE"
MASTER_KEY_BYTES = 32
SALT_BYTES = 16
MIN_ITERATIONS = 100_000
DEFAULT_ITERATIONS = 600_000
MIN_PASSPHRASE_LEN = 12
DEFAULT_MAX_USES = 1_000_000
DEFAULT_VALIDITY_DAYS = 365


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _wipe(buf) -> None:
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


class KeyStore:
    def __init__(self, path: str, data: dict):
        self.path = path
        self._d = data
        self._kek: Optional[bytearray] = None
        self._wrap_key: Optional[bytearray] = None
        self._meta_key: Optional[bytearray] = None
        self._keys: dict = {}            # key_id -> bytearray (лише в пам'яті, після unlock)
        self._salts: set = set()

    # ------------------------------------------------------------ створення / завантаження
    @classmethod
    def create(cls, path: str, passphrase: str, iterations: int = DEFAULT_ITERATIONS,
               max_uses: int = DEFAULT_MAX_USES, validity_days: int = DEFAULT_VALIDITY_DAYS) -> "KeyStore":
        if os.path.exists(path):
            raise KeyStoreError(f"keystore already exists: {path}")
        cls._check_passphrase(passphrase)
        if iterations < MIN_ITERATIONS:
            raise KeyStoreError(f"iterations must be >= {MIN_ITERATIONS}")
        salt = secrets.token_bytes(SALT_BYTES)
        data = {"format": FORMAT, "version": 1,
                "kdf": {"name": "PBKDF2-HMAC-SHA256", "iterations": iterations,
                        "salt": _b64(salt), "length": 32},
                "max_uses": max_uses, "validity_days": validity_days, "keys": []}
        ks = cls(path, data)
        ks._derive(passphrase)
        ks._add_key()
        ks._save()
        ks._load_salts()
        return ks

    @classmethod
    def load(cls, path: str) -> "KeyStore":
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            raise KeyStoreError(f"cannot read keystore: {e}") from None
        if data.get("format") != FORMAT or data.get("version") != 1:
            raise KeyStoreError("not an AESL keystore")
        return cls(path, data)

    @staticmethod
    def _check_passphrase(p: str) -> None:
        if len(p) < MIN_PASSPHRASE_LEN:
            raise KeyStoreError(f"passphrase must be at least {MIN_PASSPHRASE_LEN} characters")

    # ------------------------------------------------------------ KDF
    def _kdf_params(self) -> Tuple[bytes, int]:
        k = self._d["kdf"]
        if k["iterations"] < MIN_ITERATIONS:
            raise KeyStoreError("keystore KDF iterations below policy minimum")
        return _unb64(k["salt"]), k["iterations"]

    def _derive(self, passphrase: str) -> None:
        salt, iters = self._kdf_params()
        kek = PBKDF2HMAC(hashes.SHA256(), 32, salt, iters).derive(passphrase.encode("utf-8"))
        self._set_kek(kek)

    def _set_kek(self, kek: bytes) -> None:
        for b in (self._kek, self._wrap_key, self._meta_key):   # стираємо лише старі KEK-ключі
            _wipe(b)
        self._kek = bytearray(kek)
        hk = lambda info: HKDF(hashes.SHA256(), 32, None, info).derive(kek)
        self._wrap_key = bytearray(hk(b"AESL/keystore/wrap"))
        self._meta_key = bytearray(hk(b"AESL/keystore/meta"))

    # ------------------------------------------------------------ MAC метаданих
    def _mac(self) -> str:
        body = {k: v for k, v in self._d.items() if k != "mac"}
        blob = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        return pyhmac.new(bytes(self._meta_key), blob, hashlib.sha256).hexdigest()

    @staticmethod
    def _aad(entry_or_id, created: str) -> bytes:
        kid = entry_or_id if isinstance(entry_or_id, int) else entry_or_id["key_id"]
        return f"AESL-KEY|{kid}|{created}".encode()

    # ------------------------------------------------------------ unlock / lock
    def unlock(self, passphrase: str) -> "KeyStore":
        self._derive(passphrase)
        expected = self._mac()
        if not pyhmac.compare_digest(expected, self._d.get("mac", "")):
            self._wipe_secrets()
            raise KeyStoreError("wrong passphrase or keystore was tampered with")
        keys = {}
        try:
            for e in self._d["keys"]:
                if e["status"] == "revoked":
                    continue
                keys[e["key_id"]] = bytearray(AESGCM(bytes(self._wrap_key)).decrypt(
                    _unb64(e["nonce"]), _unb64(e["wrapped"]), self._aad(e, e["created"])))
        except (InvalidTag, KeyError, ValueError):
            self._wipe_secrets()
            raise KeyStoreError("wrong passphrase or keystore was tampered with") from None
        self._keys = keys
        self._load_salts()
        return self

    def lock(self) -> None:
        self._wipe_secrets()

    @property
    def unlocked(self) -> bool:
        return self._kek is not None and bool(self._keys or self._d["keys"] == [])

    def _wipe_secrets(self) -> None:
        for b in (self._kek, self._wrap_key, self._meta_key):
            _wipe(b)
        for b in self._keys.values():
            _wipe(b)
        self._kek = self._wrap_key = self._meta_key = None
        self._keys = {}

    def _require(self) -> None:
        if self._kek is None:
            raise KeyStoreError("keystore is locked")

    # ------------------------------------------------------------ збереження
    def _save(self) -> None:
        self._d["mac"] = self._mac()
        directory = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".ks-")   # права 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._d, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    # ------------------------------------------------------------ керування ключами
    def _add_key(self) -> int:
        kid = max([e["key_id"] for e in self._d["keys"]], default=0) + 1
        material = secrets.token_bytes(MASTER_KEY_BYTES)
        created = _now()
        created_s = created.isoformat(timespec="seconds")
        expires = (created + timedelta(days=self._d["validity_days"])).isoformat(timespec="seconds")
        nonce = secrets.token_bytes(12)
        wrapped = AESGCM(bytes(self._wrap_key)).encrypt(nonce, material, self._aad(kid, created_s))
        self._d["keys"].append({"key_id": kid, "status": "active", "created": created_s,
                                "expires": expires, "uses": 0,
                                "nonce": _b64(nonce), "wrapped": _b64(wrapped)})
        self._keys[kid] = bytearray(material)
        return kid

    def _entry(self, key_id: int) -> dict:
        for e in self._d["keys"]:
            if e["key_id"] == key_id:
                return e
        raise KeyStoreError(f"unknown key id {key_id}")

    def acquire_encryption_key(self) -> Tuple[int, bytes]:
        """Повертає активний ключ і збільшує лічильник використань."""
        self._require()
        active = [e for e in self._d["keys"] if e["status"] == "active"]
        if not active:
            raise KeyStoreError("no active key; run rotate")
        e = active[0]
        if datetime.fromisoformat(e["expires"]) < _now():
            raise KeyStoreError(f"key {e['key_id']} expired; rotate required")
        if e["uses"] >= self._d["max_uses"]:
            raise KeyStoreError(f"key {e['key_id']} reached usage limit; rotate required")
        e["uses"] += 1
        self._save()
        return e["key_id"], bytes(self._keys[e["key_id"]])

    def get_decryption_key(self, key_id: int) -> bytes:
        self._require()
        e = self._entry(key_id)
        if e["status"] == "revoked":
            raise KeyStoreError(f"key {key_id} is revoked")
        return bytes(self._keys[key_id])

    def rotate(self) -> int:
        """Нова активна версія ключа; попередня стає retired (лише розшифрування)."""
        self._require()
        for e in self._d["keys"]:
            if e["status"] == "active":
                e["status"] = "retired"
        kid = self._add_key()
        self._save()
        return kid

    def revoke(self, key_id: int) -> None:
        """Відкликання зі знищенням матеріалу ключа (необоротно)."""
        self._require()
        e = self._entry(key_id)
        e["status"] = "revoked"
        e["nonce"] = e["wrapped"] = None
        _wipe(self._keys.pop(key_id, None))
        self._save()

    def change_passphrase(self, old: str, new: str) -> None:
        self._require()
        self._check_passphrase(new)
        salt, iters = self._kdf_params()
        probe = PBKDF2HMAC(hashes.SHA256(), 32, salt, iters).derive(old.encode())
        if not pyhmac.compare_digest(probe, bytes(self._kek)):
            raise KeyStoreError("old passphrase incorrect")
        self._d["kdf"]["salt"] = _b64(secrets.token_bytes(SALT_BYTES))   # новий salt
        self._derive(new)
        for e in self._d["keys"]:
            if e["status"] == "revoked":
                continue
            nonce = secrets.token_bytes(12)
            e["nonce"] = _b64(nonce)
            e["wrapped"] = _b64(AESGCM(bytes(self._wrap_key)).encrypt(
                nonce, bytes(self._keys[e["key_id"]]), self._aad(e, e["created"])))
        self._save()

    def status(self) -> List[dict]:
        return [{k: e[k] for k in ("key_id", "status", "created", "expires", "uses")}
                for e in self._d["keys"]]

    # ------------------------------------------------------------ реєстр salt (захист від повторного використання)
    @property
    def _salt_path(self) -> str:
        return self.path + ".salts"

    def _load_salts(self) -> None:
        self._salts = set()
        if os.path.exists(self._salt_path):
            with open(self._salt_path, "r", encoding="ascii") as f:
                self._salts = {ln.strip() for ln in f if ln.strip()}

    def register_salt(self, key_id: int, salt: bytes) -> None:
        self._require()
        digest = hashlib.sha256(key_id.to_bytes(4, "big") + salt).hexdigest()
        if digest in self._salts:
            raise KeyReuseError("per-file salt already used with this key (RNG failure?)")
        fd = os.open(self._salt_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (digest + "\n").encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        self._salts.add(digest)

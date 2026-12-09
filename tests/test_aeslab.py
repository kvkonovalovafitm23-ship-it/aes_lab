import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from aeslab import (AuthenticationError, ConfigError, CryptoService, EncryptionConfig, EventLog,
                    FormatError, KeyReuseError, KeyStore, KeyStoreError)
from aeslab import container
from aeslab.modes import get_mode

PASS = "correct horse battery staple"
SECURE_MODES = ["gcm", "cbc-hmac", "ctr-hmac"]


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.kp = os.path.join(self.d, "ks.json")
        self.ks = KeyStore.create(self.kp, PASS, iterations=100_000)
        self.svc = CryptoService(self.ks)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def p(self, name):
        return os.path.join(self.d, name)

    def write(self, name, data):
        with open(self.p(name), "wb") as f:
            f.write(data)
        return self.p(name)

    def read(self, path):
        with open(path, "rb") as f:
            return f.read()

    def roundtrip(self, data, **cfg):
        src = self.write("in.bin", data)
        self.svc.encrypt_file(src, self.p("c.aesl"), EncryptionConfig(**cfg))
        self.svc.decrypt_file(self.p("c.aesl"), self.p("out.bin"))
        return self.read(self.p("out.bin"))


class TestRoundtrip(Base):
    def test_sizes_and_modes(self):
        for mode in SECURE_MODES:
            for size in (0, 1, 15, 16, 17, 31, 32, 4095, 4096, 100_003, 3 * (1 << 20) + 5):
                data = os.urandom(size)
                self.assertEqual(self.roundtrip(data, mode=mode), data, (mode, size))

    def test_key_sizes_and_paddings(self):
        data = os.urandom(1000)
        for bits in (128, 192, 256):
            for pad in ("pkcs7", "x923"):
                self.assertEqual(self.roundtrip(data, mode="cbc-hmac", key_bits=bits, padding=pad), data)
            self.assertEqual(self.roundtrip(data, mode="gcm", key_bits=bits), data)

    def test_small_chunks(self):
        data = os.urandom(50_000)
        self.assertEqual(self.roundtrip(data, mode="gcm", chunk_size=4096), data)
        self.assertEqual(self.roundtrip(data, mode="cbc-hmac", chunk_size=4096), data)

    def test_ciphertext_randomized(self):
        src = self.write("in.bin", b"same data" * 10)
        self.svc.encrypt_file(src, self.p("c1"))
        self.svc.encrypt_file(src, self.p("c2"))
        self.assertNotEqual(self.read(self.p("c1")), self.read(self.p("c2")))

    def test_dynamic_mode_switch_and_autodetect(self):
        src = self.write("in.bin", os.urandom(777))
        for mode in SECURE_MODES:
            self.svc.set_config(mode=mode)
            self.svc.encrypt_file(src, self.p(f"{mode}.aesl"))
        self.svc.set_config(mode="gcm")                      # поточний режим інший — декодування за заголовком
        for mode in SECURE_MODES:
            st = self.svc.decrypt_file(self.p(f"{mode}.aesl"), self.p("o"))
            self.assertEqual(st["mode"], mode)


class TestTamper(Base):
    def flip(self, path, offset):
        b = bytearray(self.read(path))
        b[offset] ^= 0x01
        with open(path, "wb") as f:
            f.write(b)

    def enc(self, mode, size=500):
        src = self.write("in.bin", os.urandom(size))
        self.svc.encrypt_file(src, self.p("c.aesl"), EncryptionConfig(mode=mode))
        return self.p("c.aesl")

    def test_every_byte_region_detected(self):
        for mode in SECURE_MODES:
            c = self.enc(mode)
            orig = self.read(c)
            hdr = 29 + get_mode(mode).default_iv_len
            for off in (4, 5, 6, 7, 8, 12, 20, 30, hdr + 1, len(orig) // 2, len(orig) - 1):
                with open(c, "wb") as f:
                    f.write(orig)
                self.flip(c, off)
                with self.assertRaises((AuthenticationError, FormatError, KeyStoreError), msg=(mode, off)):
                    self.svc.decrypt_file(c, self.p("o"))
                self.assertFalse(os.path.exists(self.p("o")), "no output on failure")

    def test_truncate_and_extend(self):
        for mode in SECURE_MODES:
            c = self.enc(mode)
            orig = self.read(c)
            for mutated in (orig[:-1], orig[:-16], orig + b"\x00", orig + os.urandom(16)):
                with open(c, "wb") as f:
                    f.write(mutated)
                with self.assertRaises((AuthenticationError, FormatError)):
                    self.svc.decrypt_file(c, self.p("o"))

    def test_downgrade_to_insecure_mode_refused(self):
        c = self.enc("gcm")
        b = bytearray(self.read(c))
        b[5] = 254                                           # mode_id -> cbc-raw
        with open(c, "wb") as f:
            f.write(b)
        with self.assertRaises(FormatError):
            self.svc.decrypt_file(c, self.p("o"))

    def test_wrong_keystore_rejected(self):
        c = self.enc("gcm")
        other = KeyStore.create(os.path.join(self.d, "other.json"), "another long passphrase", iterations=100_000)
        with self.assertRaises(AuthenticationError):
            CryptoService(other).decrypt_file(c, self.p("o"))

    def test_cross_mode_swap_detected(self):
        c = self.enc("cbc-hmac")
        b = bytearray(self.read(c))
        b[5] = 3                                             # cbc-hmac -> ctr-hmac (інша довжина ключів/info)
        with open(c, "wb") as f:
            f.write(b)
        with self.assertRaises((AuthenticationError, FormatError)):
            self.svc.decrypt_file(c, self.p("o"))


class TestConfig(Base):
    def test_validation(self):
        bad = [dict(key_bits=100), dict(mode="nope"), dict(mode="cbc-raw"), dict(block_bits=256),
               dict(mode="cbc-hmac", padding="zero"), dict(mode="gcm", iv_len=8), dict(chunk_size=100),
               dict(mode="gcm", iv=b"short")]
        for kw in bad:
            with self.assertRaises(ConfigError, msg=kw):
                EncryptionConfig(**kw).validate()

    def test_insecure_requires_flag(self):
        EncryptionConfig(mode="cbc-raw", allow_insecure=True).validate()

    def test_set_config_validates(self):
        with self.assertRaises(ConfigError):
            self.svc.set_config(key_bits=64)
        self.assertEqual(self.svc.config.key_bits, 256)


class TestKeyStore(Base):
    def test_unlock_and_wrong_passphrase(self):
        ks = KeyStore.load(self.kp).unlock(PASS)
        self.assertEqual(ks.status()[0]["status"], "active")
        with self.assertRaises(KeyStoreError):
            KeyStore.load(self.kp).unlock("wrong passphrase!!")

    def test_short_passphrase_rejected(self):
        with self.assertRaises(KeyStoreError):
            KeyStore.create(os.path.join(self.d, "x.json"), "short", iterations=100_000)

    def test_low_iterations_rejected(self):
        with self.assertRaises(KeyStoreError):
            KeyStore.create(os.path.join(self.d, "x.json"), PASS, iterations=1000)

    def test_metadata_tamper_detected(self):
        import json
        with open(self.kp) as f:
            d = json.load(f)
        d["keys"][0]["expires"] = "2999-01-01T00:00:00+00:00"
        with open(self.kp, "w") as f:
            json.dump(d, f)
        with self.assertRaises(KeyStoreError):
            KeyStore.load(self.kp).unlock(PASS)

    def test_file_permissions(self):
        if os.name == "posix":
            self.assertEqual(os.stat(self.kp).st_mode & 0o777, 0o600)

    def test_rotate_keeps_old_files_readable(self):
        src = self.write("in.bin", b"hello" * 100)
        self.svc.encrypt_file(src, self.p("old.aesl"))
        new_id = self.ks.rotate()
        self.assertEqual(new_id, 2)
        self.svc.encrypt_file(src, self.p("new.aesl"))
        self.assertEqual(self.svc.decrypt_file(self.p("old.aesl"), self.p("o1"))["key_id"], 1)
        self.assertEqual(self.svc.decrypt_file(self.p("new.aesl"), self.p("o2"))["key_id"], 2)

    def test_revoke_destroys_key(self):
        src = self.write("in.bin", b"x" * 64)
        self.svc.encrypt_file(src, self.p("c.aesl"))
        self.ks.revoke(1)
        with self.assertRaises(KeyStoreError):
            self.svc.decrypt_file(self.p("c.aesl"), self.p("o"))
        with self.assertRaises(KeyStoreError):               # активного ключа немає
            self.svc.encrypt_file(src, self.p("c2.aesl"))
        reopened = KeyStore.load(self.kp).unlock(PASS)       # матеріал ключа справді зник
        with self.assertRaises(KeyStoreError):
            reopened.get_decryption_key(1)

    def test_usage_limit_forces_rotation(self):
        ks = KeyStore.create(os.path.join(self.d, "lim.json"), PASS, iterations=100_000, max_uses=2)
        svc = CryptoService(ks)
        src = self.write("in.bin", b"x")
        svc.encrypt_file(src, self.p("a"))
        svc.encrypt_file(src, self.p("b"))
        with self.assertRaises(KeyStoreError):
            svc.encrypt_file(src, self.p("c"))
        ks.rotate()
        svc.encrypt_file(src, self.p("c"))

    def test_expired_key_cannot_encrypt(self):
        ks = KeyStore.create(os.path.join(self.d, "exp.json"), PASS, iterations=100_000, validity_days=-1)
        with self.assertRaises(KeyStoreError):
            CryptoService(ks).encrypt_file(self.write("in.bin", b"x"), self.p("a"))

    def test_change_passphrase(self):
        src = self.write("in.bin", b"data")
        self.svc.encrypt_file(src, self.p("c.aesl"))
        self.ks.change_passphrase(PASS, "brand new long passphrase")
        with self.assertRaises(KeyStoreError):
            KeyStore.load(self.kp).unlock(PASS)
        ks2 = KeyStore.load(self.kp).unlock("brand new long passphrase")
        CryptoService(ks2).decrypt_file(self.p("c.aesl"), self.p("o"))

    def test_salt_reuse_detected(self):
        salt = os.urandom(16)
        self.ks.register_salt(1, salt)
        with self.assertRaises(KeyReuseError):
            self.ks.register_salt(1, salt)
        # реєстр переживає перезапуск
        ks2 = KeyStore.load(self.kp).unlock(PASS)
        with self.assertRaises(KeyReuseError):
            ks2.register_salt(1, salt)

    def test_locked_store_unusable(self):
        self.ks.lock()
        with self.assertRaises(KeyStoreError):
            self.svc.encrypt_file(self.write("in.bin", b"x"), self.p("a"))


class TestLogging(Base):
    def test_events_and_no_secrets(self):
        import json
        lp = self.p("log.jsonl")
        svc = CryptoService(self.ks, EventLog(lp))
        src = self.write("in.bin", b"secret plaintext content")
        svc.encrypt_file(src, self.p("c.aesl"))
        b = bytearray(self.read(self.p("c.aesl")))
        b[-1] ^= 1
        with open(self.p("c.aesl"), "wb") as f:
            f.write(b)
        with self.assertRaises(AuthenticationError):
            svc.decrypt_file(self.p("c.aesl"), self.p("o"))
        raw = self.read(lp).decode()
        recs = [json.loads(l) for l in raw.splitlines()]
        self.assertEqual([r["event"] for r in recs], ["ENCRYPT_OK", "DECRYPT_FAIL"])
        self.assertEqual(recs[1]["reason"], "AUTH_TAG_MISMATCH")
        self.assertEqual(recs[1]["level"], "CRITICAL")
        self.assertNotIn("secret plaintext", raw)
        self.assertNotIn(PASS, raw)

    def test_forbidden_field_rejected(self):
        with self.assertRaises(ValueError):
            EventLog(self.p("l.jsonl")).event("X", passphrase="oops")


if __name__ == "__main__":
    unittest.main(verbosity=2)

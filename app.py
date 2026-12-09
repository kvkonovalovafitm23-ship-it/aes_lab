#!/usr/bin/env python3
"""Консольний застосунок: шифрування/дешифрування файлів AES з динамічною зміною режиму.

Інтерактивно:   python app.py shell
Скриптово:      python app.py init | encrypt | decrypt | rotate | revoke | status | passwd
Парольна фраза: змінна середовища AESLAB_PASSPHRASE або безпечний запит getpass.
"""
import argparse
import cmd
import getpass
import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aeslab import (AesLabError, CryptoService, EncryptionConfig, EventLog, KeyStore,
                    available_modes)
from aeslab.keystore import DEFAULT_ITERATIONS

DEFAULT_KS = "keystore.json"
DEFAULT_LOG = os.path.join("logs", "aes.log")


def ask_pass(prompt="Passphrase: ", confirm=False) -> str:
    env = os.environ.get("AESLAB_PASSPHRASE")
    if env and not confirm:
        return env
    p = getpass.getpass(prompt)
    if confirm and p != getpass.getpass("Repeat passphrase: "):
        raise AesLabError("passphrases do not match")
    return p


def open_ks(path) -> KeyStore:
    return KeyStore.load(path).unlock(ask_pass())


def print_status(ks: KeyStore) -> None:
    print(f"{'id':>3} {'status':8} {'uses':>8}  {'created':25} expires")
    for k in ks.status():
        print(f"{k['key_id']:>3} {k['status']:8} {k['uses']:>8}  {k['created']:25} {k['expires']}")


class Shell(cmd.Cmd):
    intro = "AES Lab. Введіть 'help' для списку команд. Режим можна змінювати в будь-який момент."
    prompt = "aes> "

    def __init__(self, ks_path, log_path):
        super().__init__()
        self.ks_path, self.log = ks_path, EventLog(log_path)
        self.svc = None
        if os.path.exists(ks_path):
            print(f"Keystore: {ks_path}")
        else:
            print(f"Keystore {ks_path} не існує. Виконайте 'init'.")

    # -- допоміжне
    def _need(self) -> bool:
        if self.svc is None:
            print("Спочатку 'unlock' (або 'init').")
            return False
        return True

    def onecmd(self, line):
        try:
            return super().onecmd(line)
        except AesLabError as e:
            print(f"ПОМИЛКА: {e}")
        except OSError as e:
            print(f"ПОМИЛКА I/O: {e}")
        except ValueError as e:
            print(f"Некоректні аргументи: {e}")

    # -- команди
    def do_init(self, arg):
        """init [iterations] — створити нове сховище ключів (PBKDF2, випадковий salt)"""
        iters = int(arg) if arg else DEFAULT_ITERATIONS
        ks = KeyStore.create(self.ks_path, ask_pass("New passphrase (>=12 chars): ", True), iters)
        self.log.event("KEYSTORE_CREATED", "INFO", iterations=iters)
        self.svc = CryptoService(ks, self.log)
        print("Сховище створено та розблоковано.")

    def do_unlock(self, arg):
        """unlock — розблокувати сховище ключів"""
        try:
            ks = open_ks(self.ks_path)
        except AesLabError as e:
            self.log.event("KEYSTORE_UNLOCK_FAIL", "ERROR", detail=str(e))
            raise
        self.log.event("KEYSTORE_UNLOCKED", "INFO")
        self.svc = CryptoService(ks, self.log)
        print("Розблоковано.")

    def do_lock(self, arg):
        """lock — стерти ключі з пам'яті"""
        if self.svc:
            self.svc.ks.lock()
            self.svc = None
            self.log.event("KEYSTORE_LOCKED", "INFO")
            print("Заблоковано.")

    def do_modes(self, arg):
        """modes — перелік доступних режимів"""
        for m in available_modes():
            print(f"  {m.name:9} {m.description}")

    def do_mode(self, arg):
        """mode <gcm|cbc-hmac|ctr-hmac> — змінити режим без перезапуску"""
        if self._need():
            print(self.svc.set_config(mode=arg.strip()).describe())

    def do_bits(self, arg):
        """bits <128|192|256> — довжина ключа"""
        if self._need():
            print(self.svc.set_config(key_bits=int(arg)).describe())

    def do_padding(self, arg):
        """padding <pkcs7|x923> — паддінг (для CBC)"""
        if self._need():
            print(self.svc.set_config(padding=arg.strip()).describe())

    def do_ivlen(self, arg):
        """ivlen <12|16> — довжина IV/nonce (GCM: 12 або 16; CBC/CTR: 16)"""
        if self._need():
            print(self.svc.set_config(iv_len=int(arg)).describe())

    def do_config(self, arg):
        """config — показати поточні параметри"""
        if self._need():
            print(self.svc.config.describe())

    def do_encrypt(self, arg):
        """encrypt <вхід> [вихід] — зашифрувати файл поточними параметрами"""
        if not self._need():
            return
        a = shlex.split(arg)
        st = self.svc.encrypt_file(a[0], a[1] if len(a) > 1 else None)
        print(f"OK: {st['bytes_in']} -> {st['bytes_out']} B, режим={st['mode']}, ключ#{st['key_id']}, {st['seconds']*1000:.1f} мс")

    def do_decrypt(self, arg):
        """decrypt <вхід> [вихід] — розшифрувати (параметри беруться із заголовка файла)"""
        if not self._need():
            return
        a = shlex.split(arg)
        st = self.svc.decrypt_file(a[0], a[1] if len(a) > 1 else None)
        print(f"OK: автентичність підтверджено. режим={st['mode']}, ключ#{st['key_id']}, {st['seconds']*1000:.1f} мс")

    def do_rotate(self, arg):
        """rotate — нова версія ключа (старі файли залишаються доступними)"""
        if self._need():
            kid = self.svc.ks.rotate()
            self.log.event("KEY_ROTATED", "INFO", key_id=kid)
            print(f"Активний ключ #{kid}")

    def do_revoke(self, arg):
        """revoke <id> — відкликати ключ зі знищенням матеріалу (необоротно)"""
        if self._need():
            self.svc.ks.revoke(int(arg))
            self.log.event("KEY_REVOKED", "WARNING", key_id=int(arg))
            print("Ключ відкликано.")

    def do_status(self, arg):
        """status — стан ключів"""
        if self._need():
            print_status(self.svc.ks)

    def do_quit(self, arg):
        """quit — вихід"""
        if self.svc:
            self.svc.ks.lock()
        return True

    do_exit = do_quit
    do_EOF = do_quit


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keystore", default=DEFAULT_KS)
    ap.add_argument("--log", default=DEFAULT_LOG)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("shell")
    p = sub.add_parser("init")
    p.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name)
        p.add_argument("src")
        p.add_argument("dst", nargs="?")
        if name == "encrypt":
            p.add_argument("--mode", default="gcm", choices=[m.name for m in available_modes()])
            p.add_argument("--bits", type=int, default=256, choices=[128, 192, 256])
            p.add_argument("--padding", default="pkcs7", choices=["pkcs7", "x923"])
    for name in ("rotate", "status", "passwd"):
        sub.add_parser(name)
    p = sub.add_parser("revoke")
    p.add_argument("key_id", type=int)
    a = ap.parse_args()
    log = EventLog(a.log)

    try:
        if a.cmd == "shell":
            Shell(a.keystore, a.log).cmdloop()
        elif a.cmd == "init":
            KeyStore.create(a.keystore, ask_pass("New passphrase (>=12 chars): ", True), a.iterations)
            log.event("KEYSTORE_CREATED", "INFO", iterations=a.iterations)
            print("Сховище створено.")
        else:
            try:
                ks = open_ks(a.keystore)
            except AesLabError as e:
                log.event("KEYSTORE_UNLOCK_FAIL", "ERROR", detail=str(e))
                raise
            svc = CryptoService(ks, log)
            if a.cmd == "encrypt":
                svc.set_config(mode=a.mode, key_bits=a.bits, padding=a.padding)
                st = svc.encrypt_file(a.src, a.dst)
                print(f"OK {st['bytes_in']} -> {st['bytes_out']} B ({st['mode']})")
            elif a.cmd == "decrypt":
                st = svc.decrypt_file(a.src, a.dst)
                print(f"OK автентичність підтверджено ({st['mode']})")
            elif a.cmd == "rotate":
                kid = ks.rotate(); log.event("KEY_ROTATED", "INFO", key_id=kid); print(f"Активний ключ #{kid}")
            elif a.cmd == "revoke":
                ks.revoke(a.key_id); log.event("KEY_REVOKED", "WARNING", key_id=a.key_id); print("Відкликано.")
            elif a.cmd == "status":
                print_status(ks)
            elif a.cmd == "passwd":
                ks.change_passphrase(ask_pass("Old passphrase: "), ask_pass("New passphrase: ", True))
                log.event("PASSPHRASE_CHANGED", "INFO"); print("Парольну фразу змінено.")
            ks.lock()
    except (AesLabError, OSError) as e:
        print(f"ПОМИЛКА: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()

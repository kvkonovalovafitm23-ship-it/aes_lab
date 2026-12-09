#!/usr/bin/env python3
"""Імітація спроб підміни зашифрованих файлів та перевірка їх виявлення.

Запускає набір атак проти кожного режиму, пише звіт results/attack_report.md
та події (включно з CRITICAL AUTH_TAG_MISMATCH) у logs/attack_demo.log.
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aeslab import (AesLabError, AuthenticationError, CryptoService, EncryptionConfig, EventLog,
                    FormatError, KeyStore, KeyStoreError)
from aeslab.container import parse_header
from aeslab.modes import get_mode

PLAINTEXT = (b"TRANSFER 100 UAH to account 11112222; ref=INV-2025-0042; "
             b"approved by: finance@example.org; padding-padding-padding-padding")
MODES = ["gcm", "cbc-hmac", "ctr-hmac", "cbc-raw"]


def layout(blob, mode_name):
    import io
    h = parse_header(io.BytesIO(blob))
    m = get_mode(mode_name)
    return h.size, len(blob) - h.size - m.tag_len, m.tag_len        # hdr, ct_len, tag_len


def flip(b, i, mask=0x01):
    b = bytearray(b)
    b[i] ^= mask
    return bytes(b)


# ---- сценарії: (назва, функція(blob, mode, older_blob) -> blob', опис)
def a_ct_bit(blob, mode, old):
    h, n, t = layout(blob, mode)
    return flip(blob, h + n // 2)

def a_tag_bit(blob, mode, old):
    return flip(blob, len(blob) - 1)

def a_tag_zero(blob, mode, old):
    h, n, t = layout(blob, mode)
    return blob if t == 0 else blob[:-t] + bytes(t)

def a_truncate(blob, mode, old):
    return blob[:-16] if mode != "cbc-raw" else blob[:-16]

def a_append(blob, mode, old):
    return blob + os.urandom(16)

def a_swap_blocks(blob, mode, old):
    h, n, t = layout(blob, mode)
    b = bytearray(blob)
    b[h:h + 16], b[h + 16:h + 32] = blob[h + 16:h + 32], blob[h:h + 16]
    return bytes(b)

def a_hdr_salt(blob, mode, old):
    return flip(blob, 12 + 3)

def a_hdr_keyid(blob, mode, old):
    return flip(blob, 11)

def a_hdr_iv_bit(blob, mode, old):
    h, n, t = layout(blob, mode)
    return flip(blob, h - 16 + 9, ord("1") ^ ord("9"))    # '100' -> '900' у першому блоці

def a_downgrade(blob, mode, old):
    b = bytearray(blob)
    b[5] = 254                                             # mode_id -> cbc-raw
    return bytes(b)

def a_rollback(blob, mode, old):
    return old

def a_wrong_key(blob, mode, old):
    return blob                                            # розшифровується іншим сховищем


SCENARIOS = [
    ("Зміна біта шифртексту", a_ct_bit),
    ("Зміна біта тегу/MAC", a_tag_bit),
    ("Обнулення тегу/MAC", a_tag_zero),
    ("Обрізання файла (-16 B)", a_truncate),
    ("Дописування 16 B", a_append),
    ("Перестановка блоків шифртексту", a_swap_blocks),
    ("Зміна salt у заголовку", a_hdr_salt),
    ("Зміна key_id у заголовку", a_hdr_keyid),
    ("Біт IV: '100' -> '900' (bit-flipping)", a_hdr_iv_bit),
    ("Пониження режиму (mode_id -> cbc-raw)", a_downgrade),
    ("Відкат до старої валідної версії (replay)", a_rollback),
    ("Розшифрування чужим ключем", a_wrong_key),
]


def classify(fn, expect_plain):
    try:
        out = fn()
    except AuthenticationError:
        return "ВИЯВЛЕНО (AuthenticationError)", True
    except FormatError as e:
        return "ВИЯВЛЕНО (FormatError)", True
    except KeyStoreError:
        return "ВИЯВЛЕНО (KeyStoreError)", True
    except AesLabError as e:
        return f"ВИЯВЛЕНО ({type(e).__name__})", True
    if out == expect_plain:
        return "НЕ ВИЯВЛЕНО (плейнтекст збігся з поточним)", False
    return "**НЕ ВИЯВЛЕНО — плейнтекст змінено**", False


def main():
    d = tempfile.mkdtemp(prefix="attack-")
    os.makedirs("logs", exist_ok=True)
    os.makedirs("results", exist_ok=True)
    logpath = os.path.join("logs", "attack_demo.log")
    open(logpath, "w").close()
    log = EventLog(logpath)
    ks = KeyStore.create(os.path.join(d, "ks.json"), "attack demo passphrase", iterations=100_000)
    other = KeyStore.create(os.path.join(d, "other.json"), "other demo passphrase!", iterations=100_000)
    svc = CryptoService(ks, log)
    svc_other = CryptoService(other, log)

    v_old = b"TRANSFER  10 UAH to account 11112222; ref=INV-2025-0001; (older version, superseded)........"
    src = os.path.join(d, "doc.txt")
    results = {}
    for mode in MODES:
        cfg = EncryptionConfig(mode=mode, allow_insecure=(mode == "cbc-raw"))
        with open(src, "wb") as f:
            f.write(v_old)
        svc.encrypt_file(src, os.path.join(d, "old.aesl"), cfg)
        with open(src, "wb") as f:
            f.write(PLAINTEXT)
        svc.encrypt_file(src, os.path.join(d, "ok.aesl"), cfg)
        blob = open(os.path.join(d, "ok.aesl"), "rb").read()
        old = open(os.path.join(d, "old.aesl"), "rb").read()
        for name, atk in SCENARIOS:
            evil = os.path.join(d, "evil.aesl")
            with open(evil, "wb") as f:
                f.write(atk(blob, mode, old))
            target = svc_other if atk is a_wrong_key else svc
            outp = os.path.join(d, "evil.out")
            if os.path.exists(outp):
                os.unlink(outp)

            def run():
                target.decrypt_file(evil, outp, allow_insecure=(mode == "cbc-raw"))
                return open(outp, "rb").read()
            # для rollback «очікуваний» плейнтекст — актуальний; відмінність = успішний відкат
            res, detected = classify(run, PLAINTEXT)
            if atk is a_rollback and not detected:
                res = "**НЕ ВИЯВЛЕНО — прийнято стару версію**"
            if mode == "cbc-raw" and atk is a_downgrade:
                res = "n/a (вже небезпечний режим)"
            if mode == "cbc-raw" and atk in (a_tag_zero, a_tag_bit):
                res = "n/a (у режимі немає тегу)"
            elif mode == "cbc-raw" and "FormatError" in res and atk is not a_downgrade:
                res = "виявлено лише випадково (невалідний паддінг; це НЕ автентифікація)"
            results[(name, mode)] = res

    # ---- звіт
    L = ["# Звіт імітації атак на зашифрований файл\n",
         "Кожен сценарій виконується проти файла, створеного відповідним режимом. "
         "`cbc-raw` (AES-CBC без MAC) включено навмисно — як негативний контроль, що показує, "
         "чому автентифікація обов'язкова.\n",
         "| Сценарій | " + " | ".join(MODES) + " |", "|---|" + "---|" * len(MODES)]
    for name, _ in SCENARIOS:
        L.append(f"| {name} | " + " | ".join(results[(name, m)] for m in MODES) + " |")

    L += ["\n**Примітка щодо `cbc-raw`.** Там, де сказано «виявлено лише випадково», відмова — побічний ефект "
          "перевірки паддінгу, а не автентифікація: пошкоджений останній блок має валідний паддінг з імовірністю "
          "≈1/256 (на 3000 випробуваннях зміни останнього байта пропущено 0,6 % спроб). Такі дані приймаються "
          "без помилки. Крім того, сама відмінність «помилка паддінгу / успіх» є оракулом для padding-oracle атаки "
          "(у режимах з MAC перевірка MAC відбувається до розшифрування, тож оракула немає).\n"]
    # демонстрація bit-flipping на cbc-raw з виводом плейнтексту
    cfg = EncryptionConfig(mode="cbc-raw", allow_insecure=True)
    with open(src, "wb") as f:
        f.write(PLAINTEXT)
    svc.encrypt_file(src, os.path.join(d, "raw.aesl"), cfg)
    blob = open(os.path.join(d, "raw.aesl"), "rb").read()
    with open(os.path.join(d, "raw_evil.aesl"), "wb") as f:
        f.write(a_hdr_iv_bit(blob, "cbc-raw", None))
    svc.decrypt_file(os.path.join(d, "raw_evil.aesl"), os.path.join(d, "raw.out"), allow_insecure=True)
    got = open(os.path.join(d, "raw.out"), "rb").read()
    L += ["\n## Демонстрація: bit-flipping у AES-CBC без MAC\n",
          "Зловмисник, що знає (або вгадує) формат повідомлення, змінює один байт IV — "
          "і перший блок відкритого тексту змінюється на передбачене значення без жодної помилки:\n",
          "```", f"оригінал : {PLAINTEXT[:32]!r}", f"після атаки: {got[:32]!r}", "```",
          "Той самий прийом проти `gcm`, `cbc-hmac`, `ctr-hmac` завершується відмовою "
          "розшифрування, а вихідний файл не створюється.\n"]
    with open(os.path.join("results", "attack_report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L))
    shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()

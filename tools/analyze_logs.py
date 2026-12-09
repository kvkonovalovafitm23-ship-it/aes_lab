#!/usr/bin/env python3
"""Аналіз журналу AES Lab (JSON Lines): підсумки, причини збоїв, сплески помилок автентифікації.

  python tools/analyze_logs.py logs/aes.log [--window 60] [--threshold 3]
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime


def load(path):
    recs, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                r = json.loads(ln)
                r["_t"] = datetime.fromisoformat(r["ts"])
                recs.append(r)
            except (ValueError, KeyError):
                bad += 1
    return recs, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--window", type=int, default=60, help="вікно виявлення сплеску, с")
    ap.add_argument("--threshold", type=int, default=3, help="к-сть AUTH-збоїв у вікні для ALERT")
    a = ap.parse_args()
    recs, bad = load(a.log)
    if not recs:
        sys.exit("журнал порожній")

    print(f"# Звіт аналізу журналу `{a.log}`\n")
    print(f"Записів: {len(recs)} (некоректних рядків: {bad}); період: {recs[0]['ts']} .. {recs[-1]['ts']}\n")

    ev = Counter(r["event"] for r in recs)
    print("## Події\n\n| Подія | Кількість |\n|---|---|")
    for k, v in ev.most_common():
        print(f"| {k} | {v} |")

    ok = ev["ENCRYPT_OK"] + ev["DECRYPT_OK"]
    fail = ev["ENCRYPT_FAIL"] + ev["DECRYPT_FAIL"]
    print(f"\nУспішних операцій: {ok}; невдалих: {fail}"
          + (f" ({100*fail/(ok+fail):.1f}% збоїв)" if ok + fail else ""))

    reasons = Counter(r.get("reason") for r in recs if r["event"].endswith("_FAIL"))
    if reasons:
        print("\n## Причини збоїв\n\n| Причина | Кількість |\n|---|---|")
        for k, v in reasons.most_common():
            print(f"| {k} | {v} |")

    by_file = defaultdict(list)
    for r in recs:
        if r["event"] == "DECRYPT_FAIL" and r.get("reason") == "AUTH_TAG_MISMATCH":
            by_file[r.get("file")].append(r)
    if by_file:
        print("\n## Файли з порушенням автентичності (потенційна підміна)\n")
        print("| Файл | К-сть | Режим | Ключ | Перша | Остання |\n|---|---|---|---|---|---|")
        for f, rs in sorted(by_file.items(), key=lambda x: -len(x[1])):
            print(f"| {f} | {len(rs)} | {rs[0].get('mode')} | {rs[0].get('key_id')} | {rs[0]['ts']} | {rs[-1]['ts']} |")

    auth = [r for r in recs if r.get("reason") == "AUTH_TAG_MISMATCH"]
    alerts = []
    j = 0
    for i, r in enumerate(auth):
        while (r["_t"] - auth[j]["_t"]).total_seconds() > a.window:
            j += 1
        if i - j + 1 >= a.threshold and (not alerts or alerts[-1][0] != auth[j]["ts"]):
            alerts.append((auth[j]["ts"], r["ts"], i - j + 1))
    print("\n## Виявлення аномалій\n")
    if alerts:
        for s, e, n in alerts:
            print(f"- **ALERT**: {n} збоїв автентифікації протягом {a.window} с ({s} .. {e}) — "
                  f"можливе цілеспрямоване втручання або пошкодження носія.")
    else:
        print(f"- Сплесків AUTH-збоїв (>= {a.threshold} за {a.window} с) не виявлено.")
    n_unlock = ev["KEYSTORE_UNLOCK_FAIL"]
    if n_unlock >= a.threshold:
        print(f"- **ALERT**: {n_unlock} невдалих розблокувань сховища — можливий підбір парольної фрази.")
    if ev["KEY_REVOKED"]:
        print(f"- Відкликань ключів: {ev['KEY_REVOKED']} (файли під цими ключами недешифровані).")
    ins = [r for r in recs if "insecure" in str(r.get("detail", ""))]
    if ins:
        print(f"- **ALERT**: {len(ins)} спроб(и) розшифрування у небезпечному режимі (можлива атака пониження режиму).")

    modes = Counter(r.get("mode") for r in recs if r["event"] == "ENCRYPT_OK")
    if modes:
        print("\n## Використання режимів (шифрування)\n\n| Режим | Операцій |\n|---|---|")
        for k, v in modes.most_common():
            print(f"| {k} | {v} |")
    keys = Counter(r.get("key_id") for r in recs if r["event"] == "ENCRYPT_OK")
    if keys:
        print("\n## Навантаження на ключі (для планування ротації)\n\n| key_id | Шифрувань |\n|---|---|")
        for k, v in sorted(keys.items()):
            print(f"| {k} | {v} |")
    ms = [r["ms"] for r in recs if r["event"] in ("ENCRYPT_OK", "DECRYPT_OK") and "ms" in r]
    if ms:
        ms.sort()
        print(f"\nЧас операцій, мс: медіана {ms[len(ms)//2]:.1f}, p95 {ms[int(len(ms)*0.95)-1 if len(ms)>1 else 0]:.1f}, max {ms[-1]:.1f}")


if __name__ == "__main__":
    main()

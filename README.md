# ЛР №4–5. Симетричне шифрування AES: ключі, режими CBC/GCM, вимірювання, атаки

Комплексний криптомодуль на Python 3.9+ (`cryptography`/OpenSSL) та консольний застосунок для шифрування файлів.

## Відповідність завданням

| № | Вимога | Де реалізовано / документація |
|---|---|---|
| 1 | PBKDF2, випадковий salt, контроль довжини ключа, запобігання повторному використанню, життєвий цикл | `aeslab/keystore.py`, `aeslab/container.py::derive_keys` — [docs/KEY_MANAGEMENT.md](docs/KEY_MANAGEMENT.md) |
| 2 | Режими CBC, GCM + розширюваність, інтерфейс параметрів (блок, IV, паддінг), цілісність (тег/MAC) | `aeslab/modes.py`, `aeslab/config.py` — [docs/MODES_AND_PERFORMANCE.md](docs/MODES_AND_PERFORMANCE.md) |
| 3 | Вимірювання швидкодії/ресурсів, порівняльна таблиця, висновки | `bench.py`, [results/benchmark.md](results/benchmark.md), `results/benchmark.csv`, `results/benchmark.png`, розділи 3–4 у [docs/MODES_AND_PERFORMANCE.md](docs/MODES_AND_PERFORMANCE.md) |
| 4 | Консольний застосунок, захищене зберігання ключа, динамічна зміна режиму | `app.py` (`shell`: `mode gcm` / `mode cbc-hmac` …) |
| 5 | Журналювання, виявлення помилок даних, інструкції з аналізу логів | `aeslab/logger.py`, `tools/analyze_logs.py` — [docs/LOGGING.md](docs/LOGGING.md) |
| 6 | Імітація підміни файла/тегу, висновки, рекомендації | `attack_demo.py`, [results/attack_report.md](results/attack_report.md) — [docs/SECURITY_ANALYSIS.md](docs/SECURITY_ANALYSIS.md) |

## Структура

```
aeslab/            криптомодуль
  keystore.py        сховище ключів (PBKDF2 → KEK → AES-GCM-обгортка, ротація, відкликання)
  modes.py           реєстр режимів: gcm, cbc-hmac, ctr-hmac (+ cbc-raw лише для демо атак)
  config.py          EncryptionConfig + валідація
  container.py       формат файла AESL, потокове шифрування/дешифрування
  service.py         CryptoService: динамічна конфігурація + журналювання
  logger.py          JSON Lines журнал
app.py             консольний застосунок (shell + підкоманди)
bench.py           бенчмарк          attack_demo.py   імітація атак
tools/analyze_logs.py аналіз журналів
tests/             27 юніт-тестів    docs/ results/   документація та результати
```

## Встановлення та запуск

```bash
pip install -r requirements.txt
python -m unittest discover -s tests -v          # тести

python app.py init                                # створити сховище ключів (запитає парольну фразу ≥ 12 символів)
python app.py shell                               # інтерактивний режим
```

Приклад сеансу (режим змінюється без перезапуску):

```
aes> unlock
aes> mode gcm
aes> encrypt report.pdf                 # → report.pdf.aesl
aes> mode cbc-hmac
aes> padding x923
aes> bits 128
aes> encrypt report.pdf report_cbc.aesl
aes> decrypt report_cbc.aesl restored.pdf   # параметри беруться із заголовка файла
aes> rotate
aes> status
```

Без інтерактиву: `python app.py encrypt in.bin out.aesl --mode gcm --bits 256`,
`python app.py decrypt out.aesl in.bin` (парольна фраза — запит `getpass` або змінна `AESLAB_PASSPHRASE`).

```bash
python bench.py                                   # вимірювання → results/
python attack_demo.py                             # атаки → results/attack_report.md, logs/attack_demo.log
python tools/analyze_logs.py logs/aes.log         # аналіз журналу
```

## Формат контейнера

```
"AESL" | ver | mode_id | pad_id | key_len | key_id(4) | file_salt(16) | iv_len | iv | ciphertext | tag/MAC
└──────────────── header (автентифікується: AAD у GCM, перший вхід у HMAC) ─────────────┘
```

Ключі файла: `HKDF-SHA256(master_key, salt=file_salt, info="AESL/v1/<mode>/<keylen>/<enc|mac>")`.

## Ключові проєктні рішення

* **Authenticate-then-never-release:** розшифрований вивід записується у тимчасовий файл і з'являється лише після
  успішної перевірки тегу/MAC; для CBC/CTR MAC перевіряється **до** розшифрування (немає padding-oracle).
* **Унікальний ключ на файл** (HKDF + випадковий salt + реєстр використаних salt).
* **Параметри розшифрування — з автентифікованого заголовка**, небезпечні режими при розшифруванні відхиляються
  (захист від пониження режиму).
* **Потокова обробка** (фрагменти 1 MiB): пам'ять ≈ 2 MiB незалежно від розміру файла.

## Ключові результати

* GCM у 2–3× швидший за CBC+HMAC на великих файлах (≈1 GB/s проти ≈0,35–0,45 GB/s на тестовій машині) і має менший
  накладний розмір (+57 B проти +78…93 B).
* Усі автентифіковані режими виявили всі 11 сценаріїв підміни; єдина атака, яку не виявляє жоден режим, — **відкат до
  старої валідної версії** (потрібен зовнішній лічильник версій, див. рекомендації).
* `cbc-raw` (без MAC) дозволив передбачувано змінити `100 UAH` → `900 UAH` без помилки.

> Швидкість залежить від апаратури — запустіть `python bench.py` на своїй машині й за потреби оновіть таблицю в
> `docs/MODES_AND_PERFORMANCE.md`.

## Здача роботи

```bash
git init && git add . && git commit -m "ЛР 4-5: AES crypto module"
git branch -M main
git remote add origin https://github.com/<ваш-логін>/<репозиторій>.git
git push -u origin main
```

`keystore.json` та `*.aesl` додано до `.gitignore` — не публікуйте сховище ключів.

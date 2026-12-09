#!/usr/bin/env python3
"""Вимірювання швидкодії та ресурсів: режими x розміри файлів (+ довжина ключа, + вартість KDF).

  python bench.py [--sizes 1KiB,100KiB,1MiB,10MiB,100MiB] [--repeats 5]
Результат: results/benchmark.csv, results/benchmark.md (+ benchmark.png якщо є matplotlib)
"""
import argparse
import csv
import os
import statistics as st
import sys
import tempfile
import time
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from aeslab import CryptoService, EncryptionConfig, KeyStore

UNITS = {"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30}
MODES = ["gcm", "cbc-hmac", "ctr-hmac", "cbc-raw"]


def parse_size(s):
    for u, m in UNITS.items():
        if s.endswith(u):
            return int(s[:-len(u)]) * m
    return int(s)


def human(n):
    for u in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or u == "GiB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}".replace(".0 ", " ")
        n /= 1024


def measure(fn):
    t0, c0 = time.perf_counter(), time.process_time()
    fn()
    return time.perf_counter() - t0, time.process_time() - c0


def peak_mem(fn):
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak


def bench_case(svc, src, enc, dec, cfg, repeats):
    e_t, e_c, d_t, d_c = [], [], [], []
    svc.encrypt_file(src, enc, cfg)       # прогрів кешів
    for _ in range(repeats):
        t, c = measure(lambda: svc.encrypt_file(src, enc, cfg)); e_t.append(t); e_c.append(c)
        t, c = measure(lambda: svc.decrypt_file(enc, dec, allow_insecure=True)); d_t.append(t); d_c.append(c)
    mem_e = peak_mem(lambda: svc.encrypt_file(src, enc, cfg))
    mem_d = peak_mem(lambda: svc.decrypt_file(enc, dec, allow_insecure=True))
    return dict(enc_s=st.median(e_t), enc_cpu=st.median(e_c), dec_s=st.median(d_t), dec_cpu=st.median(d_c),
                mem_enc=mem_e, mem_dec=mem_d, out_size=os.path.getsize(enc))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="1KiB,100KiB,1MiB,10MiB,100MiB")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--outdir", default="results")
    a = ap.parse_args()
    sizes = [parse_size(s) for s in a.sizes.split(",")]
    os.makedirs(a.outdir, exist_ok=True)

    tmp = tempfile.mkdtemp(prefix="aesbench-")
    ks = KeyStore.create(os.path.join(tmp, "ks.json"), "benchmark passphrase 123", iterations=100_000)
    svc = CryptoService(ks)
    enc, dec = os.path.join(tmp, "e.aesl"), os.path.join(tmp, "d.bin")
    rows = []

    print("Режими x розміри (ключ 256 біт)")
    for size in sizes:
        src = os.path.join(tmp, f"src{size}.bin")
        with open(src, "wb") as f:
            f.write(os.urandom(size))
        reps = a.repeats if size <= (10 << 20) else max(2, a.repeats // 2)
        for mode in MODES:
            cfg = EncryptionConfig(mode=mode, key_bits=256, allow_insecure=(mode == "cbc-raw"))
            r = bench_case(svc, src, enc, dec, cfg, reps)
            r.update(mode=mode, key_bits=256, size=size,
                     enc_mbs=size / r["enc_s"] / 1e6, dec_mbs=size / r["dec_s"] / 1e6,
                     overhead=r["out_size"] - size)
            rows.append(r)
            print(f"  {human(size):>9} {mode:9} enc {r['enc_mbs']:9.1f} MB/s  dec {r['dec_mbs']:9.1f} MB/s  "
                  f"peakmem {r['mem_enc']/1024:7.0f} KiB")
        os.unlink(src)

    # довжина ключа (10 MiB)
    size = 10 << 20
    src = os.path.join(tmp, "k.bin")
    with open(src, "wb") as f:
        f.write(os.urandom(size))
    krows = []
    print("Довжина ключа (10 MiB)")
    for mode in ("gcm", "cbc-hmac"):
        for bits in (128, 192, 256):
            r = bench_case(svc, src, enc, dec, EncryptionConfig(mode=mode, key_bits=bits), a.repeats)
            krows.append((mode, bits, size / r["enc_s"] / 1e6, size / r["dec_s"] / 1e6))
            print(f"  {mode:9} {bits} enc {krows[-1][2]:8.1f} dec {krows[-1][3]:8.1f} MB/s")

    # вартість KDF
    kdf = []
    for it in (100_000, 300_000, 600_000, 1_000_000):
        t = min(measure(lambda: PBKDF2HMAC(hashes.SHA256(), 32, os.urandom(16), it).derive(b"x" * 16))[0]
                for _ in range(3))
        kdf.append((it, t))
    print("KDF:", ", ".join(f"{i}: {t*1000:.0f} мс" for i, t in kdf))

    # --- CSV
    with open(os.path.join(a.outdir, "benchmark.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["mode", "key_bits", "size_bytes", "enc_s", "dec_s", "enc_MBps", "dec_MBps",
                    "enc_cpu_s", "dec_cpu_s", "peak_py_mem_enc_B", "peak_py_mem_dec_B", "overhead_B"])
        for r in rows:
            w.writerow([r["mode"], r["key_bits"], r["size"], f"{r['enc_s']:.6f}", f"{r['dec_s']:.6f}",
                        f"{r['enc_mbs']:.1f}", f"{r['dec_mbs']:.1f}", f"{r['enc_cpu']:.6f}", f"{r['dec_cpu']:.6f}",
                        r["mem_enc"], r["mem_dec"], r["overhead"]])

    # --- Markdown
    md = ["# Результати вимірювань\n",
          f"Платформа: Python {sys.version.split()[0]}, `cryptography`, медіана з {a.repeats} вимірювань "
          f"(для файлів > 10 MiB — менше), ключ 256 біт, фрагмент потоку 1 MiB. "
          "Час включає читання/запис файла на диск, HKDF та журнал сховища ключів (fsync лічильника).\n",
          "## 1. Пропускна здатність (MB/s, більше — краще)\n",
          "| Розмір | " + " | ".join(f"{m} enc | {m} dec" for m in MODES) + " |",
          "|---|" + "---|" * (2 * len(MODES))]
    for size in sizes:
        cells = []
        for m in MODES:
            r = next(x for x in rows if x["size"] == size and x["mode"] == m)
            cells += [f"{r['enc_mbs']:.0f}", f"{r['dec_mbs']:.0f}"]
        md.append(f"| {human(size)} | " + " | ".join(cells) + " |")
    md += ["\n## 2. Час операції (мс) та CPU-час (мс), enc / dec\n",
           "| Розмір | Режим | Час enc | Час dec | CPU enc | CPU dec |", "|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {human(r['size'])} | {r['mode']} | {r['enc_s']*1000:.2f} | {r['dec_s']*1000:.2f} | "
                  f"{r['enc_cpu']*1000:.2f} | {r['dec_cpu']*1000:.2f} |")
    md += ["\n## 3. Споживання пам'яті та накладні витрати розміру\n",
           "Пік пам'яті Python-об'єктів (tracemalloc) при шифруванні/дешифруванні. Потокова обробка "
           "робить його незалежним від розміру файла.\n",
           "| Розмір | Режим | Пік пам'яті enc | Пік пам'яті dec | Збільшення файла (B) |", "|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {human(r['size'])} | {r['mode']} | {human(r['mem_enc'])} | {human(r['mem_dec'])} | +{r['overhead']} |")
    md += ["\n## 4. Вплив довжини ключа (10 MiB, MB/s)\n", "| Режим | Ключ | enc | dec |", "|---|---|---|---|"]
    for m, b, e, d in krows:
        md.append(f"| {m} | {b} | {e:.0f} | {d:.0f} |")
    md += ["\n## 5. Вартість PBKDF2-HMAC-SHA256 (виконується один раз при розблокуванні сховища)\n",
           "| Ітерації | Час, мс |", "|---|---|"]
    for i, t in kdf:
        md.append(f"| {i:,} | {t*1000:.0f} |")
    with open(os.path.join(a.outdir, "benchmark.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, axs = plt.subplots(1, 2, figsize=(11, 4))
        for ax, key, title in ((axs[0], "enc_mbs", "Шифрування"), (axs[1], "dec_mbs", "Дешифрування")):
            for m in MODES:
                pts = [(r["size"], r[key]) for r in rows if r["mode"] == m]
                ax.plot([p[0] for p in pts], [p[1] for p in pts], marker="o", label=m)
            ax.set_xscale("log"); ax.set_xlabel("Розмір файла, B"); ax.set_ylabel("MB/s"); ax.set_title(title)
            ax.grid(True, alpha=.3); ax.legend()
        fig.tight_layout(); fig.savefig(os.path.join(a.outdir, "benchmark.png"), dpi=120)
    except ImportError:
        pass
    print("Збережено:", a.outdir)


if __name__ == "__main__":
    main()

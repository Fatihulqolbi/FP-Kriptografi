"""
Analisis kinerja:
  1. ECC P-256 implementasi sendiri (Python murni) vs library (OpenSSL)
  2. ECC P-256 vs RSA-3072 (tingkat keamanan setara ~128 bit, NIST SP 800-57)
  3. Kinerja end-to-end SecureShare untuk berbagai ukuran file

Jalankan:  python benchmark.py      -> results/benchmark.json + grafik PNG
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from secureshare import ecdsa
from secureshare.ecdh import ecdh_shared_secret
from secureshare.keys import generate_private_key
from secureshare.protocol import decrypt_file, encrypt_file

OUT = Path("results")


def timeit(fn, n: int) -> float:
    """Median waktu eksekusi dalam milidetik."""
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t0) * 1000)
    return statistics.median(ts)


def bench_ops() -> dict:
    msg = b"benchmark message" * 4
    res = {}

    # --- ECC implementasi sendiri ---
    a, b = generate_private_key(), generate_private_key()
    a_pub, b_pub = a.public_key, b.public_key  # dihitung sekali, di luar pengukuran
    sig = ecdsa.sign(a, msg)
    res["ECC P-256 (implementasi sendiri)"] = {
        "keygen": timeit(lambda: generate_private_key().public_key, 20),
        "ecdh": timeit(lambda: ecdh_shared_secret(a, b_pub), 20),
        "sign": timeit(lambda: ecdsa.sign(a, msg), 20),
        "verify": timeit(lambda: ecdsa.verify(a_pub, msg, sig), 20),
    }

    # --- ECC library ---
    la, lb = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    lsig = la.sign(msg, ec.ECDSA(hashes.SHA256()))
    res["ECC P-256 (library OpenSSL)"] = {
        "keygen": timeit(lambda: ec.generate_private_key(ec.SECP256R1()), 200),
        "ecdh": timeit(lambda: la.exchange(ec.ECDH(), lb.public_key()), 200),
        "sign": timeit(lambda: la.sign(msg, ec.ECDSA(hashes.SHA256())), 200),
        "verify": timeit(lambda: la.public_key().verify(lsig, msg, ec.ECDSA(hashes.SHA256())), 200),
    }

    # --- RSA-3072 library ---
    r = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    rsig = r.sign(msg, pss, hashes.SHA256())
    ct = r.public_key().encrypt(b"\x00" * 32, oaep)
    res["RSA-3072 (library OpenSSL)"] = {
        "keygen": timeit(lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072), 5),
        "ecdh": timeit(lambda: r.decrypt(ct, oaep), 100),  # setara: pertukaran/dekripsi kunci sesi
        "sign": timeit(lambda: r.sign(msg, pss, hashes.SHA256()), 100),
        "verify": timeit(lambda: r.public_key().verify(rsig, msg, pss, hashes.SHA256()), 200),
    }

    sizes = {
        "ECC P-256": {
            "public_key_bytes": len(a.public_key.to_bytes()),
            "public_key_compressed_bytes": len(a.public_key.to_bytes(compressed=True)),
            "private_key_bytes": 32,
            "signature_bytes": len(ecdsa.encode_signature(sig, a.curve)),
        },
        "RSA-3072": {
            "public_key_bytes": len(r.public_key().public_bytes(serialization.Encoding.DER,
                                                                serialization.PublicFormat.SubjectPublicKeyInfo)),
            "private_key_bytes": len(r.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption())),
            "signature_bytes": len(rsig),
        },
    }
    return {"operations_ms": res, "sizes": sizes}


def bench_files() -> list[dict]:
    alice, bob = generate_private_key(), generate_private_key()
    rows = []
    for label, size in [("1 KB", 1024), ("100 KB", 100 * 1024), ("1 MB", 1024 ** 2), ("10 MB", 10 * 1024 ** 2)]:
        data = os.urandom(size)
        pkg = encrypt_file(alice, bob.public_key, data, "f.bin")
        t_enc = timeit(lambda: encrypt_file(alice, bob.public_key, data, "f.bin"), 5)
        t_dec = timeit(lambda: decrypt_file(bob, alice.public_key, pkg), 5)
        pkg_size = len(json.dumps(pkg))
        rows.append({"label": label, "size": size, "encrypt_ms": t_enc, "decrypt_ms": t_dec,
                     "package_bytes": pkg_size, "overhead_pct": (pkg_size - size) / size * 100})
    return rows


def plot(result: dict) -> None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib tidak tersedia, grafik dilewati")
        return
    ops = ["keygen", "ecdh", "sign", "verify"]
    labels = ["Pembangkitan kunci", "ECDH / dekripsi kunci", "Sign", "Verify"]
    series = result["operations_ms"]
    colors = ["#4C72B0", "#55A868", "#C44E52"]
    fig, ax = plt.subplots(figsize=(9, 4.8))
    w = 0.26
    for i, (name, vals) in enumerate(series.items()):
        xs = [j + (i - 1) * w for j in range(len(ops))]
        bars = ax.bar(xs, [vals[o] for o in ops], w, label=name, color=colors[i])
        for x, o in zip(xs, ops):
            ax.text(x, vals[o] * 1.15, f"{vals[o]:.2f}", ha="center", fontsize=7)
    ax.set_yscale("log")
    ax.set_xticks(range(len(ops)), labels)
    ax.set_ylabel("Waktu median (ms, skala log)")
    ax.set_title("Perbandingan kinerja: ECC P-256 vs RSA-3072 (keamanan ~128 bit)")
    ax.legend(fontsize=8)
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(OUT / "benchmark_ops.png", dpi=160)
    plt.close(fig)

    rows = result["files"]
    fig, ax = plt.subplots(figsize=(7, 4))
    x = range(len(rows))
    ax.bar([i - 0.2 for i in x], [r["encrypt_ms"] for r in rows], 0.4, label="Kirim (enkripsi + sign)", color="#4C72B0")
    ax.bar([i + 0.2 for i in x], [r["decrypt_ms"] for r in rows], 0.4, label="Terima (verify + dekripsi)", color="#55A868")
    ax.set_xticks(list(x), [r["label"] for r in rows])
    ax.set_ylabel("Waktu median (ms)")
    ax.set_title("Kinerja end-to-end SecureShare per ukuran file")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(OUT / "benchmark_files.png", dpi=160)
    plt.close(fig)


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    OUT.mkdir(exist_ok=True)
    print("Menjalankan benchmark operasi kriptografi ...")
    result = bench_ops()
    print("Menjalankan benchmark file ...")
    result["files"] = bench_files()
    result["environment"] = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor(),
    }
    (OUT / "benchmark.json").write_text(json.dumps(result, indent=2))
    plot(result)

    print(f"\n{'Skema':<36}{'keygen':>10}{'ecdh':>10}{'sign':>10}{'verify':>10}  (ms)")
    for name, v in result["operations_ms"].items():
        print(f"{name:<36}{v['keygen']:>10.3f}{v['ecdh']:>10.3f}{v['sign']:>10.3f}{v['verify']:>10.3f}")
    print("\nUkuran (byte):", json.dumps(result["sizes"], indent=2))
    print(f"\n{'File':<8}{'kirim (ms)':>12}{'terima (ms)':>13}{'paket (byte)':>14}{'overhead':>10}")
    for r in result["files"]:
        print(f"{r['label']:<8}{r['encrypt_ms']:>12.1f}{r['decrypt_ms']:>13.1f}{r['package_bytes']:>14}{r['overhead_pct']:>9.1f}%")


if __name__ == "__main__":
    main()

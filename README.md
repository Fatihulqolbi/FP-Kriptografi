# SecureShare: transfer file aman dengan ECDH + ECDSA (P-256)

Final Project Kriptografi, Kelompok 1:

| Nama | NRP |
|---|---|
| Muhammad Fatihul Qolbi Ash Shiddiqi | 5027241023 |
| Zein Muhammad Hasan | 5027241035 |
| Raya Ahmad Syarif | 5027241041 |

- **Halaman proyek:** https://fatihulqolbi.github.io/FP-Kriptografi/
- **Laporan:** [laporan/LAPORAN_FP_ECC_SecureShare.pdf](laporan/LAPORAN_FP_ECC_SecureShare.pdf)

![Beranda SecureShare](docs/assets/img/01_beranda.png)

SecureShare mengenkripsi dan menandatangani file sehingga hanya penerima yang dapat membacanya,
setiap perubahan terdeteksi, dan identitas pengirim terverifikasi.

| Skema ECC | Peran di SecureShare | Implementasi |
|---|---|---|
| **ECDH** (efemeral-statis) | menyepakati kunci AES per file | `secureshare/ecdh.py` (ditulis sendiri) |
| **ECDSA** + nonce RFC 6979 | tanda tangan digital (autentikasi + integritas) | `secureshare/ecdsa.py` (ditulis sendiri) |
| Aritmetika kurva P-256 | penjumlahan, penggandaan, perkalian skalar (Montgomery ladder) | `secureshare/ecc.py` (ditulis sendiri) |
| HKDF-SHA256 | menurunkan kunci AES dari shared secret | `secureshare/ecdh.py` (ditulis sendiri) |
| AES-256-GCM | enkripsi isi file | library `cryptography` |

Library `cryptography` hanya dipakai untuk AES-GCM dan sebagai **pembanding** di unit test,
untuk membuktikan bahwa hasil implementasi ECC kami identik dengan OpenSSL.

## Cara kerja singkat

Alice ingin mengirim file ke Bob. Eve hanya bisa menyadap, sedangkan Mallory bisa mengubah atau memalsukan paket.
Setiap pengguna memiliki kunci privat `d` (acak 256 bit) dan kunci publik `Q = dG`.

| Langkah | Rumus | Fungsi |
|---|---|---|
| 1. Kunci efemeral | e acak, E = eG | kunci sekali pakai per file |
| 2. ECDH | Z = e × Q_B (Bob menghitung d_B × E, hasilnya sama) | menyepakati rahasia bersama |
| 3. HKDF-SHA256 | K = HKDF(x(Z), salt, "SecureShare-v1" ‖ E ‖ Q_B) | membuat kunci AES 256 bit |
| 4. AES-256-GCM | C = AES-GCM(K, file, AAD = header) | mengenkripsi isi file |
| 5. ECDSA | (r, s) = Sign(d_A, header ‖ C) | tanda tangan Alice |

Bob memeriksa kunci pengirim, tujuan paket, dan tanda tangan ECDSA **sebelum** melakukan ECDH dan dekripsi,
sehingga paket palsu tidak pernah sampai dibuka.

## Instalasi

```bash
git clone https://github.com/Fatihulqolbi/FP-Kriptografi.git
cd FP-Kriptografi
pip install -r requirements.txt
```

## Versi website

```bash
python webapp/app.py
```

Lalu buka **http://127.0.0.1:5000** di browser. Pengguna contoh `alice`, `bob`, dan `mallory` dibuat otomatis.
Website memiliki lima tab:

1. **Kunci**: buat pasangan kunci (d, Q = dG), lihat fingerprint, unduh `.pub`
2. **Kirim**: enkripsi + tandatangani file/pesan, tampilkan nilai setiap langkah (E, Z, K, r, s), unduh paket `.ss`
3. **Terima**: verifikasi + dekripsi dengan checklist pemeriksaan; paket bisa diedit manual untuk mencoba serangan
4. **Simulasi Serangan**: 8 skenario (penyadapan, ubah bit, ubah header, menyamar, MITM, nonce reuse, invalid-curve, replay)
5. **Kalkulator Kurva**: klik titik pada kurva y² = x³ + x + 6 mod 11 untuk menghitung P+Q, 2P, kP beserta langkahnya

Website hanya lapisan tampilan: seluruh kriptografi memanggil modul `secureshare/` yang sama dengan CLI.
Untuk keperluan demo, satu server lokal menyimulasikan beberapa pengguna, sehingga kunci privat disimpan di
`webapp/data/`. Pada penerapan nyata, kunci privat hanya disimpan di perangkat pemiliknya.

## Tampilan

| Kunci | Kirim |
|---|---|
| ![Tab Kunci](docs/assets/img/02_kunci.png) | ![Tab Kirim](docs/assets/img/03_kirim.png) |
| Membuat pasangan kunci d dan Q = dG beserta fingerprint | Lima langkah kriptografi dan paket yang dihasilkan |

| Terima (lolos) | Terima (paket diubah) |
|---|---|
| ![Paket lolos](docs/assets/img/04_terima_lolos.png) | ![Paket ditolak](docs/assets/img/05_terima_ditolak.png) |
| Semua pemeriksaan lolos dan file berhasil dibuka | Nama file diganti menjadi .exe, ditolak di verifikasi ECDSA |

| Serangan nonce reuse | Serangan man-in-the-middle |
|---|---|
| ![Nonce reuse](docs/assets/img/06_serangan_nonce_reuse.png) | ![MITM](docs/assets/img/07_serangan_mitm.png) |
| Kunci privat terbongkar jika nonce ECDSA dipakai dua kali; SecureShare memakai RFC 6979 | Berhasil pada ECDH tanpa tanda tangan, gagal pada SecureShare |

**Kalkulator kurva** (contoh slide: (2, 4) + (5, 9) = (8, 8) pada y² = x³ + x + 6 mod 11)

![Kalkulator kurva](docs/assets/img/08_kurva.png)

## Pemakaian lewat CLI

```bash
# 1. Buat kunci (tambahkan --protect untuk mengenkripsi kunci privat dengan password)
python -m secureshare keygen --name alice --out keys
python -m secureshare keygen --name bob   --out keys

# 2. Alice mengirim file ke Bob
python -m secureshare send --key keys/alice.key --to keys/bob.pub --in kontrak.pdf --out kontrak.ss

# 3. Bob memverifikasi & mendekripsi
python -m secureshare receive --key keys/bob.key --from keys/alice.pub --in kontrak.ss --out-dir inbox

# Lainnya
python -m secureshare inspect --in kontrak.ss       # lihat header paket
python -m secureshare fingerprint --pub keys/bob.pub
python -m secureshare demo                          # alur lengkap langkah demi langkah
python -m secureshare toy                           # contoh kurva y^2 = x^3 + x + 6 mod 11 dari slide
```

Skenario demo lengkap untuk video (Windows): `powershell -ExecutionPolicy Bypass -File demo_cli.ps1`

## Pengujian & analisis keamanan

```bash
python -m unittest discover -s tests -t . -v   # 53 unit test
python -m attacks.nonce_reuse                  # serangan nonce reuse ECDSA (pemulihan kunci privat)
python -m attacks.mitm                         # serangan man-in-the-middle pada ECDH
python -m attacks.bsgs                         # brute-force ECDLP dengan baby-step giant-step
python benchmark.py                            # ECC (sendiri & OpenSSL) vs RSA-3072
python run_all.py                              # semua di atas, hasil disimpan ke results/
python laporan/build_laporan.py                # bangun ulang laporan .docx dari results/
```

Ringkasan hasil:

| Pengujian | Hasil |
|---|---|
| Unit test (termasuk vektor uji RFC 6979, RFC 5869, dan uji silang OpenSSL) | 53 dari 53 lolos |
| Simulasi serangan | 8 dari 8 ditangkal |
| Brute force ECDLP (BSGS) | kurva 36 bit sekitar 1,2 detik; ekstrapolasi P-256 sekitar 4,7 × 10^25 tahun |
| Ukuran kunci publik / tanda tangan | ECC 65 / 64 byte, RSA-3072 422 / 384 byte |

![Benchmark operasi](docs/assets/img/benchmark_ops.png)

## Struktur

```
secureshare/   ecc.py, keys.py, ecdh.py, ecdsa.py, protocol.py, cli.py
attacks/       nonce_reuse.py, mitm.py, bsgs.py
webapp/        app.py (Flask), templates/index.html, static/app.js, static/style.css
tests/         test_ecc.py, test_ecdsa_ecdh.py, test_protocol.py, test_webapp.py
results/       keluaran pengujian, benchmark, dan grafik
laporan/       build_laporan.py, LAPORAN_FP_ECC_SecureShare.docx / .pdf
docs/          halaman proyek GitHub Pages (index.html, screenshot, kalkulator kurva di browser)
```

## Protokol singkat

```
Alice:  e acak, E = eG ; Z = e*Q_B ; K = HKDF(Z.x, salt, "SecureShare-v1"||E||Q_B)
        C = AES-GCM(K, file, AAD=header) ; sig = ECDSA(d_A, header||C)
Bob:    cek Q_A == kunci dipercaya ; cek Q_B == kunci sendiri ; verifikasi sig
        validasi E ; Z = d_B*E ; K = HKDF(...) ; file = AES-GCM-Dec(K, C, AAD=header)
```

> Implementasi ECC Python murni ini ditujukan untuk pembelajaran (belum constant-time penuh).

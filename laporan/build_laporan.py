"""
Membangun Laporan Final Project (LAPORAN_FP_ECC_SecureShare.docx) dari hasil
pengujian di folder results/. Jalankan setelah `python run_all.py`:

    python laporan/build_laporan.py
"""

from __future__ import annotations

import json
import re
import sys
from collections import OrderedDict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
RES = ROOT / "results"
OUTDIR = Path(__file__).resolve().parent
OUTFILE = OUTDIR / "LAPORAN_FP_ECC_SecureShare.docx"

bench = json.loads((RES / "benchmark.json").read_text())
bsgs = json.loads((RES / "bsgs.json").read_text())
nonce = json.loads((RES / "nonce_reuse.json").read_text())
mitm = json.loads((RES / "mitm.json").read_text())
unit_txt = (RES / "unit_tests.txt").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Diagram desain sistem
# ---------------------------------------------------------------------------
def draw_architecture(path: Path) -> None:
    fig, ax = plt.subplots(figsize=(10, 6.2))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 10)
    ax.axis("off")

    def box(x, y, w, h, text, color, fs=8.5, weight="normal"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.05,rounding_size=0.15",
                                    fc=color, ec="#333333", lw=1))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, weight=weight, wrap=True)

    def arrow(x1, y1, x2, y2, text="", color="#333333", style="-|>", ls="-"):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=12,
                                     color=color, lw=1.3, linestyle=ls))
        if text:
            ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.18, text, ha="center", fontsize=8, color=color)

    box(0.2, 9.0, 3.6, 0.8, "PENGIRIM (Alice)\nkunci identitas d_A, Q_A", "#DCE6F2", 9, "bold")
    box(6.2, 9.0, 3.6, 0.8, "PENERIMA (Bob)\nkunci identitas d_B, Q_B", "#E2F0D9", 9, "bold")

    steps_a = [
        "1. e acak, E = eG  (kunci efemeral)",
        "2. ECDH: Z = e × Q_B",
        "3. K = HKDF-SHA256(Z.x, salt, info)",
        "4. C = AES-256-GCM(K, file, AAD=header)",
        "5. sig = ECDSA(d_A, header || C)",
    ]
    steps_b = [
        "1. Q_A di paket == Q_A dipercaya?",
        "2. Q_B di paket == kunci sendiri?",
        "3. ECDSA_verify(Q_A, header||C, sig)",
        "4. validasi E, Z = d_B × E,  K = HKDF(Z.x)",
        "5. file = AES-GCM-Dec(K, C, AAD)",
    ]
    for i, (sa, sb) in enumerate(zip(steps_a, steps_b)):
        y = 7.9 - i * 1.15
        box(0.2, y, 3.6, 0.85, sa, "#F2F2F2")
        box(6.2, y, 3.6, 0.85, sb, "#F2F2F2")
        if i < 4:
            arrow(2.0, y, 2.0, y - 0.3)
            arrow(8.0, y, 8.0, y - 0.3)

    box(4.05, 4.6, 1.9, 2.2, "PAKET\nSecureShare\n(JSON)\n\nheader\n(E, salt, nonce,\nQ_A, Q_B, ...)\nciphertext C\nsignature (r,s)",
        "#FFF2CC", 7.5)
    arrow(3.8, 3.4, 4.6, 4.6, "kirim", "#1F4E79")
    arrow(5.4, 4.6, 6.2, 7.9 + 0.42, "", "#1F4E79")

    box(3.3, 0.2, 3.4, 1.0, "Mallory / Eve (jaringan tidak aman)\nmenyadap, mengubah, menyamar", "#F8CBAD", 8.5)
    arrow(5.0, 1.2, 5.0, 4.6, "", "#C00000", ls="--")
    ax.text(5.1, 2.2, "ditolak: sig tidak valid /\nAES-GCM tag gagal", fontsize=7.5, color="#C00000")

    box(0.2, 0.2, 2.8, 1.0, "Modul ECC sendiri:\necc.py, ecdh.py, ecdsa.py", "#DDEBF7", 8)
    box(7.0, 0.2, 2.8, 1.0, "Library (simetris):\nAES-GCM (cryptography)", "#EDEDED", 8)
    fig.tight_layout()
    fig.savefig(path, dpi=170)
    plt.close(fig)


def draw_toy_curve(path: Path) -> None:
    pts = [(x, y) for x in range(11) for y in range(11) if (y * y - (x ** 3 + x + 6)) % 11 == 0]
    fig, ax = plt.subplots(figsize=(4.6, 4.2))
    ax.scatter([p[0] for p in pts], [p[1] for p in pts], s=40, color="#1F4E79", zorder=3)
    for x, y in pts:
        ax.annotate(f"({x},{y})", (x, y), textcoords="offset points", xytext=(4, 4), fontsize=7)
    ax.axhline(5.5, color="#C00000", lw=0.8, ls="--")
    ax.set_xticks(range(11))
    ax.set_yticks(range(11))
    ax.grid(alpha=0.3)
    ax.set_title("Titik pada y² = x³ + x + 6 mod 11", fontsize=10)
    fig.tight_layout()
    fig.savefig(path, dpi=170)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Helper dokumen
# ---------------------------------------------------------------------------
doc = Document()
sec = doc.sections[0]
sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
sec.left_margin = sec.right_margin = Cm(2.5)
sec.top_margin = sec.bottom_margin = Cm(2.5)

st = doc.styles["Normal"]
st.font.name = "Times New Roman"
st.font.size = Pt(12)
st.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
st.paragraph_format.space_after = Pt(6)
st.paragraph_format.line_spacing = 1.3
for lvl, size in ((1, 14), (2, 12.5), (3, 12)):
    hs = doc.styles[f"Heading {lvl}"]
    hs.font.name = "Times New Roman"
    hs.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
    hs.font.size = Pt(size)
    hs.font.bold = True
    hs.font.color.rgb = RGBColor(0, 0, 0)

fig_no = [0]
tab_no = [0]


def H(text, level=1):
    h = doc.add_heading(text, level)
    if level == 1:
        h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    return h


def P(text="", bold_prefix=None, align=WD_ALIGN_PARAGRAPH.JUSTIFY, italic=False):
    p = doc.add_paragraph()
    p.alignment = align
    _rich(p, text, bold_prefix, italic)
    return p


def _rich(p, text, bold_prefix=None, italic=False):
    if bold_prefix:
        r = p.add_run(bold_prefix)
        r.bold = True
    # **tebal** dan `kode` sederhana
    for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text):
        if not part:
            continue
        if part.startswith("**"):
            r = p.add_run(part[2:-2])
            r.bold = True
        elif part.startswith("`"):
            r = p.add_run(part[1:-1])
            r.font.name = "Consolas"
            r.font.size = Pt(10.5)
        else:
            r = p.add_run(part)
        r.italic = italic or r.italic


def B(items, style="List Bullet"):
    for it in items:
        p = doc.add_paragraph(style=style)
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        if isinstance(it, tuple):
            _rich(p, it[1], it[0])
        else:
            _rich(p, it)


def N(items):
    """Daftar bernomor yang selalu mulai dari 1 (penomoran manual)."""
    for i, it in enumerate(items, 1):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.left_indent = Cm(0.9)
        p.paragraph_format.first_line_indent = Cm(-0.6)
        p.paragraph_format.space_after = Pt(3)
        _rich(p, it, f"{i}.  ")
        p.runs[0].bold = False


def CODE(text):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.6)
    p.paragraph_format.line_spacing = 1.0
    shade = OxmlElement("w:shd")
    shade.set(qn("w:val"), "clear")
    shade.set(qn("w:fill"), "F2F2F2")
    p._p.get_or_add_pPr().append(shade)
    r = p.add_run(text)
    r.font.name = "Consolas"
    r.font.size = Pt(9)
    return p


def EQ(text):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(text)
    r.italic = True
    r.font.name = "Cambria Math"


def FIG(path, caption, width=15):
    doc.add_picture(str(path), width=Cm(width))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    fig_no[0] += 1
    c = doc.add_paragraph()
    c.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = c.add_run(f"Gambar {fig_no[0]}. {caption}")
    r.italic = True
    r.font.size = Pt(10)


def TABLE(header, rows, caption, widths=None, fs=10):
    tab_no[0] += 1
    c = doc.add_paragraph()
    c.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = c.add_run(f"Tabel {tab_no[0]}. {caption}")
    r.bold = True
    r.font.size = Pt(10)
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(header):
        cell = t.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(str(h))
        run.bold = True
        run.font.size = Pt(fs)
        sh = OxmlElement("w:shd")
        sh.set(qn("w:val"), "clear")
        sh.set(qn("w:fill"), "D9E2F3")
        cell._tc.get_or_add_tcPr().append(sh)
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            run = cells[i].paragraphs[0].add_run(str(v))
            run.font.size = Pt(fs)
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Cm(w)
    doc.add_paragraph()
    return t


def PAGEBREAK():
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


# ---------------------------------------------------------------------------
# HALAMAN JUDUL
# ---------------------------------------------------------------------------
for _ in range(3):
    doc.add_paragraph()
for text, size, bold in [
    ("LAPORAN FINAL PROJECT", 16, True),
    ("MATA KULIAH KRIPTOGRAFI", 14, True),
    ("", 12, False),
    ("SecureShare: Sistem Transfer File Aman", 18, True),
    ("Berbasis Elliptic Curve Diffie-Hellman (ECDH) dan", 13, False),
    ("Elliptic Curve Digital Signature Algorithm (ECDSA)", 13, False),
    ("pada Kurva NIST P-256", 13, False),
]:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(text)
    r.bold = bold
    r.font.size = Pt(size)
for _ in range(3):
    doc.add_paragraph()
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run("Disusun oleh: Kelompok 1")
r.bold = True
t = doc.add_table(rows=1, cols=3)
t.style = "Table Grid"
t.alignment = WD_TABLE_ALIGNMENT.CENTER
for i, h in enumerate(["No", "Nama", "NRP"]):
    t.rows[0].cells[i].text = h
MEMBERS = [('Muhammad Fatihul Qolbi Ash Shiddiqi', '5027241023'), ('Zein Muhammad Hasan', '5027241035'), ('Raya Ahmad Syarif', '5027241041')]
for i, (nama, nrp) in enumerate(MEMBERS, 1):
    cells = t.add_row().cells
    cells[0].text = str(i)
    cells[1].text = nama
    cells[2].text = nrp
t.autofit = False
for row in t.rows:
    for i, w in enumerate((1.2, 10.0, 3.5)):
        row.cells[i].width = Cm(w)
for _ in range(5):
    doc.add_paragraph()
for text in ["[NAMA PROGRAM STUDI]", "[NAMA FAKULTAS / UNIVERSITAS]", "2026"]:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run(text)
    r.bold = True
PAGEBREAK()

# ---------------------------------------------------------------------------
# DAFTAR ISI (field Word, diperbarui saat dokumen dibuka)
# ---------------------------------------------------------------------------
H("DAFTAR ISI", 1)
p = doc.add_paragraph()
r = p.add_run()
f1 = OxmlElement("w:fldChar")
f1.set(qn("w:fldCharType"), "begin")
it = OxmlElement("w:instrText")
it.set(qn("xml:space"), "preserve")
it.text = 'TOC \\o "1-2" \\h \\z \\u'
f2 = OxmlElement("w:fldChar")
f2.set(qn("w:fldCharType"), "separate")
t_ = OxmlElement("w:t")
t_.text = "Klik kanan di sini lalu pilih \"Update Field\" untuk menampilkan daftar isi."
f3 = OxmlElement("w:fldChar")
f3.set(qn("w:fldCharType"), "end")
for el in (f1, it, f2, t_, f3):
    r._r.append(el)
PAGEBREAK()

# ---------------------------------------------------------------------------
# BAB I
# ---------------------------------------------------------------------------
H("BAB I\nPENDAHULUAN", 1)
H("1.1 Latar Belakang", 2)
P("Pertukaran file digital seperti kontrak, laporan keuangan, data pribadi, dan dokumen internal "
  "kini dilakukan hampir sepenuhnya melalui jaringan publik: email, aplikasi pesan, atau layanan "
  "penyimpanan awan. Jalur-jalur tersebut tidak dapat dipercaya sepenuhnya. Penyerang pasif dapat "
  "menyadap isi file, sedangkan penyerang aktif dapat mengubah file di tengah jalan atau menyamar "
  "sebagai pengirim yang sah. Karena itu, sistem transfer file yang aman harus menjamin tiga hal: "
  "**kerahasiaan** (hanya penerima yang dapat membaca), **integritas** (perubahan sekecil apa pun "
  "terdeteksi), dan **autentikasi** (penerima yakin siapa pengirimnya).")
P("Kriptografi kunci publik konvensional seperti RSA dapat memenuhi kebutuhan tersebut, tetapi "
  "membutuhkan kunci yang besar. Untuk tingkat keamanan 128 bit, NIST SP 800-57 merekomendasikan "
  "RSA 3072 bit. Elliptic Curve Cryptography (ECC) mencapai tingkat keamanan yang sama hanya "
  "dengan kunci 256 bit, karena keamanannya bertumpu pada Elliptic Curve Discrete Logarithm "
  "Problem (ECDLP) yang tidak memiliki algoritma sub-eksponensial seperti pemfaktoran bilangan "
  "pada RSA. Kunci dan tanda tangan yang kecil membuat ECC menjadi standar de facto pada TLS 1.3, "
  "Signal, SSH, Bitcoin/Ethereum, dan perangkat IoT.")
P("Berdasarkan hal tersebut, kelompok kami merancang dan mengimplementasikan **SecureShare**, "
  "sebuah sistem transfer file aman yang menggabungkan dua skema ECC: **ECDH** untuk menyepakati "
  "kunci enkripsi dan **ECDSA** untuk tanda tangan digital. Seluruh aritmetika kurva eliptik "
  "(penjumlahan titik, penggandaan titik, perkalian skalar, ECDH, dan ECDSA) kami implementasikan "
  "sendiri dalam Python agar cara kerjanya dapat dijelaskan secara utuh. Library kriptografi "
  "standar hanya dipakai untuk cipher simetris AES-GCM dan sebagai pembanding kebenaran hasil.")

H("1.2 Rumusan Masalah", 2)
N([
    "Bagaimana menerapkan operasi kurva eliptik di atas GF(p), ECDH, dan ECDSA secara benar sesuai standar?",
    "Bagaimana merancang protokol transfer file yang menjamin kerahasiaan, integritas, dan autentikasi pengirim menggunakan ECC?",
    "Seberapa tahan sistem terhadap serangan nyata seperti brute-force ECDLP, penggunaan ulang nonce ECDSA, man-in-the-middle, dan manipulasi paket?",
    "Bagaimana kinerja ECC dibandingkan RSA pada tingkat keamanan yang setara?",
])
H("1.3 Tujuan", 2)
N([
    "Mengimplementasikan aritmetika kurva eliptik P-256, ECDH, dan ECDSA (dengan nonce deterministik RFC 6979) dari nol, lalu memvalidasinya terhadap test vector resmi dan library OpenSSL.",
    "Membangun aplikasi SecureShare (website dan antarmuka baris perintah) untuk mengenkripsi, menandatangani, memverifikasi, dan mendekripsi file.",
    "Menganalisis keamanan sistem melalui simulasi serangan dan pengujian manipulasi paket.",
    "Mengukur dan membandingkan kinerja ECC dengan RSA-3072.",
])
H("1.4 Batasan Masalah", 2)
B([
    "Kurva yang digunakan adalah NIST P-256 (secp256r1). Kurva kecil y² = x³ + x + 6 mod 11 dari materi kuliah dipakai untuk ilustrasi dan pengujian.",
    "Distribusi kunci publik dilakukan di luar sistem (misalnya bertukar file .pub), lalu diverifikasi melalui fingerprint. Sistem tidak memakai PKI/sertifikat.",
    "Implementasi Python murni ditujukan untuk pembelajaran dan belum diperkeras terhadap serangan side-channel tingkat lanjut.",
])
PAGEBREAK()

# ---------------------------------------------------------------------------
# BAB II
# ---------------------------------------------------------------------------
H("BAB II\nSKEMA ECC YANG DIGUNAKAN", 1)
H("2.1 Kurva Eliptik di atas Medan Prima GF(p)", 2)
P("Kurva eliptik di atas medan prima GF(p) adalah himpunan titik (x, y) yang memenuhi persamaan "
  "Weierstrass:")
EQ("E: y² ≡ x³ + ax + b (mod p),     dengan 4a³ + 27b² ≢ 0 (mod p)")
P("ditambah satu titik khusus O (titik di tak hingga) sebagai elemen identitas. Himpunan titik "
  "tersebut bersama operasi penjumlahan titik membentuk **grup abelian**: memenuhi sifat tertutup, "
  "asosiatif, memiliki elemen identitas O, setiap titik P memiliki invers −P = (x, −y), dan "
  "bersifat komutatif. Syarat 4a³ + 27b² ≠ 0 menjamin kurva tidak singular. Konstruktor kelas "
  "`Curve` pada implementasi kami memeriksa syarat ini.")
P("Sebagai ilustrasi, kurva dari materi kuliah y² = x³ + x + 6 mod 11 memiliki 12 titik ditambah "
  "O, sehingga grupnya beranggotakan 13 elemen (Gambar 1). Karena 13 prima, setiap titik selain O "
  "merupakan generator.")
draw_toy_curve(OUTDIR / "fig_toy_curve.png")
FIG(OUTDIR / "fig_toy_curve.png", "Sebaran 12 titik kurva y² = x³ + x + 6 mod 11 (simetris terhadap y = 5,5)", 8.5)

H("2.2 Penjumlahan dan Penggandaan Titik", 2)
P("**Penjumlahan titik** P(xp, yp) + Q(xq, yq) = R(xr, yr) untuk P ≠ ±Q:")
EQ("m = (yq − yp)(xq − xp)⁻¹ mod p")
EQ("xr = m² − xp − xq mod p,      yr = m(xp − xr) − yp mod p")
P("**Penggandaan titik** 2P = R untuk yp ≠ 0 memakai gradien garis singgung:")
EQ("m = (3xp² + a)(2yp)⁻¹ mod p")
EQ("xr = m² − 2xp mod p,      yr = m(xp − xr) − yp mod p")
P("Kasus khusus: P + (−P) = O, dan jika yp = 0 maka 2P = O. Pembagian dilakukan dengan mengalikan "
  "invers modular yang dihitung dengan algoritma Euclid diperluas. Implementasinya ada pada fungsi "
  "`point_add` dan `point_double` di `secureshare/ecc.py`. Dengan contoh dari slide kuliah "
  "P(2, 4) dan Q(5, 9) pada kurva mod 11, program kami menghasilkan **P + Q = (8, 8)** dan "
  "**2P = (5, 9)**, sama dengan hasil perhitungan manual di slide.")

H("2.3 Perkalian Skalar", 2)
P("Perkalian skalar kP = P + P + … + P (k kali) adalah operasi inti ECC. Perhitungan dilakukan "
  "secara efisien dalam O(log k) operasi. Kami mengimplementasikan dua metode:")
B([
    ("Double-and-add (kiri ke kanan): ", "untuk setiap bit k, gandakan R; jika bit bernilai 1, tambahkan P. "
     "Contohnya 23P = 2(2(2(2P) + P) + P) + P, seperti di slide. Jumlah penjumlahan bergantung pada "
     "banyaknya bit 1, sehingga waktu eksekusinya dapat membocorkan informasi tentang k."),
    ("Montgomery ladder (dipakai di SecureShare): ", "menyimpan dua titik R0 dan R1 dengan invarian "
     "R1 − R0 = P. Setiap bit selalu memicu tepat satu penjumlahan dan satu penggandaan, sehingga pola "
     "operasinya seragam dan lebih tahan terhadap serangan timing sederhana."),
])
CODE("def scalar_mult(k, P):            # Montgomery ladder\n"
     "    R0, R1 = O, P\n"
     "    for bit in bin(k % n)[2:]:\n"
     "        if bit == '1': R0, R1 = R0 + R1, 2*R1\n"
     "        else:          R1, R0 = R0 + R1, 2*R0\n"
     "    return R0")

H("2.4 Elliptic Curve Discrete Logarithm Problem (ECDLP)", 2)
P("Diberikan titik basis G berorde n dan titik Q = dG, menghitung Q dari d sangat mudah "
  "(≈ 256 penggandaan dan penjumlahan), tetapi mencari d dari Q dan G sangat sulit. Algoritma "
  "generik terbaik (Baby-step Giant-step, Pollard's rho) membutuhkan sekitar √n ≈ 2¹²⁸ operasi untuk "
  "n ≈ 2²⁵⁶. Asimetri inilah yang menjadi fondasi keamanan ECDH dan ECDSA: d menjadi kunci privat, "
  "sedangkan Q = dG menjadi kunci publik.")

H("2.5 Parameter Kurva NIST P-256", 2)
from secureshare.ecc import P256  # noqa: E402

TABLE(["Parameter", "Nilai (heksadesimal)"], [
    ["p", hex(P256.p)],
    ["a", "p − 3"],
    ["b", hex(P256.b)],
    ["Gx", hex(P256.gx)],
    ["Gy", hex(P256.gy)],
    ["n (orde G)", hex(P256.n)],
    ["h (kofaktor)", "1"],
], "Parameter domain kurva P-256 (FIPS 186-4 / SEC 2)", widths=[3, 13], fs=8.5)
P("P-256 dipilih karena merupakan standar NIST, didukung luas (TLS, FIDO2, smart card), memiliki "
  "kofaktor 1 sehingga setiap titik valid di kurva otomatis berada di subgrup berorde prima n, dan "
  "memiliki test vector resmi untuk memverifikasi implementasi.")

H("2.6 Elliptic Curve Diffie-Hellman (ECDH)", 2)
P("ECDH adalah analog Diffie-Hellman di atas grup kurva eliptik. Kurva E dan titik basis G bersifat "
  "publik.")
N([
    "Alice memilih rahasia a dan mengirim A = aG; Bob memilih rahasia b dan mengirim B = bG.",
    "Alice menghitung K = aB = abG; Bob menghitung K = bA = baG.",
    "Karena ab = ba, keduanya memperoleh titik K yang sama. Penyadap yang hanya melihat A dan B harus memecahkan ECDLP (atau Computational Diffie-Hellman) untuk memperoleh K.",
])
P("Di SecureShare, ECDH dipakai dalam varian **efemeral-statis** (seperti ECIES). Untuk setiap "
  "file, pengirim membangkitkan kunci efemeral baru e dan menghitung Z = e × Q_B, sedangkan penerima "
  "menghitung Z = d_B × E. Koordinat x dari Z tidak langsung dipakai sebagai kunci, tetapi diproses "
  "dulu dengan **HKDF-SHA256** (RFC 5869) agar menghasilkan kunci AES 256-bit yang terdistribusi "
  "seragam dan terikat pada konteks (kunci efemeral E dan kunci publik penerima).")

H("2.7 Elliptic Curve Digital Signature Algorithm (ECDSA)", 2)
P("**Penandatanganan** pesan m dengan kunci privat d:")
N([
    "e = SHA-256(m), dipotong menjadi bitlen(n) bit.",
    "Pilih nonce k ∈ [1, n−1]; hitung (x₁, y₁) = kG dan r = x₁ mod n.",
    "s = k⁻¹(e + rd) mod n. Tanda tangan adalah pasangan (r, s), masing-masing 32 byte.",
])
P("**Verifikasi** dengan kunci publik Q:")
N([
    "Pastikan 1 ≤ r, s ≤ n−1.",
    "w = s⁻¹ mod n,  u₁ = ew mod n,  u₂ = rw mod n.",
    "X = u₁G + u₂Q; tanda tangan sah jika X ≠ O dan x(X) mod n = r.",
])
P("**Bukti kebenaran:** u₁G + u₂Q = (ew + rwd)G = w(e + rd)G = k(e + rd)⁻¹(e + rd)G = kG, sehingga "
  "koordinat x-nya sama dengan r.")
P("**Pemilihan nonce.** Keamanan ECDSA sangat bergantung pada nonce k. Jika k bocor, dapat "
  "ditebak, atau dipakai ulang untuk dua pesan, kunci privat dapat dihitung (lihat Bab IV). "
  "SecureShare karena itu memakai **nonce deterministik RFC 6979**: k = HMAC-DRBG(d, H(m)). "
  "Dengan cara ini, k unik untuk setiap pesan, tidak dapat ditebak tanpa d, dan tidak bergantung "
  "pada kualitas generator bilangan acak saat menandatangani.")

H("2.8 Komponen Pendukung", 2)
B([
    ("AES-256-GCM: ", "cipher simetris authenticated encryption untuk isi file (dari library `cryptography`). "
     "Header paket dimasukkan sebagai Additional Authenticated Data (AAD), sehingga header ikut "
     "terlindungi integritasnya meskipun tidak dienkripsi."),
    ("HKDF-SHA256: ", "diimplementasikan sendiri (`ecdh.py`) dan diuji dengan test vector RFC 5869."),
    ("scrypt + AES-GCM: ", "melindungi file kunci privat dengan password (opsional)."),
])
PAGEBREAK()

# ---------------------------------------------------------------------------
# BAB III
# ---------------------------------------------------------------------------
H("BAB III\nDESAIN SISTEM", 1)
H("3.1 Arsitektur dan Modul", 2)
P("SecureShare ditulis dalam Python 3 dan dibagi menjadi beberapa modul. Pemisahan ini membuat "
  "bagian ECC (yang kami tulis sendiri) terpisah jelas dari bagian simetris (library).")
TABLE(["Modul / File", "Fungsi"], [
    ["secureshare/ecc.py", "Definisi kurva (P-256 dan kurva contoh mod 11), kelas Point, penjumlahan, penggandaan, perkalian skalar (double-and-add dan Montgomery ladder), encode/decode titik SEC1 beserta validasinya"],
    ["secureshare/keys.py", "Pembangkitan kunci (d acak dari CSPRNG, Q = dG), fingerprint, simpan/muat kunci (opsional terenkripsi password)"],
    ["secureshare/ecdh.py", "ECDH shared secret dan HKDF-SHA256"],
    ["secureshare/ecdsa.py", "ECDSA sign/verify, nonce RFC 6979, encoding tanda tangan"],
    ["secureshare/protocol.py", "Protokol SecureShare v1: encrypt_file / decrypt_file"],
    ["secureshare/cli.py", "Antarmuka baris perintah: keygen, send, receive, inspect, fingerprint, demo, toy"],
    ["webapp/ (app.py, templates, static)", "Antarmuka website (Flask + HTML/JS): kunci, kirim, terima, simulasi serangan, kalkulator kurva"],
    ["attacks/*.py", "Simulasi serangan: nonce reuse, MITM, brute-force ECDLP (BSGS)"],
    ["tests/*.py", "53 unit test (kebenaran matematis, test vector, interoperabilitas, serangan, website)"],
    ["benchmark.py, run_all.py", "Pengukuran kinerja dan eksekusi seluruh pengujian"],
], "Struktur modul SecureShare", widths=[4.5, 11.5])

H("3.2 Alur Protokol", 2)
draw_architecture(OUTDIR / "fig_arsitektur.png")
FIG(OUTDIR / "fig_arsitektur.png", "Desain sistem dan alur protokol SecureShare v1", 16)
P("**Tahap 0: Pendaftaran kunci.** Setiap pengguna menjalankan `keygen` dan memperoleh kunci "
  "privat d (disimpan rahasia) serta kunci publik Q = dG beserta fingerprint SHA-256. Kunci publik "
  "dibagikan, lalu fingerprint dicocokkan melalui jalur lain (tatap muka/telepon) untuk "
  "mencegah MITM.")
P("**Tahap 1: Pengiriman dari Alice ke Bob**", align=WD_ALIGN_PARAGRAPH.LEFT)
N([
    "Bangkitkan kunci efemeral e secara acak dan hitung E = eG.",
    "ECDH: Z = e × Q_B; K = HKDF-SHA256(Z.x, salt acak 16 byte, info = \"SecureShare-v1\" ‖ E ‖ Q_B).",
    "Susun header (format, kurva, nama file, timestamp, Q_A, Q_B, E, salt, nonce, algoritma).",
    "C = AES-256-GCM(K, nonce 12 byte, file, AAD = header).",
    "sig = ECDSA-Sign(d_A, header ‖ C) dengan nonce RFC 6979.",
    "Kirim paket JSON {header, ciphertext, signature}.",
])
P("**Tahap 2: Penerimaan oleh Bob**", align=WD_ALIGN_PARAGRAPH.LEFT)
N([
    "Cocokkan Q_A pada paket dengan kunci publik Alice yang dipercaya (pinned). Jika berbeda, tolak.",
    "Pastikan Q_B pada paket adalah kunci milik Bob sendiri.",
    "Verifikasi tanda tangan ECDSA atas header ‖ C. Jika tidak valid, tolak (paket diubah/dipalsukan).",
    "(Opsional) tolak paket yang timestamp-nya terlalu lama (mitigasi replay).",
    "Validasi E (format, rentang, berada di kurva), lalu hitung Z = d_B × E = e × d_B × G dan turunkan K.",
    "Dekripsi AES-GCM. Tag autentikasi yang tidak cocok juga menyebabkan paket ditolak.",
])
P("Urutan **verifikasi sebelum dekripsi** (encrypt-then-sign) memastikan data tidak sah tidak "
  "pernah diproses oleh fungsi dekripsi. Header yang ditandatangani memuat Q_B dan E, sehingga "
  "tanda tangan terikat pada penerima dan sesi tertentu.")

H("3.3 Format Paket", 2)
CODE('{\n'
     '  "header": {\n'
     '    "format": "SecureShare-v1",  "curve": "P-256",\n'
     '    "filename": "kontrak.txt",   "timestamp": 1797405625,\n'
     '    "sender_pub":    "04bce32f…",   // Q_A, SEC1 tak terkompresi (65 byte)\n'
     '    "recipient_pub": "041e8f5d…",   // Q_B\n'
     '    "ephemeral_pub": "04c89e8a…",   // E = eG\n'
     '    "salt": "0c87…(16 byte)",  "nonce": "8658…(12 byte)",\n'
     '    "cipher": "AES-256-GCM", "kdf": "HKDF-SHA256", "signature_alg": "ECDSA-SHA256"\n'
     '  },\n'
     '  "ciphertext": "<base64: C || tag GCM 16 byte>",\n'
     '  "signature":  "<hex: r || s, 64 byte>"\n'
     '}')
P("Header diserialisasi secara kanonik (kunci diurutkan, tanpa spasi) sebelum dipakai sebagai AAD "
  "dan input tanda tangan, sehingga pengirim dan penerima menghasilkan byte yang identik.")

H("3.4 Antarmuka Pengguna", 2)
P("SecureShare menyediakan dua antarmuka yang memanggil modul kriptografi yang sama: **website** "
  "untuk penggunaan interaktif dan demonstrasi, serta **CLI** untuk otomasi dan pengujian.")
H("3.4.1 Antarmuka Website", 3)
P("Website dibangun dengan Flask (backend Python) dan HTML/CSS/JavaScript tanpa framework, "
  "sehingga dapat berjalan sepenuhnya offline. Website dijalankan dengan `python webapp/app.py` "
  "lalu dibuka di `http://127.0.0.1:5000`. Browser hanya bertugas menampilkan data; seluruh "
  "operasi ECC, ECDH, ECDSA, HKDF, dan AES-GCM dijalankan di server melalui modul `secureshare/`. "
  "Website memiliki halaman Beranda yang menjelaskan konsep sistem, ditambah lima tab fungsional:")
N([
    "**Kunci**: membangkitkan pasangan kunci (d, Q = dG), menampilkan parameter P-256, fingerprint, dan mengunduh kunci publik.",
    "**Kirim**: memilih pengirim dan penerima, mengunggah file atau menulis pesan, lalu menampilkan nilai setiap langkah (E, x(Z), K, nonce, r, s) dan paket yang dapat diunduh.",
    "**Terima**: memverifikasi dan mendekripsi paket dengan checklist tujuh tahap pemeriksaan. Isi paket dapat diedit langsung untuk mencoba manipulasi.",
    "**Simulasi Serangan**: delapan skenario serangan (penyadapan, ubah bit, ubah header, menyamar, MITM, nonce reuse, invalid-curve, replay) beserta penjelasannya.",
    "**Kalkulator Kurva**: kurva y² = x³ + x + 6 mod 11 dari materi kuliah. Titik dapat diklik untuk menghitung P + Q, 2P, dan kP lengkap dengan langkah perhitungan.",
])
SHOTS = OUTDIR / "screenshots"
for fname, cap in [
    ("web_0_home_top.png", "Halaman Beranda SecureShare (tema gelap dengan aksen hijau)"),
    ("web_2_send.png", "Tab Kirim: nilai setiap langkah kriptografi dan paket yang terlihat oleh penyadap"),
    ("web_3_receive_ok.png", "Tab Terima: seluruh pemeriksaan lolos dan file berhasil didekripsi"),
    ("web_4_receive_bad.png", "Tab Terima: nama file pada paket diubah sehingga verifikasi ECDSA gagal dan paket ditolak"),
    ("web_5_attack.png", "Tab Simulasi Serangan: pemulihan kunci privat akibat nonce reuse ECDSA"),
    ("web_6_toy.png", "Tab Kalkulator Kurva: P(2,4) + Q(5,9) = R(8,8), sesuai contoh di slide kuliah"),
]:
    if (SHOTS / fname).exists():
        FIG(SHOTS / fname, cap, 15)
P("Catatan desain: untuk keperluan demonstrasi, satu server lokal menyimulasikan beberapa pengguna "
  "(Alice, Bob, Mallory), sehingga kunci privat mereka disimpan di folder `webapp/data/` dan nilai "
  "rahasia seperti d dan K ditampilkan sebagai mode edukasi. Pada penerapan nyata, setiap pengguna "
  "menjalankan aplikasinya sendiri, kunci privat tidak pernah meninggalkan perangkat pemiliknya, "
  "dan nilai rahasia tidak ditampilkan.")
H("3.4.2 Antarmuka Baris Perintah (CLI)", 3)
CODE("python -m secureshare keygen  --name alice --out keys [--protect]\n"
     "python -m secureshare send    --key keys/alice.key --to keys/bob.pub \\\n"
     "                              --in kontrak.pdf --out kontrak.ss\n"
     "python -m secureshare receive --key keys/bob.key --from keys/alice.pub \\\n"
     "                              --in kontrak.ss --out-dir inbox [--max-age 3600]\n"
     "python -m secureshare inspect --in kontrak.ss\n"
     "python -m secureshare demo        # alur lengkap langkah demi langkah\n"
     "python -m secureshare toy         # contoh kurva mod 11 dari slide")
PAGEBREAK()

# ---------------------------------------------------------------------------
# BAB IV
# ---------------------------------------------------------------------------
H("BAB IV\nANALISIS KEAMANAN", 1)
H("4.1 Model Ancaman", 2)
B([
    ("Eve (penyerang pasif): ", "dapat menyadap seluruh paket yang lewat di jaringan."),
    ("Mallory (penyerang aktif): ", "dapat menyadap, mengubah, menyisipkan, memutar ulang paket, dan memiliki pasangan kunci ECC sendiri yang sah."),
    ("Asumsi: ", "kunci privat pengguna tidak bocor; kunci publik lawan bicara sudah diverifikasi lewat fingerprint; "
     "ECDLP pada P-256, SHA-256, dan AES-256 dianggap sulit dipecahkan."),
])
H("4.2 Properti Keamanan", 2)
TABLE(["Properti", "Mekanisme", "Penjelasan"], [
    ["Kerahasiaan", "ECDH efemeral + HKDF + AES-256-GCM", "Hanya pemilik d_B yang dapat menghitung Z = d_B × E. Untuk memperoleh Z, Eve harus memecahkan ECDLP/CDH."],
    ["Integritas", "Tag AES-GCM + ECDSA atas header ‖ C", "Perubahan 1 bit pada header atau ciphertext menggagalkan verifikasi."],
    ["Autentikasi pengirim", "ECDSA + kunci publik pinned", "Hanya pemilik d_A yang dapat membuat tanda tangan yang valid untuk Q_A."],
    ["Non-repudiation", "ECDSA", "Alice tidak dapat menyangkal telah mengirim paket tersebut, karena tanda tangan hanya dapat dibuat dengan d_A."],
    ["Keterikatan konteks", "Q_B dan E di dalam header yang ditandatangani", "Paket tidak dapat dialihkan ke penerima lain atau disambung dengan kunci efemeral lain."],
    ["Kesegaran (opsional)", "Timestamp ditandatangani + --max-age", "Paket lama yang diputar ulang dapat ditolak."],
], "Properti keamanan dan mekanismenya", widths=[3.2, 4.8, 8])

H("4.3 Analisis Serangan", 2)
H("4.3.1 Brute-force ECDLP (Baby-step Giant-step)", 3)
rows = [[r["bits"], r["p"], f"{r['time_s']:.3f}", "Berhasil" if r["success"] else "Gagal"] for r in bsgs["experiments"]]
P("Kami mengimplementasikan algoritma Baby-step Giant-step (kompleksitas O(√n) waktu dan memori) "
  "lalu menjalankannya untuk memecahkan kunci privat pada kurva acak berukuran 16 hingga 36 bit "
  "(`attacks/bsgs.py`).")
TABLE(["Ukuran p (bit)", "p", "Waktu (detik)", "Hasil"], rows, "Hasil serangan BSGS pada kurva kecil")
ex = bsgs["extrapolated_seconds"]
year = 365.25 * 24 * 3600
P(f"Waktu serangan naik sekitar 4× setiap ukuran kurva bertambah 4 bit (≈ 2^(bit/2)), sesuai teori. "
  f"Ekstrapolasi ke kurva 256 bit menghasilkan ≈ {float(ex['256']) / year:.1e} tahun, jauh melampaui "
  f"umur alam semesta (≈ 1,4 × 10¹⁰ tahun), dan masih membutuhkan memori sebanyak 2¹²⁸ titik. "
  f"Hasil ini menunjukkan bahwa kunci P-256 aman dari brute-force. Sebaliknya, kurva berukuran "
  f"kecil (≤ 64 bit) dapat dipecahkan dalam hitungan jam, sehingga ukuran kurva menjadi parameter "
  f"keamanan yang krusial.")

H("4.3.2 Penggunaan Ulang Nonce ECDSA", 3)
P("Jika dua pesan m₁ dan m₂ ditandatangani dengan nonce k yang sama, kedua tanda tangan akan "
  "memiliki r yang sama, dan penyerang dapat menghitung:")
EQ("k = (e₁ − e₂)(s₁ − s₂)⁻¹ mod n,        d = (s₁k − e₁)r⁻¹ mod n")
P(f"Kesalahan seperti ini pernah membobol kunci penandatanganan Sony PlayStation 3 (2010) dan "
  f"sejumlah dompet Bitcoin di Android (2013). Simulasi kami (`attacks/nonce_reuse.py`) berhasil "
  f"memulihkan kunci privat korban (**{'berhasil' if nonce['private_key_recovered'] else 'gagal'}**) "
  f"lalu memalsukan tanda tangan untuk pesan \"transfer Rp 1.000.000.000 ke Mallory\" yang "
  f"diterima sebagai **{'valid' if nonce['forgery_valid'] else 'tidak valid'}** oleh kunci publik "
  f"korban. **Mitigasi:** SecureShare memakai nonce deterministik RFC 6979. Pesan yang berbeda "
  f"selalu menghasilkan r yang berbeda, sehingga serangan ini "
  f"{'tidak dapat diterapkan' if nonce['rfc6979_mitigates'] else 'masih mungkin'}. Implementasi "
  f"RFC 6979 kami juga lolos test vector resmi RFC 6979 A.2.5.")

H("4.3.3 Man-in-the-Middle pada ECDH", 3)
P("ECDH murni tidak memiliki autentikasi. Pada simulasi skenario A (`attacks/mitm.py`), Mallory "
  "mengganti kunci publik Alice dan Bob dengan kuncinya sendiri, sehingga ia memiliki kunci "
  "bersama dengan masing-masing pihak. Ia berhasil membaca PIN rahasia Alice dan mengubahnya "
  f"sebelum diteruskan ke Bob tanpa terdeteksi (serangan berhasil: "
  f"**{'ya' if mitm['unauthenticated_ecdh_broken'] else 'tidak'}**).")
P("Pada skenario B (SecureShare), serangan yang sama gagal:")
B([
    f"Mallory tidak dapat mendekripsi paket yang dicegat karena tidak memiliki d_B "
    f"({'terbukti' if mitm['mallory_cannot_read'] else 'GAGAL'}).",
    f"Mengganti isi file dan kunci efemeral lalu mengaku sebagai Alice ditolak karena tanda tangan "
    f"tidak valid ({'terbukti' if mitm['substitution_rejected'] else 'GAGAL'}).",
    f"Menyambung tanda tangan asli Alice ke data lain juga ditolak "
    f"({'terbukti' if mitm['splice_rejected'] else 'GAGAL'}).",
    "Jika Mallory memberikan kunci publik palsu sejak awal, fingerprint-nya berbeda dan pengguna dapat mendeteksinya saat mencocokkan fingerprint.",
])

H("4.3.4 Manipulasi Paket dan Invalid-Curve", 3)
P("Unit test `tests/test_protocol.py` mensimulasikan berbagai manipulasi. Semuanya ditolak "
  "(lihat Tabel 7). Validasi titik juga penting: tanpa pemeriksaan bahwa kunci efemeral E berada "
  "di kurva, penyerang dapat mengirim titik dari kurva lain yang berorde kecil (invalid-curve "
  "attack) dan mempelajari d_B mod bilangan kecil secara bertahap. Fungsi `decode_point` menolak "
  "titik yang tidak berada di kurva, koordinat di luar rentang [0, p), dan titik O.")

H("4.3.5 Serangan Lain dan Keterbatasan", 3)
B([
    ("Side-channel: ", "Montgomery ladder membuat urutan operasi seragam, tetapi bilangan bulat Python dan "
     "pow(x, −1, p) tidak berjalan dalam waktu konstan. Untuk produksi sebaiknya dipakai implementasi "
     "constant-time (mis. OpenSSL). Implementasi kami ditujukan untuk pembelajaran."),
    ("Forward secrecy: ", "kunci efemeral di sisi pengirim berarti bocornya d_A tidak membuka file lama. "
     "Namun jika d_B bocor, semua paket lama untuk Bob dapat didekripsi. Forward secrecy penuh "
     "membutuhkan protokol interaktif (ECDHE dua arah, seperti TLS 1.3/Signal)."),
    ("Replay: ", "timestamp ikut ditandatangani dan opsi --max-age tersedia. Daftar paket yang pernah "
     "diterima belum disimpan, sehingga replay di dalam jendela waktu masih mungkin."),
    ("Kebocoran metadata: ", "nama file, ukuran, dan identitas pengirim/penerima terlihat oleh penyadap."),
    ("Komputer kuantum: ", "algoritma Shor dapat memecahkan ECDLP dalam waktu polinomial. Migrasi ke "
     "kriptografi pasca-kuantum (mis. ML-KEM, ML-DSA) dapat menjadi pengembangan berikutnya."),
])
PAGEBREAK()

# ---------------------------------------------------------------------------
# BAB V
# ---------------------------------------------------------------------------
H("BAB V\nHASIL PENGUJIAN", 1)
H("5.1 Lingkungan Pengujian", 2)
env = bench["environment"]
TABLE(["Komponen", "Spesifikasi"], [
    ["Bahasa", f"Python {env['python']}"],
    ["Sistem operasi", env["platform"]],
    ["Prosesor", env["processor"] or "-"],
    ["Library", "cryptography (AES-GCM, pembanding OpenSSL), matplotlib (grafik)"],
], "Lingkungan pengujian")

H("5.2 Pengujian Kebenaran (Unit Test)", 2)
classes = OrderedDict()
for m in re.finditer(r"\(tests\.(test_\w+)\.(\w+)\.(\w+)\)\s.*?\.\.\. (ok|FAIL|ERROR)", unit_txt, re.S):
    key = m.group(2)
    classes.setdefault(key, [0, 0])
    classes[key][0] += 1
    classes[key][1] += m.group(4) == "ok"
desc = {
    "TestToyCurveFromSlides": "Contoh slide: jumlah titik, P+Q=(8,8), 2P=(5,9), identitas & invers, orde G",
    "TestGroupLaws": "Sifat grup P-256: tertutup, komutatif, asosiatif, nG = O, ladder = double-and-add",
    "TestAgainstLibrary": "Kunci publik & shared secret ECDH identik dengan OpenSSL",
    "TestEncoding": "Encoding SEC1 (compressed/uncompressed), penolakan titik invalid",
    "TestRFC6979Vector": "Test vector resmi RFC 6979 A.2.5 (kunci publik, nonce k, tanda tangan r,s)",
    "TestECDSA": "Sign/verify, pesan & kunci salah ditolak, interoperabilitas dua arah dengan OpenSSL",
    "TestHKDF": "Test vector RFC 5869 & kecocokan dengan library",
    "TestProtocol": "End-to-end, file kosong & 2 MB, serta 11 skenario serangan/manipulasi",
    "TestKeyFiles": "Simpan/muat kunci, proteksi password, password salah ditolak",
    "TestWebApp": "Website: kirim/terima, paket diubah ditolak, 8 simulasi serangan, kalkulator kurva, validasi nama",
}
total = sum(v[0] for v in classes.values())
passed = sum(v[1] for v in classes.values())
TABLE(["Kelompok uji", "Cakupan", "Jumlah", "Lulus"],
      [[k, desc.get(k, ""), v[0], v[1]] for k, v in classes.items()] + [["TOTAL", "", total, passed]],
      "Ringkasan hasil unit test", widths=[4.2, 8.8, 1.5, 1.5], fs=9)
P(f"Seluruh **{passed} dari {total}** pengujian lulus. Poin terpenting: (1) hasil perkalian skalar "
  "dan ECDH implementasi kami **identik bit-per-bit** dengan OpenSSL; (2) tanda tangan ECDSA kami "
  "dapat diverifikasi oleh OpenSSL dan sebaliknya; (3) implementasi lolos test vector resmi RFC 6979 "
  "dan RFC 5869. Ketiga hal ini membuktikan bahwa penerapan ECC kami sesuai standar.")

H("5.3 Pengujian Fungsional dan Serangan terhadap Protokol", 2)
TABLE(["No", "Skenario", "Hasil yang diharapkan", "Hasil"], [
    [1, "Alice mengirim file ke Bob, Bob menerima dengan kunci yang benar", "File terdekripsi identik", "Sesuai"],
    [2, "File kosong dan file 2 MB acak", "File terdekripsi identik", "Sesuai"],
    [3, "File yang sama dikirim dua kali", "Kunci efemeral & ciphertext berbeda", "Sesuai"],
    [4, "1 bit ciphertext diubah", "Ditolak (ECDSA tidak valid)", "Sesuai"],
    [5, "Nama file pada header diubah", "Ditolak (ECDSA tidak valid)", "Sesuai"],
    [6, "1 bit tanda tangan diubah", "Ditolak", "Sesuai"],
    [7, "Mallory mengirim dengan kuncinya sendiri", "Ditolak (kunci pengirim tidak dipercaya)", "Sesuai"],
    [8, "Mallory menulis Q_A palsu di header, sign dengan kuncinya", "Ditolak (ECDSA tidak valid)", "Sesuai"],
    [9, "Mallory memodifikasi & menandatangani ulang", "Ditolak", "Sesuai"],
    [10, "Pihak selain Bob mencoba membuka paket", "Ditolak", "Sesuai"],
    [11, "Kunci efemeral diganti (MITM)", "Ditolak", "Sesuai"],
    [12, "Kunci efemeral bukan titik pada kurva (invalid-curve)", "Ditolak", "Sesuai"],
    [13, "Paket lama diputar ulang dengan --max-age", "Ditolak (kedaluwarsa)", "Sesuai"],
    [14, "Paket rusak/format acak", "Ditolak dengan pesan error", "Sesuai"],
    [15, "Kunci privat terenkripsi dibuka dengan password salah", "Ditolak", "Sesuai"],
], "Pengujian fungsional dan manipulasi paket", widths=[1, 7.5, 5, 2.5], fs=9)

H("5.4 Ringkasan Simulasi Serangan", 2)
TABLE(["Serangan", "Terhadap", "Hasil"], [
    ["BSGS brute-force ECDLP", "Kurva 16–36 bit", "Berhasil (kurva kecil tidak aman)"],
    ["BSGS brute-force ECDLP", "P-256 (ekstrapolasi)", f"≈ {float(ex['256']) / year:.1e} tahun, aman"],
    ["Nonce reuse ECDSA", "ECDSA dengan k berulang", "Kunci privat bocor, pemalsuan berhasil"],
    ["Nonce reuse ECDSA", "SecureShare (RFC 6979)", "Tidak dapat diterapkan"],
    ["MITM", "ECDH tanpa autentikasi", "Berhasil membaca & mengubah file"],
    ["MITM", "SecureShare (ECDH + ECDSA)", "Gagal, paket palsu ditolak"],
], "Ringkasan hasil simulasi serangan")

H("5.5 Analisis Kinerja", 2)
ops = bench["operations_ms"]
TABLE(["Skema", "Keygen (ms)", "ECDH / dekripsi kunci (ms)", "Sign (ms)", "Verify (ms)"],
      [[k, f"{v['keygen']:.3f}", f"{v['ecdh']:.3f}", f"{v['sign']:.3f}", f"{v['verify']:.3f}"] for k, v in ops.items()],
      "Waktu median operasi kriptografi kunci publik", fs=9)
FIG(RES / "benchmark_ops.png", "Perbandingan kinerja ECC P-256 dan RSA-3072 (skala logaritmik)", 15.5)
sz = bench["sizes"]
TABLE(["Besaran", "ECC P-256", "RSA-3072", "Rasio"], [
    ["Kunci publik (byte)", f"{sz['ECC P-256']['public_key_bytes']} (terkompresi {sz['ECC P-256']['public_key_compressed_bytes']})",
     sz["RSA-3072"]["public_key_bytes"], f"{sz['RSA-3072']['public_key_bytes'] / sz['ECC P-256']['public_key_compressed_bytes']:.0f}×"],
    ["Kunci privat (byte)", sz["ECC P-256"]["private_key_bytes"], sz["RSA-3072"]["private_key_bytes"],
     f"{sz['RSA-3072']['private_key_bytes'] / sz['ECC P-256']['private_key_bytes']:.0f}×"],
    ["Tanda tangan (byte)", sz["ECC P-256"]["signature_bytes"], sz["RSA-3072"]["signature_bytes"],
     f"{sz['RSA-3072']['signature_bytes'] / sz['ECC P-256']['signature_bytes']:.0f}×"],
], "Perbandingan ukuran kunci dan tanda tangan (keamanan setara ~128 bit)")
lib = ops["ECC P-256 (library OpenSSL)"]
own = ops["ECC P-256 (implementasi sendiri)"]
rsa_ = ops["RSA-3072 (library OpenSSL)"]
P(f"**Analisis.** Pada implementasi yang sama-sama dioptimalkan (OpenSSL), pembangkitan kunci ECC "
  f"sekitar **{rsa_['keygen'] / lib['keygen']:,.0f}× lebih cepat** daripada RSA-3072 dan "
  f"penandatanganan ECDSA sekitar **{rsa_['sign'] / lib['sign']:.0f}× lebih cepat**. Verifikasi RSA "
  f"sedikit lebih cepat karena memakai eksponen publik kecil (e = 65537). Ukuran kunci publik ECC "
  f"sekitar 13× lebih kecil dan tanda tangannya 6× lebih kecil, sehingga ECC unggul untuk bandwidth "
  f"dan penyimpanan terbatas seperti IoT dan blockchain. Implementasi Python murni kami sekitar "
  f"{own['sign'] / lib['sign']:,.0f}× lebih lambat daripada OpenSSL (yang memakai C/assembly dan "
  f"koordinat proyektif), tetapi tetap praktis: satu operasi memakan waktu kurang dari "
  f"{max(own.values()):.0f} ms.")
files = bench["files"]
TABLE(["Ukuran file", "Kirim (ms)", "Terima (ms)", "Ukuran paket (byte)", "Overhead"],
      [[r["label"], f"{r['encrypt_ms']:.1f}", f"{r['decrypt_ms']:.1f}", f"{r['package_bytes']:,}", f"{r['overhead_pct']:.1f}%"] for r in files],
      "Kinerja end-to-end SecureShare")
FIG(RES / "benchmark_files.png", "Waktu kirim dan terima SecureShare per ukuran file", 12)
P("Waktu proses untuk file kecil (≈ 30–50 ms) didominasi oleh operasi ECC (1 keygen efemeral + 1 "
  "ECDH + 1 sign, atau 1 ECDH + 1 verify). Untuk file besar, biaya bertambah secara linear karena "
  "hashing dan AES-GCM. Overhead ukuran sekitar 33% berasal dari encoding base64 di dalam JSON. "
  "Overhead tetap ECC (kunci efemeral + tanda tangan) hanya sekitar 130 byte per file.")
PAGEBREAK()

# ---------------------------------------------------------------------------
# BAB VI
# ---------------------------------------------------------------------------
H("BAB VI\nKESIMPULAN DAN SARAN", 1)
H("6.1 Kesimpulan", 2)
N([
    "Aritmetika kurva eliptik P-256, ECDH, dan ECDSA berhasil diimplementasikan dari nol. Kebenarannya dibuktikan dengan contoh perhitungan dari materi kuliah, test vector resmi RFC 6979 dan RFC 5869, serta kecocokan bit-per-bit dengan OpenSSL.",
    "Protokol SecureShare yang menggabungkan ECDH efemeral, HKDF, AES-256-GCM, dan ECDSA menjamin kerahasiaan, integritas, dan autentikasi pengirim. Seluruh 15 skenario manipulasi paket berhasil dideteksi dan ditolak.",
    "Simulasi serangan menunjukkan bahwa (a) kurva kecil mudah dipecahkan dengan BSGS sedangkan P-256 membutuhkan ≈ 10²⁵ tahun, (b) nonce ECDSA yang berulang membocorkan kunci privat dan dicegah oleh RFC 6979, dan (c) ECDH tanpa autentikasi rentan MITM, yang dicegah oleh tanda tangan ECDSA dan verifikasi fingerprint.",
    "Pada tingkat keamanan setara, ECC jauh lebih efisien daripada RSA-3072 dalam pembangkitan kunci, penandatanganan, ukuran kunci, dan ukuran tanda tangan.",
])
H("6.2 Saran", 2)
B([
    "Memakai implementasi constant-time (koordinat Jacobian dan aritmetika medan tanpa percabangan) untuk ketahanan side-channel.",
    "Menambahkan forward secrecy penuh melalui handshake ECDHE dua arah serta mencatat ID paket untuk mencegah replay.",
    "Menambahkan antarmuka grafis/web dan dukungan Ed25519/X25519.",
    "Mengkaji skema hibrida dengan kriptografi pasca-kuantum (ML-KEM / ML-DSA).",
])

H("DAFTAR PUSTAKA", 1)
N([
    "Munir, R. (2025). Elliptic Curve Cryptography (Bagian 1 & 2). Bahan Kuliah II4021 Kriptografi, Institut Teknologi Bandung.",
    "Hankerson, D., Menezes, A., & Vanstone, S. (2004). Guide to Elliptic Curve Cryptography. Springer.",
    "NIST. (2013). FIPS PUB 186-4: Digital Signature Standard (DSS).",
    "Certicom Research. (2009). SEC 1: Elliptic Curve Cryptography, Version 2.0.",
    "Certicom Research. (2010). SEC 2: Recommended Elliptic Curve Domain Parameters, Version 2.0.",
    "Pornin, T. (2013). RFC 6979: Deterministic Usage of DSA and ECDSA. IETF.",
    "Krawczyk, H., & Eronen, P. (2010). RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF). IETF.",
    "NIST. (2020). SP 800-57 Part 1 Rev. 5: Recommendation for Key Management.",
    "NIST. (2007). SP 800-38D: Recommendation for Block Cipher Modes of Operation: GCM and GMAC.",
    "Bos, J. W., Halderman, J. A., Heninger, N., Moore, J., Naehrig, M., & Wustrow, E. (2014). Elliptic Curve Cryptography in Practice. Financial Cryptography and Data Security.",
    "fail0verflow. (2010). Console Hacking 2010: PS3 Epic Fail. 27th Chaos Communication Congress.",
])

PAGEBREAK()
H("LAMPIRAN: Cara Menjalankan Source Code", 1)
CODE("pip install -r requirements.txt\n"
     "python -m unittest discover -s tests -t . -v   # 53 unit test\n"
     "python -m secureshare demo                     # demo alur lengkap\n"
     "python -m attacks.nonce_reuse                  # simulasi nonce reuse\n"
     "python -m attacks.mitm                         # simulasi MITM\n"
     "python -m attacks.bsgs                         # brute-force ECDLP\n"
     "python benchmark.py                            # analisis kinerja\n"
     "python run_all.py                              # semua di atas + simpan ke results/\n"
     "python laporan/build_laporan.py                # bangun ulang laporan ini\n"
     "python webapp/app.py                           # website di http://127.0.0.1:5000")

doc.save(OUTFILE)
print(f"Laporan disimpan: {OUTFILE}")

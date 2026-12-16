"""
Membangun Laporan Final Project (LAPORAN_FP_ECC_SecureShare.docx) dari hasil
pengujian di folder results/. Jalankan setelah `python run_all.py`:

    python laporan/build_laporan.py

Daftar isi, daftar gambar, dan daftar tabel berupa field Word. Buka dokumen di
Word lalu tekan Ctrl+A kemudian F9 untuk memperbaruinya (atau ekspor ke PDF).
"""

from __future__ import annotations

import copy
import json
import re
import sys
from collections import OrderedDict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Arc, Circle, FancyArrowPatch, FancyBboxPatch, Rectangle
from PIL import Image
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Emu, Pt, RGBColor, Twips

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
RES = ROOT / "results"
IMG = ROOT / "docs" / "assets" / "img"
OUTDIR = Path(__file__).resolve().parent
OUTFILE = OUTDIR / "LAPORAN_FP_ECC_SecureShare.docx"

bench = json.loads((RES / "benchmark.json").read_text())
bsgs = json.loads((RES / "bsgs.json").read_text())
nonce = json.loads((RES / "nonce_reuse.json").read_text())
mitm = json.loads((RES / "mitm.json").read_text())
unit_txt = (RES / "unit_tests.txt").read_text(encoding="utf-8")

FONT = "Times New Roman"
MONO = "Courier New"
TEXT_W = 14.0  # lebar area teks (cm): 21 - 4 - 3
MEMBERS = [("Muhammad Fatihul Qolbi Ash Shiddiqi", "5027241023"),
           ("Zein Muhammad Hasan", "5027241035"),
           ("Raya Ahmad Syarif", "5027241041")]
REPO = "https://github.com/Fatihulqolbi/FP-Kriptografi"
PAGES = "https://fatihulqolbi.github.io/FP-Kriptografi/"
GITHUB_PNG = Path(__file__).resolve().parent / "fig_github.png"

LIME = "#c4f82a"
plt.rcParams.update({"font.family": "serif", "font.serif": [FONT], "mathtext.fontset": "stix"})

YEAR = 365.25 * 24 * 3600
EX256_YEARS = float(bsgs["extrapolated_seconds"]["256"]) / YEAR
BSGS_LAST = bsgs["experiments"][-1]


def sci(x: float) -> str:
    """4.74e+25 menjadi '4,7 × 10²⁵' (format Indonesia)."""
    m, e = f"{x:.1e}".split("e")
    sup = str.maketrans("-0123456789", "⁻⁰¹²³⁴⁵⁶⁷⁸⁹")
    return f"{m.replace('.', ',')} × 10{str(int(e)).translate(sup)}"


def idn(x: float, nd: int = 2) -> str:
    return f"{x:,.{nd}f}".replace(",", "_").replace(".", ",").replace("_", ".")


# ---------------------------------------------------------------------------
# Gambar
# ---------------------------------------------------------------------------
def draw_cover(path: Path) -> None:
    W, H = 21.0, 29.7
    fig = plt.figure(figsize=(W / 2.54, H / 2.54), dpi=220)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.set_aspect("equal")
    ax.axis("off")

    # latar gelap dengan dua cahaya hijau
    ny, nx = 600, 425
    yy, xx = np.mgrid[0:H:complex(ny), 0:W:complex(nx)]
    base = np.array([7, 9, 8]) / 255
    img = np.ones((ny, nx, 3)) * base
    for (cx, cy, r, a, col) in [(18.0, 27.0, 11.0, 0.30, (156, 224, 27)),
                                 (15.5, 11.5, 9.0, 0.16, (110, 190, 20)),
                                 (1.0, 4.0, 9.0, 0.10, (90, 160, 20))]:
        g = np.exp(-(((xx - cx) ** 2 + (yy - cy) ** 2) / (r ** 2)))[..., None] * a
        img = img * (1 - g) + np.array(col) / 255 * g
    ax.imshow(img, extent=(0, W, 0, H), origin="lower", zorder=0)

    for v in np.arange(0, W, 1.2):
        ax.plot([v, v], [0, H], color="white", alpha=0.035, lw=0.6, zorder=1)
    for v in np.arange(0, H, 1.2):
        ax.plot([0, W], [v, v], color="white", alpha=0.035, lw=0.6, zorder=1)

    # aksen tepi kiri
    ax.add_patch(Rectangle((0, 0), 0.55, H, color=LIME, zorder=2))
    ax.add_patch(Rectangle((0.8, 0), 0.06, H, color=LIME, alpha=0.45, zorder=2))

    # kurva y^2 = x^3 - x + 1 beserta P + Q = R
    sx = lambda x: 11.9 + (x + 1.3247) * 2.75  # noqa: E731
    sy = lambda y: 8.2 + y * 2.05  # noqa: E731
    xs = np.linspace(-1.3247, 2.07, 900)
    ys = np.sqrt(np.maximum(0, xs ** 3 - xs + 1))
    cx = np.concatenate([xs[::-1], xs])
    cy = np.concatenate([-ys[::-1], ys])
    for lw, al in [(22, 0.035), (14, 0.06), (8, 0.12), (4.5, 0.25)]:
        ax.plot(sx(cx), sy(cy), color=LIME, lw=lw, alpha=al, solid_capstyle="round", zorder=3)
    ax.plot(sx(cx), sy(cy), color=LIME, lw=2.2, zorder=4)
    ax.plot([sx(-1.62), sx(1.85)], [sy(1), sy(1)], color="#ffa53d", lw=1.3, ls=(0, (5, 4)), zorder=4)
    ax.plot([sx(1), sx(1)], [sy(1), sy(-1)], color="#3de0d0", lw=1.3, ls=(0, (3, 3)), zorder=4)
    for (px, py, col, lab, dx, dy) in [(-1, 1, LIME, "P", -0.75, 0.45), (0, 1, LIME, "Q", 0.25, 0.45),
                                       (1, 1, "#ffa53d", "−R", 0.35, 0.45),
                                       (1, -1, "#3de0d0", "R = P + Q", 0.45, -0.75)]:
        ax.add_patch(Circle((sx(px), sy(py)), 0.55, color=col, alpha=0.18, zorder=5))
        ax.add_patch(Circle((sx(px), sy(py)), 0.22, color=col, zorder=6))
        ax.text(sx(px) + dx, sy(py) + dy, lab, color=col, fontsize=15, style="italic", weight="bold", zorder=6)
    ax.text(sx(-1.3247) - 0.6, sy(0) - 0.15, "y² = x³ − x + 1", color="#9aa596", fontsize=12, style="italic",
            ha="right", zorder=6)

    # lencana berputar: teks melingkar dan ikon gembok
    bx, by, br = 17.6, 25.2, 2.15
    ax.add_patch(Circle((bx, by), br + 0.55, facecolor=(0.05, 0.07, 0.04, 0.85), edgecolor=(1, 1, 1, 0.12), lw=1, zorder=5))
    ax.add_patch(Circle((bx, by), 0.95, facecolor="none", edgecolor=LIME, lw=1.2, alpha=0.6, zorder=6))
    ring = "ELLIPTIC CURVE CRYPTOGRAPHY   NIST P-256   ECDH   ECDSA   "
    for i, ch in enumerate(ring):
        ang = np.pi / 2 - 2 * np.pi * i / len(ring)
        ax.text(bx + br * np.cos(ang), by + br * np.sin(ang), ch, color="#d6dfd0", fontsize=8.5, weight="bold",
                ha="center", va="center", rotation=np.degrees(ang) - 90, zorder=7)
    ax.add_patch(Arc((bx, by + 0.12), 0.75, 0.85, theta1=0, theta2=180, color=LIME, lw=2.6, zorder=7))
    ax.add_patch(FancyBboxPatch((bx - 0.5, by - 0.55), 1.0, 0.68, boxstyle="round,pad=0.02,rounding_size=0.12",
                                color=LIME, zorder=7))
    ax.add_patch(Circle((bx, by - 0.2), 0.1, color="#0b1004", zorder=8))

    # tekstur parameter P-256 (heksadesimal)
    from secureshare.ecc import P256
    hexes = [f"{v:064X}" for v in (P256.p, P256.b, P256.gx, P256.gy, P256.n)]
    lines = [h[i:i + 32] for h in hexes for i in (0, 32)]
    for i, ln in enumerate(lines):
        ax.text(20.3, 15.9 - i * 0.42, ln, color=LIME, alpha=0.22, fontsize=6.2, family="monospace", ha="right", zorder=3)
    ax.text(20.3, 16.45, "NIST P-256 DOMAIN PARAMETERS", color=LIME, alpha=0.45, fontsize=6.5,
            family="monospace", ha="right", weight="bold", zorder=3)
    fig.savefig(path, dpi=220)
    plt.close(fig)


def draw_github_logo(svg: Path, path: Path, color: str = "#FFFFFF") -> None:
    """Gambar ulang logo GitHub (Octicons mark-github) dari path SVG menjadi PNG transparan."""
    from matplotlib.path import Path as MPath
    from matplotlib.patches import PathPatch

    d = re.search(r'\sd="([^"]+)"', svg.read_text(encoding="utf-8")).group(1)
    tokens = re.findall(r"[A-Za-z]|-?\d*\.?\d+(?:e-?\d+)?", d)
    verts, codes, i, cmd, start = [], [], 0, None, (0.0, 0.0)

    def num():
        nonlocal i
        i += 1
        return float(tokens[i - 1])

    while i < len(tokens):
        if tokens[i].isalpha():
            cmd = tokens[i]
            i += 1
        if cmd == "M":
            start = (num(), num())
            verts.append(start)
            codes.append(MPath.MOVETO)
            cmd = "L"
        elif cmd == "L":
            verts.append((num(), num()))
            codes.append(MPath.LINETO)
        elif cmd == "C":
            verts += [(num(), num()), (num(), num()), (num(), num())]
            codes += [MPath.CURVE4] * 3
        elif cmd in "Zz":
            verts.append(start)
            codes.append(MPath.CLOSEPOLY)
            cmd = None
        else:
            raise ValueError(f"perintah path SVG tidak didukung: {cmd}")

    fig = plt.figure(figsize=(2, 2), dpi=300)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 16)
    ax.set_ylim(16, 0)
    ax.axis("off")
    ax.add_patch(PathPatch(MPath(verts, codes), fc=color, ec="none"))
    fig.savefig(path, transparent=True)
    plt.close(fig)


def add_hyperlink(paragraph, url):
    """Bungkus paragraf kosong dengan hyperlink; kembalikan elemen w:hyperlink untuk diisi run."""
    rid = paragraph.part.relate_to(url, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
                                   is_external=True)
    h = OxmlElement("w:hyperlink")
    h.set(qn("r:id"), rid)
    paragraph._p.append(h)
    return h


def draw_architecture(path: Path) -> None:
    fig, ax = plt.subplots(figsize=(10, 6.4))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 10)
    ax.axis("off")
    dark, edge, light = "#1f3a12", "#6b8e23", "#f5f9ee"

    def box(x, y, w, h, text, fc, ec=edge, fs=10, color="black", weight="normal"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04,rounding_size=0.14", fc=fc, ec=ec, lw=1.1))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=color, weight=weight)

    def arrow(x1, y1, x2, y2, color="#333333", ls="-"):
        ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=13, color=color, lw=1.3, linestyle=ls))

    box(0.2, 9.0, 3.7, 0.85, "PENGIRIM (Alice)\n" r"kunci identitas $d_A$, $Q_A$", dark, dark, 10.5, "white", "bold")
    box(6.1, 9.0, 3.7, 0.85, "PENERIMA (Bob)\n" r"kunci identitas $d_B$, $Q_B$", dark, dark, 10.5, "white", "bold")
    steps_a = [r"1. $e$ acak, $E = eG$",
               r"2. ECDH: $Z = e \times Q_B$",
               r"3. $K$ = HKDF-SHA256($x(Z)$, salt, info)",
               r"4. $C$ = AES-256-GCM($K$, file, AAD = header)",
               r"5. $(r, s)$ = ECDSA($d_A$, header $\|$ $C$)"]
    steps_b = [r"1. cek $Q_A$ pada paket dipercaya",
               r"2. cek $Q_B$ pada paket milik sendiri",
               r"3. verifikasi ECDSA dengan $Q_A$",
               r"4. validasi $E$, $Z = d_B \times E$, $K$ = HKDF",
               r"5. file = dekripsi AES-GCM($K$, $C$)"]
    for i, (sa, sb) in enumerate(zip(steps_a, steps_b)):
        y = 7.85 - i * 1.15
        box(0.2, y, 3.7, 0.82, sa, light, fs=9.5)
        box(6.1, y, 3.7, 0.82, sb, light, fs=9.5)
        if i < 4:
            arrow(2.05, y, 2.05, y - 0.31)
            arrow(7.95, y, 7.95, y - 0.31)
    box(4.15, 4.55, 1.7, 2.35, "PAKET .ss\n(JSON)\n\nheader\n" r"($E$, salt, nonce," "\n" r"$Q_A$, $Q_B$)" "\nciphertext\n" r"tanda tangan $(r,s)$",
        "#eef8cc", "#9acd32", 8.6)
    arrow(3.9, 3.3, 4.55, 4.55, "#1f3a12")
    arrow(5.45, 4.55, 6.1, 8.27, "#1f3a12")
    box(3.35, 0.2, 3.3, 1.0, "Eve dan Mallory\n(jaringan tidak aman)", "#fde2df", "#c0392b", 9.5)
    arrow(5.0, 1.2, 5.0, 4.55, "#c0392b", "--")
    ax.text(5.12, 2.35, "paket palsu ditolak:\ntanda tangan tidak sah", fontsize=8.5, color="#c0392b")
    box(0.2, 0.2, 2.9, 1.0, "Ditulis sendiri:\necc.py, ecdh.py, ecdsa.py", "#e8f2d8", fs=9)
    box(6.9, 0.2, 2.9, 1.0, "Library simetris:\nAES-GCM (cryptography)", "#efefef", "#999999", 9)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def draw_bench_ops(path: Path) -> None:
    ops = bench["operations_ms"]
    names = list(ops)
    keys = ["keygen", "ecdh", "sign", "verify"]
    labels = ["Pembangkitan kunci", "ECDH / dekripsi kunci", "Tanda tangan", "Verifikasi"]
    colors = ["#9acd32", "#1f3a12", "#c0504d"]
    x = np.arange(len(keys))
    fig, ax = plt.subplots(figsize=(9, 4.6))
    for i, n in enumerate(names):
        vals = [ops[n][k] for k in keys]
        bars = ax.bar(x + (i - 1) * 0.27, vals, 0.27, label=n, color=colors[i])
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v * 1.15, idn(v, 3 if v < 1 else 1), ha="center", fontsize=8)
    ax.set_yscale("log")
    ax.set_xticks(x, labels, fontsize=10.5)
    ax.set_ylabel("Waktu median (ms, skala logaritmik)", fontsize=10.5)
    ax.set_ylim(0.005, 1500)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(fontsize=9.5, frameon=False, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.13))
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


def draw_bench_files(path: Path) -> None:
    files = bench["files"]
    labels = [f["label"] for f in files]
    x = np.arange(len(files))
    fig, ax = plt.subplots(figsize=(8, 4.2))
    for off, key, lab, col in [(-0.19, "encrypt_ms", "Kirim (enkripsi + tanda tangan)", "#9acd32"),
                               (0.19, "decrypt_ms", "Terima (verifikasi + dekripsi)", "#1f3a12")]:
        vals = [f[key] for f in files]
        bars = ax.bar(x + off, vals, 0.38, label=lab, color=col)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v + 1.5, idn(v, 1), ha="center", fontsize=9)
    ax.set_xticks(x, labels, fontsize=10.5)
    ax.set_xlabel("Ukuran file", fontsize=10.5)
    ax.set_ylabel("Waktu (ms)", fontsize=10.5)
    ax.grid(axis="y", alpha=0.3)
    ax.legend(fontsize=9.5, frameon=False)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Utilitas XML
# ---------------------------------------------------------------------------
ORDER = {
    "pPr": ["pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr", "widowControl", "numPr",
            "suppressLineNumbers", "pBdr", "shd", "tabs", "suppressAutoHyphens", "kinsoku", "wordWrap",
            "overflowPunct", "topLinePunct", "autoSpaceDE", "autoSpaceDN", "bidi", "adjustRightInd",
            "snapToGrid", "spacing", "ind", "contextualSpacing", "mirrorIndents", "suppressOverlap", "jc",
            "textDirection", "textAlignment", "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr",
            "sectPr", "pPrChange"],
    "rPr": ["rStyle", "rFonts", "b", "bCs", "i", "iCs", "caps", "smallCaps", "strike", "dstrike", "outline",
            "shadow", "emboss", "imprint", "noProof", "snapToGrid", "vanish", "webHidden", "color", "spacing",
            "w", "kern", "position", "sz", "szCs", "highlight", "u", "effect", "bdr", "shd", "fitText",
            "vertAlign", "rtl", "cs", "em", "lang", "eastAsianLayout", "specVanish", "oMath"],
    "tcPr": ["cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd", "noWrap", "tcMar",
             "textDirection", "tcFitText", "vAlign", "hideMark"],
    "tblPr": ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize", "tblStyleColBandSize",
              "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders", "shd", "tblLayout", "tblCellMar", "tblLook"],
}


def ins(parent, el):
    """Sisipkan el ke parent sesuai urutan elemen pada skema WordprocessingML."""
    order = ORDER[parent.tag.split("}")[1]]
    name = el.tag.split("}")[1]
    later = set(order[order.index(name) + 1:])
    for child in parent:
        if child.tag.split("}")[1] in later:
            child.addprevious(el)
            return el
    parent.append(el)
    return el


def set_fonts(rpr_owner, name=FONT):
    """Paksa font pada rPr (hapus font tema bawaan template)."""
    rpr = rpr_owner.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr.insert(0, rf)
    for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
        if rf.get(qn(a)) is not None:
            del rf.attrib[qn(a)]
    for a in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        rf.set(qn(a), name)


def border(p, side="bottom", sz=6, color="3F6212", space=1):
    ppr = p._p.get_or_add_pPr()
    pbdr = ppr.find(qn("w:pBdr"))
    if pbdr is None:
        pbdr = ins(ppr, OxmlElement("w:pBdr"))
    el = OxmlElement(f"w:{side}")
    el.set(qn("w:val"), "single")
    el.set(qn("w:sz"), str(sz))
    el.set(qn("w:space"), str(space))
    el.set(qn("w:color"), color)
    pbdr.append(el)


def add_field(paragraph, instr, placeholder=""):
    r = paragraph.add_run()
    for kind, val in (("begin", None), ("instr", instr), ("separate", None), ("text", placeholder), ("end", None)):
        if kind == "instr":
            el = OxmlElement("w:instrText")
            el.set(qn("xml:space"), "preserve")
            el.text = val
        elif kind == "text":
            if not val:
                continue
            el = OxmlElement("w:t")
            el.set(qn("xml:space"), "preserve")
            el.text = val
        else:
            el = OxmlElement("w:fldChar")
            el.set(qn("w:fldCharType"), kind)
        r._r.append(el)
    return r


def shade_cell(cell, fill):
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:color"), "auto")
    sh.set(qn("w:fill"), fill)
    ins(cell._tc.get_or_add_tcPr(), sh)


def cell_borders(cell, **sides):
    tcpr = cell._tc.get_or_add_tcPr()
    b = OxmlElement("w:tcBorders")
    for side in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{side}")
        spec = sides.get(side)
        if spec:
            el.set(qn("w:val"), "single")
            el.set(qn("w:sz"), str(spec[0]))
            el.set(qn("w:color"), spec[1])
        else:
            el.set(qn("w:val"), "nil")
        b.append(el)
    ins(tcpr, b)


def cell_margins(table, top=60, bottom=60, left=100, right=100):
    tblpr = table._tbl.tblPr
    m = OxmlElement("w:tblCellMar")
    for side, v in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), str(v))
        el.set(qn("w:type"), "dxa")
        m.append(el)
    ins(tblpr, m)


def page_number_format(section, fmt, start=1):
    sp = section._sectPr
    for old in sp.findall(qn("w:pgNumType")):
        sp.remove(old)
    el = OxmlElement("w:pgNumType")
    el.set(qn("w:fmt"), fmt)
    el.set(qn("w:start"), str(start))
    cols = sp.find(qn("w:cols"))
    if cols is not None:
        cols.addprevious(el)
    else:
        sp.append(el)


def anchor_full_page(run, image_path, w_cm, h_cm, y_cm=0.0):
    """Ubah gambar inline menjadi gambar di belakang teks, diletakkan relatif terhadap tepi halaman."""
    run.add_picture(str(image_path), width=Cm(w_cm), height=Cm(h_cm))
    inline = run._r.find(".//" + qn("wp:inline"))
    cx, cy = Cm(w_cm), Cm(h_cm)
    anchor = parse_xml(
        f'<wp:anchor {nsdecls("wp", "a", "pic", "r")} distT="0" distB="0" distL="0" distR="0" simplePos="0" '
        f'relativeHeight="0" behindDoc="1" locked="1" layoutInCell="1" allowOverlap="1">'
        f'<wp:simplePos x="0" y="0"/>'
        f'<wp:positionH relativeFrom="page"><wp:posOffset>0</wp:posOffset></wp:positionH>'
        f'<wp:positionV relativeFrom="page"><wp:posOffset>{int(Cm(y_cm))}</wp:posOffset></wp:positionV>'
        f'<wp:extent cx="{int(cx)}" cy="{int(cy)}"/><wp:effectExtent l="0" t="0" r="0" b="0"/>'
        f'<wp:wrapNone/></wp:anchor>'
    )
    anchor.append(copy.deepcopy(inline.find(qn("wp:docPr"))))
    anchor.append(OxmlElement("wp:cNvGraphicFramePr"))
    anchor.append(copy.deepcopy(inline.find(qn("a:graphic"))))
    inline.getparent().replace(inline, anchor)


# ---------------------------------------------------------------------------
# Gaya dokumen
# ---------------------------------------------------------------------------
def setup_styles(doc):
    st = doc.styles
    normal = st["Normal"]
    normal.font.name = FONT
    normal.font.size = Pt(12)
    set_fonts(normal.element)
    pf = normal.paragraph_format
    pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    pf.line_spacing = 1.5
    pf.space_before = Pt(0)
    pf.space_after = Pt(6)
    pf.first_line_indent = Cm(1.25)

    for lvl, size, before, after in ((1, 14, 0, 18), (2, 12, 12, 6), (3, 12, 10, 4)):
        h = st[f"Heading {lvl}"]
        h.font.name = FONT
        set_fonts(h.element)
        h.font.size = Pt(size)
        h.font.bold = True
        h.font.italic = False
        h.font.color.rgb = RGBColor(0, 0, 0)
        hp = h.paragraph_format
        hp.space_before = Pt(before)
        hp.space_after = Pt(after)
        hp.line_spacing = 1.5
        hp.first_line_indent = Cm(0)
        hp.keep_with_next = True
        hp.alignment = WD_ALIGN_PARAGRAPH.LEFT
        if lvl == 1:
            hp.page_break_before = True

    for name in ("Keterangan Gambar", "Keterangan Tabel"):
        s = st.add_style(name, 1)
        s.base_style = normal
        s.font.size = Pt(11)
        p = s.paragraph_format
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.first_line_indent = Cm(0)
        p.line_spacing = 1.15
        p.space_before = Pt(4) if name == "Keterangan Gambar" else Pt(8)
        p.space_after = Pt(12) if name == "Keterangan Gambar" else Pt(4)
        if name == "Keterangan Tabel":
            p.keep_with_next = True

    for name, indent, bold in (("toc 1", 0, True), ("toc 2", 0.6, False), ("toc 3", 1.4, False), ("table of figures", 0, False)):
        s = st.add_style(name, 1)
        # styleId harus sama dengan gaya bawaan Word agar dipakai saat daftar isi diperbarui
        s.element.set(qn("w:styleId"), {"toc 1": "TOC1", "toc 2": "TOC2", "toc 3": "TOC3",
                                         "table of figures": "TableofFigures"}[name])
        s.element.attrib.pop(qn("w:customStyle"), None)
        s.base_style = normal
        s.font.bold = bold
        p = s.paragraph_format
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        if name == "table of figures":
            # baris lanjutan menggantung di bawah teks keterangan, bukan di bawah "Gambar 2.1"
            p.left_indent = Cm(2.1)
            p.first_line_indent = Cm(-2.1)
        else:
            p.first_line_indent = Cm(0)
            p.left_indent = Cm(indent)
        p.right_indent = Cm(1.0)
        p.line_spacing = 1.15
        p.space_after = Pt(6) if name == "toc 1" else Pt(3)
        p.space_before = Pt(6) if name == "toc 1" else Pt(0)
        p.tab_stops.add_tab_stop(Cm(TEXT_W), WD_TAB_ALIGNMENT.RIGHT, WD_TAB_LEADER.DOTS)
    for name in ("Header", "Footer"):
        s = st[name]
        s.font.name = FONT
        set_fonts(s.element)
        s.font.size = Pt(10)
        s.paragraph_format.first_line_indent = Cm(0)
        s.paragraph_format.line_spacing = 1.0
        s.paragraph_format.space_after = Pt(0)
        s.paragraph_format.tab_stops.clear_all()
        s.paragraph_format.tab_stops.add_tab_stop(Cm(TEXT_W), WD_TAB_ALIGNMENT.RIGHT)


def page_setup(sec, top=3, bottom=3, left=4, right=3):
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
    sec.top_margin, sec.bottom_margin = Cm(top), Cm(bottom)
    sec.left_margin, sec.right_margin = Cm(left), Cm(right)
    sec.header_distance = sec.footer_distance = Cm(1.25)


def header_footer(sec, fmt):
    sec.header.is_linked_to_previous = False
    sec.footer.is_linked_to_previous = False
    # tanpa header; footer hanya nomor halaman di tengah
    sec.header.paragraphs[0].text = ""
    fp = sec.footer.paragraphs[0]
    fp.text = ""
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_field(fp, " PAGE ", "1")
    page_number_format(sec, fmt)


# ---------------------------------------------------------------------------
# Elemen isi
# ---------------------------------------------------------------------------
S = {"doc": None, "chap": 0, "fig": 0, "tab": 0}
REFS: dict[str, str] = {}


def ref(key):
    return REFS.get(key, "0.0")


def _rich(p, text, size=None):
    """**tebal**, ~miring~, dan `kode` (ditulis miring) dalam satu paragraf."""
    for part in re.split(r"(\*\*[^*]+\*\*|`[^`]+`|~[^~]+~)", text):
        if not part:
            continue
        if part.startswith("**"):
            r = p.add_run(part[2:-2])
            r.bold = True
        elif part[0] in "`~":
            r = p.add_run(part[1:-1])
            r.italic = True
        else:
            r = p.add_run(part)
        if size:
            r.font.size = Pt(size)


def H(text, level=1, center=False, numbered=True):
    doc = S["doc"]
    if level == 1 and numbered:
        S["chap"] += 1
        S["fig"] = S["tab"] = 0
    h = doc.add_heading(text, level)
    if center:
        h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    return h


def P(text="", indent=True, align=None, size=None, space_after=None):
    p = S["doc"].add_paragraph()
    if not indent:
        p.paragraph_format.first_line_indent = Cm(0)
    if align is not None:
        p.alignment = align
    if space_after is not None:
        p.paragraph_format.space_after = Pt(space_after)
    _rich(p, text, size)
    return p


def L(items, kind="num", indent=0.0):
    """Daftar bernomor (1. 2. 3.) atau berhuruf (a. b. c.) dengan indentasi gantung."""
    for i, it in enumerate(items):
        label = f"{i + 1}." if kind == "num" else f"{'abcdefghij'[i]}."
        p = S["doc"].add_paragraph()
        pf = p.paragraph_format
        pf.left_indent = Cm(indent + 0.75)
        pf.first_line_indent = Cm(-0.75)
        pf.space_after = Pt(3)
        pf.tab_stops.add_tab_stop(Cm(indent + 0.75))
        p.add_run(f"{label}\t")
        if isinstance(it, tuple):
            r = p.add_run(it[0])
            r.bold = True
            _rich(p, it[1])
        else:
            _rich(p, it)


def CODE(text):
    p = S["doc"].add_paragraph()
    pf = p.paragraph_format
    pf.first_line_indent = Cm(0)
    pf.left_indent = Cm(0.3)
    pf.line_spacing = 1.0
    pf.space_before = Pt(4)
    pf.space_after = Pt(10)
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:color"), "auto")
    sh.set(qn("w:fill"), "F3F6EE")
    ins(p._p.get_or_add_pPr(), sh)
    border(p, "left", 18, "6B8E23", 6)
    r = p.add_run(text)
    r.font.name = MONO
    set_fonts(r._r, MONO)
    r.font.size = Pt(8.5)
    return p


def EQ(text):
    p = S["doc"].add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.first_line_indent = Cm(0)
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(8)
    r = p.add_run(text)
    r.italic = True


def _caption(style, seq, n, text):
    """Keterangan 'Gambar 2.1 ...' dengan field SEQ standar Word agar terbaca oleh daftar gambar/tabel."""
    c = S["doc"].add_paragraph(style=style)
    r = c.add_run(f"{seq} {S['chap']}.")
    r.bold = True
    add_field(c, f" SEQ {seq} \\* ARABIC \\s 1 ", str(n)).bold = True
    c.add_run(f" {text}")
    return c


def FIG(path, caption, width=13.5, key=None, max_h=18.5):
    w, h = Image.open(path).size
    width = min(width, max_h * w / h)
    doc = S["doc"]
    doc.add_picture(str(path), width=Cm(width))
    p = doc.paragraphs[-1]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.first_line_indent = Cm(0)
    p.paragraph_format.keep_with_next = True
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(0)
    S["fig"] += 1
    num = f"{S['chap']}.{S['fig']}"
    if key:
        REFS[key] = num
    _caption("Keterangan Gambar", "Gambar", S["fig"], caption)


def TABLE(header, rows, caption, widths=None, fs=10.5, key=None, center_cols=()):
    doc = S["doc"]
    S["tab"] += 1
    num = f"{S['chap']}.{S['tab']}"
    if key:
        REFS[key] = num
    _caption("Keterangan Tabel", "Tabel", S["tab"], caption)
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    cell_margins(t)

    def fill(cell, text, bold=False, center=False):
        cell.text = ""
        p = cell.paragraphs[0]
        pf = p.paragraph_format
        pf.first_line_indent = Cm(0)
        pf.line_spacing = 1.0
        pf.space_after = Pt(0)
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER if center else WD_ALIGN_PARAGRAPH.LEFT
        run = p.add_run(str(text))
        run.bold = bold
        run.font.size = Pt(fs)

    for i, h in enumerate(header):
        fill(t.rows[0].cells[i], h, True, True)
        shade_cell(t.rows[0].cells[i], "DCEBC5")
    trpr = t.rows[0]._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader")
    th.set(qn("w:val"), "true")
    trpr.append(th)
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            fill(cells[i], v, center=i in center_cols)
    if len(t.rows) <= 9:
        for row in t.rows[:-1]:
            for c in row.cells:
                for p in c.paragraphs:
                    p.paragraph_format.keep_with_next = True
    if widths is None:
        widths = [TEXT_W / len(header)] * len(header)
    for row in t.rows:
        for i, w in enumerate(widths):
            row.cells[i].width = Cm(w)
    gap = doc.add_paragraph()
    gap.paragraph_format.space_after = Pt(4)
    gap.paragraph_format.line_spacing = 1.0
    return t


# ---------------------------------------------------------------------------
# Sampul
# ---------------------------------------------------------------------------
def cover(doc, cover_png):
    sec = doc.sections[0]
    page_setup(sec, top=2.3, bottom=6.2, left=2.7, right=2.2)
    sec.footer_distance = Cm(1.5)

    def para(text="", size=12, color="FFFFFF", bold=False, spacing=None, before=0, after=0, italic=False):
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.first_line_indent = Cm(0)
        pf.space_before = Pt(before)
        pf.space_after = Pt(after)
        pf.line_spacing = 1.0
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        if text:
            r = p.add_run(text)
            r.font.size = Pt(size)
            r.font.color.rgb = RGBColor.from_string(color)
            r.bold = bold
            r.italic = italic
            if spacing:
                rpr = r._r.get_or_add_rPr()
                sp = OxmlElement("w:spacing")
                sp.set(qn("w:val"), str(spacing))
                ins(rpr, sp)
        return p

    para("LAPORAN FINAL PROJECT", 12, "C4F82A", True, spacing=60)
    # gambar latar diletakkan di header agar teks footer (institusi) tetap tampil di atasnya
    anchor_full_page(sec.header.paragraphs[0].add_run(), cover_png, 21.0, 29.7)
    para("MATA KULIAH KRIPTOGRAFI", 11, "D6DFD0", False, spacing=40, before=4)

    t = para(before=80)
    for txt, col in (("Secure", "FFFFFF"), ("Share", "C4F82A")):
        r = t.add_run(txt)
        r.font.size = Pt(50)
        r.bold = True
        r.font.color.rgb = RGBColor.from_string(col)
    sub = para("Sistem Transfer File Aman Berbasis\nElliptic Curve Diffie-Hellman dan Elliptic Curve\n"
               "Digital Signature Algorithm pada Kurva NIST P-256", 15, "E6EDE0", before=10, after=0)
    sub.paragraph_format.line_spacing = 1.2
    line = para(before=16)
    line.paragraph_format.right_indent = Cm(12.6)
    border(line, "bottom", 24, "C4F82A", 1)

    para("DISUSUN OLEH", 10.5, "C4F82A", True, spacing=40, before=30, after=6)
    tbl = doc.add_table(rows=0, cols=2)
    tbl.alignment = WD_TABLE_ALIGNMENT.LEFT
    tbl.autofit = False
    cell_margins(tbl, 90, 90, 160, 120)
    head = tbl.add_row().cells
    rows = [("KELOMPOK 1", "NRP", True)] + [(n, nrp, False) for n, nrp in MEMBERS]
    for k, (a, b, is_head) in enumerate(rows):
        cells = head if k == 0 else tbl.add_row().cells
        for j, (txt, w) in enumerate(((a, 8.1), (b, 3.1))):
            c = cells[j]
            c.width = Cm(w)
            cell_borders(c, left=(24, "C4F82A") if j == 0 else None,
                         bottom=(4, "2C3A26") if k < len(rows) - 1 else None)
            shade_cell(c, "131B10")
            p = c.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.first_line_indent = Cm(0)
            p.paragraph_format.line_spacing = 1.0
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(txt)
            r.font.size = Pt(10.5 if is_head else 12)
            r.bold = is_head or j == 0
            r.font.color.rgb = RGBColor.from_string("C4F82A" if is_head else ("FFFFFF" if j == 0 else "B7C0B3"))

    # logo GitHub beserta tautan repositori (dapat diklik)
    gh = para(before=16)
    link = add_hyperlink(gh, REPO)
    logo = gh.add_run()
    logo.add_picture(str(GITHUB_PNG), height=Cm(0.6))
    link.append(logo._r)
    r = gh.add_run("  " + REPO.removeprefix("https://"))
    r.font.size = Pt(12)
    r.bold = True
    r.font.color.rgb = RGBColor.from_string("FFFFFF")
    rpr = r._r.get_or_add_rPr()
    pos = OxmlElement("w:position")
    pos.set(qn("w:val"), "7")       # naikkan teks agar sejajar dengan tengah logo
    ins(rpr, pos)
    link.append(r._r)

    sec.footer.is_linked_to_previous = False
    fp = sec.footer.paragraphs[0]
    fp.paragraph_format.first_line_indent = Cm(0)
    fp.paragraph_format.left_indent = Cm(0.35)
    border(fp, "left", 24, "C4F82A", 10)
    lines = [("DEPARTEMEN TEKNOLOGI INFORMASI", 10.5, True, "FFFFFF"),
             ("FAKULTAS TEKNOLOGI ELEKTRO DAN INFORMATIKA CERDAS", 10.5, True, "FFFFFF"),
             ("INSTITUT TEKNOLOGI SEPULUH NOPEMBER", 10.5, True, "FFFFFF"),
             ("SURABAYA 2026", 10.5, True, "C4F82A")]
    for i, (txt, size, bold, col) in enumerate(lines):
        p = fp if i == 0 else sec.footer.add_paragraph()
        p.paragraph_format.first_line_indent = Cm(0)
        p.paragraph_format.left_indent = Cm(0.35)
        p.paragraph_format.line_spacing = 1.15
        if i:
            border(p, "left", 24, "C4F82A", 10)
        if i == len(lines) - 1:
            p.paragraph_format.space_before = Pt(4)
        r = p.add_run(txt)
        r.font.size = Pt(size)
        r.bold = bold
        r.font.color.rgb = RGBColor.from_string(col)
        rpr = r._r.get_or_add_rPr()
        sp = OxmlElement("w:spacing")
        sp.set(qn("w:val"), "10")
        ins(rpr, sp)


# ---------------------------------------------------------------------------
# Isi laporan
# ---------------------------------------------------------------------------
def content(doc, figs):
    S.update(doc=doc, chap=0, fig=0, tab=0)
    setup_styles(doc)
    cover(doc, figs["cover"])

    # ---------------- bagian awal (angka romawi) ----------------
    sec = doc.add_section(WD_SECTION.NEW_PAGE)
    page_setup(sec)
    header_footer(sec, "lowerRoman")

    H("ABSTRAK", 1, center=True, numbered=False)
    P("Pertukaran file melalui jaringan publik menghadapi tiga ancaman utama, yaitu penyadapan, pengubahan "
      "isi, dan pemalsuan identitas pengirim. Laporan ini menyajikan SecureShare, sistem transfer file aman "
      "yang menerapkan Elliptic Curve Cryptography (ECC) pada kurva NIST P-256. SecureShare menggabungkan "
      "Elliptic Curve Diffie-Hellman (ECDH) efemeral untuk menyepakati kunci sesi, HKDF-SHA256 untuk "
      "menurunkan kunci AES-256-GCM yang mengenkripsi isi file, serta Elliptic Curve Digital Signature "
      "Algorithm (ECDSA) dengan nonce deterministik RFC 6979 untuk menjamin integritas dan keaslian "
      "pengirim. Seluruh aritmetika kurva eliptik, ECDH, ECDSA, dan HKDF diimplementasikan sendiri dalam "
      "Python, lalu disajikan melalui antarmuka website dan baris perintah.")
    P(f"Pengujian menunjukkan seluruh 53 unit test lolos, termasuk vektor uji resmi RFC 6979 dan RFC 5869 serta "
      f"uji silang dengan OpenSSL. Delapan simulasi serangan, yaitu penyadapan, pengubahan ciphertext, "
      f"pengubahan header, penyamaran, man-in-the-middle, penggunaan ulang nonce, invalid-curve, dan replay, "
      f"berhasil ditangkal. Serangan brute force ECDLP dengan baby-step giant-step memecahkan kurva "
      f"{BSGS_LAST['bits']} bit dalam {idn(BSGS_LAST['time_s'], 1)} detik, sedangkan ekstrapolasinya untuk "
      f"P-256 mencapai sekitar {sci(EX256_YEARS)} tahun. Dibandingkan RSA-3072 pada tingkat keamanan setara, "
      f"kunci publik ECC 6,5 kali lebih kecil dan tanda tangannya 6 kali lebih kecil.")
    P("**Kata kunci:** Elliptic Curve Cryptography, ECDH, ECDSA, NIST P-256, transfer file aman", indent=False)

    p = doc.add_paragraph()
    p.paragraph_format.page_break_before = True
    p.paragraph_format.first_line_indent = Cm(0)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(18)
    r = p.add_run("DAFTAR ISI")
    r.bold = True
    r.font.size = Pt(14)
    toc = doc.add_paragraph()
    toc.paragraph_format.first_line_indent = Cm(0)
    add_field(toc, ' TOC \\o "1-3" \\h \\z \\u ', "Perbarui field (Ctrl+A lalu F9) untuk menampilkan daftar isi.")

    H("DAFTAR GAMBAR", 1, center=True, numbered=False)
    tf = doc.add_paragraph()
    tf.paragraph_format.first_line_indent = Cm(0)
    add_field(tf, ' TOC \\h \\z \\c "Gambar" ', "Perbarui field untuk menampilkan daftar gambar.")
    H("DAFTAR TABEL", 1, center=True, numbered=False)
    tt = doc.add_paragraph()
    tt.paragraph_format.first_line_indent = Cm(0)
    add_field(tt, ' TOC \\h \\z \\c "Tabel" ', "Perbarui field untuk menampilkan daftar tabel.")

    # ---------------- isi (angka arab) ----------------
    sec = doc.add_section(WD_SECTION.NEW_PAGE)
    page_setup(sec)
    header_footer(sec, "decimal")

    # ===== 1 =====
    H("1. PENDAHULUAN")
    H("1.1 Latar Belakang", 2)
    P("Pertukaran file digital seperti kontrak, laporan keuangan, data pribadi, dan dokumen internal kini "
      "dilakukan hampir sepenuhnya melalui jaringan publik, misalnya email, aplikasi pesan, atau layanan "
      "penyimpanan awan. Jalur tersebut tidak dapat dipercaya sepenuhnya. Penyerang pasif dapat menyadap isi "
      "file, sedangkan penyerang aktif dapat mengubah file di tengah jalan atau menyamar sebagai pengirim "
      "yang sah. Karena itu, sistem transfer file yang aman harus menjamin tiga hal: kerahasiaan (hanya "
      "penerima yang dapat membaca), integritas (perubahan sekecil apa pun terdeteksi), dan autentikasi "
      "(penerima yakin siapa pengirimnya).")
    P("Kriptografi kunci publik konvensional seperti RSA dapat memenuhi kebutuhan tersebut, tetapi "
      "membutuhkan kunci yang besar. Untuk tingkat keamanan 128 bit, NIST SP 800-57 merekomendasikan RSA "
      "3072 bit. Elliptic Curve Cryptography (ECC) mencapai tingkat keamanan yang sama hanya dengan kunci "
      "256 bit, karena keamanannya bertumpu pada Elliptic Curve Discrete Logarithm Problem (ECDLP) yang "
      "tidak memiliki algoritma sub-eksponensial seperti pemfaktoran bilangan pada RSA. Kunci dan tanda "
      "tangan yang kecil membuat ECC menjadi standar pada TLS 1.3, Signal, SSH, Bitcoin, Ethereum, dan "
      "perangkat IoT.")
    P("Berdasarkan hal tersebut, kelompok kami merancang dan mengimplementasikan SecureShare, sebuah sistem "
      "transfer file aman yang menggabungkan dua skema ECC, yaitu ECDH untuk menyepakati kunci enkripsi dan "
      "ECDSA untuk tanda tangan digital. Seluruh aritmetika kurva eliptik (penjumlahan titik, penggandaan "
      "titik, perkalian skalar, ECDH, dan ECDSA) kami implementasikan sendiri dalam Python agar cara "
      "kerjanya dapat dijelaskan secara utuh. Library kriptografi standar hanya dipakai untuk cipher "
      "simetris AES-GCM dan sebagai pembanding kebenaran hasil.")
    H("1.2 Rumusan Masalah", 2)
    L(["Bagaimana menerapkan operasi kurva eliptik di atas GF(p), ECDH, dan ECDSA secara benar sesuai standar?",
       "Bagaimana merancang protokol transfer file yang menjamin kerahasiaan, integritas, dan autentikasi pengirim menggunakan ECC?",
       "Seberapa tahan sistem terhadap serangan nyata seperti brute force ECDLP, penggunaan ulang nonce ECDSA, man-in-the-middle, dan manipulasi paket?",
       "Bagaimana kinerja ECC dibandingkan RSA pada tingkat keamanan yang setara?"])
    H("1.3 Tujuan", 2)
    L(["Mengimplementasikan aritmetika kurva eliptik P-256, ECDH, dan ECDSA dengan nonce deterministik RFC 6979 dari nol, lalu memvalidasinya terhadap vektor uji resmi dan library OpenSSL.",
       "Membangun aplikasi SecureShare (website dan antarmuka baris perintah) untuk mengenkripsi, menandatangani, memverifikasi, dan mendekripsi file.",
       "Menganalisis keamanan sistem melalui simulasi serangan dan pengujian manipulasi paket.",
       "Mengukur dan membandingkan kinerja ECC dengan RSA-3072."])
    H("1.4 Batasan Masalah", 2)
    L(["Kurva yang digunakan adalah NIST P-256 (secp256r1). Kurva kecil y² = x³ + x + 6 mod 11 dari materi kuliah dipakai untuk ilustrasi dan pengujian.",
       "Distribusi kunci publik dilakukan di luar sistem (misalnya bertukar file .pub), lalu diverifikasi melalui fingerprint. Sistem tidak memakai PKI atau sertifikat digital.",
       "Implementasi Python murni ditujukan untuk pembelajaran dan belum diperkeras terhadap serangan side-channel tingkat lanjut."])
    H("1.5 Sistematika Laporan", 2)
    P("Bab 1 menjelaskan latar belakang dan tujuan. Bab 2 membahas skema ECC yang digunakan, mulai dari "
      "operasi titik hingga ECDH dan ECDSA. Bab 3 menjelaskan desain sistem, alur protokol, dan antarmuka "
      "SecureShare. Bab 4 berisi analisis keamanan beserta simulasi serangan. Bab 5 menyajikan hasil "
      "pengujian kebenaran, fungsional, dan kinerja. Bab 6 berisi kesimpulan dan saran.")

    # ===== 2 =====
    H("2. SKEMA ECC YANG DIGUNAKAN")
    H("2.1 Kurva Eliptik di atas Medan Prima GF(p)", 2)
    P("Kurva eliptik di atas medan prima GF(p) adalah himpunan titik (x, y) yang memenuhi persamaan "
      "Weierstrass berikut.")
    EQ("E: y² ≡ x³ + ax + b (mod p),   dengan 4a³ + 27b² ≠ 0 (mod p)")
    P("Himpunan tersebut ditambah satu titik khusus O (titik di tak hingga) sebagai elemen identitas. "
      "Bersama operasi penjumlahan titik, himpunan ini membentuk grup abelian: bersifat tertutup, "
      "asosiatif, memiliki elemen identitas O, setiap titik P memiliki invers −P = (x, −y), dan bersifat "
      "komutatif. Syarat 4a³ + 27b² ≠ 0 menjamin kurva tidak singular, dan konstruktor kelas `Curve` pada "
      "implementasi kami memeriksa syarat ini.")
    P(f"Sebagai ilustrasi, kurva dari materi kuliah y² = x³ + x + 6 mod 11 memiliki 12 titik ditambah O, "
      f"sehingga grupnya beranggotakan 13 elemen (Gambar {ref('fig_toy')}). Karena 13 adalah bilangan prima, "
      f"setiap titik selain O merupakan generator.")
    H("2.2 Penjumlahan dan Penggandaan Titik", 2)
    P("Penjumlahan titik P(xp, yp) + Q(xq, yq) = R(xr, yr) untuk P ≠ ±Q dihitung dengan rumus berikut.")
    EQ("m = (yq − yp)(xq − xp)⁻¹ mod p")
    EQ("xr = m² − xp − xq mod p,     yr = m(xp − xr) − yp mod p")
    P("Penggandaan titik 2P = R untuk yp ≠ 0 memakai gradien garis singgung.")
    EQ("m = (3xp² + a)(2yp)⁻¹ mod p")
    EQ("xr = m² − 2xp mod p,     yr = m(xp − xr) − yp mod p")
    P(f"Kasus khusus: P + (−P) = O, dan jika yp = 0 maka 2P = O. Pembagian dilakukan dengan mengalikan "
      f"invers modular yang dihitung dengan algoritma Euclid diperluas. Implementasinya terdapat pada fungsi "
      f"`point_add` dan `point_double` di `secureshare/ecc.py`. Dengan contoh dari slide kuliah, yaitu "
      f"P(2, 4) dan Q(5, 9) pada kurva mod 11, program kami menghasilkan P + Q = (8, 8) dan 2P = (5, 9), "
      f"sama dengan hasil perhitungan manual di slide. Perhitungan ini juga dapat dicoba langsung pada "
      f"kalkulator kurva di website (Gambar {ref('fig_toy')}).")
    FIG(IMG / "08_kurva.png", "Kalkulator kurva y² = x³ + x + 6 mod 11 pada website: P(2, 4) + Q(5, 9) = R(8, 8)", 14, key="fig_toy")
    H("2.3 Perkalian Skalar", 2)
    P("Perkalian skalar kP = P + P + ... + P (sebanyak k kali) adalah operasi inti ECC. Perhitungan "
      "dilakukan secara efisien dalam O(log k) operasi. Kami mengimplementasikan dua metode berikut.")
    L([("Double-and-add (kiri ke kanan). ", "Untuk setiap bit k, R digandakan, lalu jika bit bernilai 1, "
        "R ditambah P. Contohnya 23P = 2(2(2(2P) + P) + P) + P seperti di slide. Jumlah penjumlahan bergantung "
        "pada banyaknya bit 1, sehingga waktu eksekusinya dapat membocorkan informasi tentang k."),
       ("Montgomery ladder (dipakai di SecureShare). ", "Metode ini menyimpan dua titik R0 dan R1 dengan "
        "invarian R1 − R0 = P. Setiap bit selalu memicu tepat satu penjumlahan dan satu penggandaan, "
        "sehingga pola operasinya seragam dan lebih tahan terhadap serangan timing sederhana.")], "alpha")
    CODE("def scalar_mult(k, P):            # Montgomery ladder\n"
         "    R0, R1 = O, P\n"
         "    for bit in bin(k % n)[2:]:\n"
         "        if bit == '1': R0, R1 = R0 + R1, 2*R1\n"
         "        else:          R1, R0 = R0 + R1, 2*R0\n"
         "    return R0")
    H("2.4 Elliptic Curve Discrete Logarithm Problem (ECDLP)", 2)
    P("Diberikan titik basis G berorde n dan titik Q = dG, menghitung Q dari d sangat mudah (sekitar 256 "
      "penggandaan dan penjumlahan), tetapi mencari d dari Q dan G sangat sulit. Algoritma generik terbaik, "
      "yaitu baby-step giant-step dan Pollard's rho, membutuhkan sekitar √n ≈ 2¹²⁸ operasi untuk n ≈ 2²⁵⁶. "
      "Asimetri inilah yang menjadi fondasi keamanan ECDH dan ECDSA: d menjadi kunci privat, sedangkan "
      "Q = dG menjadi kunci publik.")
    H("2.5 Parameter Kurva NIST P-256", 2)
    from secureshare.ecc import P256
    TABLE(["Parameter", "Nilai (heksadesimal)"], [
        ["p", f"{P256.p:064x}"], ["a", "p − 3"], ["b", f"{P256.b:064x}"],
        ["Gx", f"{P256.gx:064x}"], ["Gy", f"{P256.gy:064x}"], ["n (orde G)", f"{P256.n:064x}"], ["h (kofaktor)", "1"],
    ], "Parameter domain kurva P-256 (FIPS 186-4 dan SEC 2)", widths=[2.8, 11.2], fs=9.5)
    P("P-256 dipilih karena merupakan standar NIST, didukung luas (TLS, FIDO2, smart card), memiliki "
      "kofaktor 1 sehingga setiap titik valid di kurva otomatis berada di subgrup berorde prima n, dan "
      "memiliki vektor uji resmi untuk memverifikasi implementasi.")
    H("2.6 Elliptic Curve Diffie-Hellman (ECDH)", 2)
    P("ECDH adalah analog Diffie-Hellman di atas grup kurva eliptik. Kurva E dan titik basis G bersifat "
      "publik, lalu pertukaran kunci berlangsung sebagai berikut.")
    L(["Alice memilih rahasia a dan mengirim A = aG, sedangkan Bob memilih rahasia b dan mengirim B = bG.",
       "Alice menghitung K = aB = abG, sedangkan Bob menghitung K = bA = baG.",
       "Karena ab = ba, keduanya memperoleh titik K yang sama. Penyadap yang hanya melihat A dan B harus memecahkan ECDLP untuk memperoleh K."])
    P("Di SecureShare, ECDH dipakai dalam varian efemeral-statis seperti pada ECIES. Untuk setiap file, "
      "pengirim membangkitkan kunci efemeral baru e dan menghitung Z = e × Q_B, sedangkan penerima "
      "menghitung Z = d_B × E. Koordinat x dari Z tidak langsung dipakai sebagai kunci, tetapi diproses "
      "dengan HKDF-SHA256 (RFC 5869) agar menghasilkan kunci AES 256 bit yang terdistribusi seragam dan "
      "terikat pada konteks, yaitu kunci efemeral E dan kunci publik penerima.")
    H("2.7 Elliptic Curve Digital Signature Algorithm (ECDSA)", 2)
    P("Penandatanganan pesan m dengan kunci privat d dilakukan dengan langkah berikut.")
    L(["Hitung e = SHA-256(m), lalu potong menjadi bitlen(n) bit.",
       "Pilih nonce k pada rentang [1, n − 1], hitung (x₁, y₁) = kG dan r = x₁ mod n.",
       "Hitung s = k⁻¹(e + rd) mod n. Tanda tangan adalah pasangan (r, s), masing-masing 32 byte."])
    P("Verifikasi dengan kunci publik Q dilakukan dengan langkah berikut.")
    L(["Pastikan 1 ≤ r, s ≤ n − 1.",
       "Hitung w = s⁻¹ mod n, u₁ = ew mod n, dan u₂ = rw mod n.",
       "Hitung X = u₁G + u₂Q. Tanda tangan sah jika X ≠ O dan x(X) mod n = r."])
    P("Kebenaran verifikasi dapat ditunjukkan sebagai berikut: u₁G + u₂Q = (ew + rwd)G = w(e + rd)G = "
      "k(e + rd)⁻¹(e + rd)G = kG, sehingga koordinat x-nya sama dengan r.")
    P("Keamanan ECDSA sangat bergantung pada nonce k. Jika k bocor, dapat ditebak, atau dipakai ulang "
      "untuk dua pesan, kunci privat dapat dihitung (lihat Subbab 4.3.2). Karena itu SecureShare memakai "
      "nonce deterministik RFC 6979, yaitu k = HMAC-DRBG(d, H(m)). Dengan cara ini, k unik untuk setiap "
      "pesan, tidak dapat ditebak tanpa d, dan tidak bergantung pada kualitas generator bilangan acak saat "
      "menandatangani.")
    H("2.8 Komponen Pendukung", 2)
    L([("AES-256-GCM. ", "Cipher simetris dengan autentikasi untuk isi file (dari library `cryptography`). "
        "Header paket dimasukkan sebagai Additional Authenticated Data (AAD), sehingga header ikut terlindungi "
        "integritasnya meskipun tidak dienkripsi."),
       ("HKDF-SHA256. ", "Diimplementasikan sendiri pada `ecdh.py` dan diuji dengan vektor uji RFC 5869."),
       ("scrypt dan AES-GCM. ", "Melindungi file kunci privat dengan password (opsional).")], "alpha")

    # ===== 3 =====
    H("3. DESAIN SISTEM")
    H("3.1 Arsitektur dan Modul", 2)
    P(f"SecureShare ditulis dalam Python 3 dan dibagi menjadi beberapa modul seperti pada Tabel "
      f"{ref('tab_modul')}. Pemisahan ini membuat bagian ECC yang kami tulis sendiri terpisah jelas dari "
      f"bagian simetris yang memakai library.")
    TABLE(["Modul atau File", "Fungsi"], [
        ["secureshare/ecc.py", "Definisi kurva (P-256 dan kurva contoh mod 11), kelas Point, penjumlahan, penggandaan, perkalian skalar (double-and-add dan Montgomery ladder), serta encode dan decode titik SEC1 beserta validasinya"],
        ["secureshare/keys.py", "Pembangkitan kunci (d acak dari CSPRNG, Q = dG), fingerprint, simpan dan muat kunci (opsional terenkripsi password)"],
        ["secureshare/ecdh.py", "Shared secret ECDH dan HKDF-SHA256"],
        ["secureshare/ecdsa.py", "Tanda tangan dan verifikasi ECDSA, nonce RFC 6979, encoding tanda tangan"],
        ["secureshare/protocol.py", "Protokol SecureShare v1: encrypt_file dan decrypt_file"],
        ["secureshare/cli.py", "Antarmuka baris perintah: keygen, send, receive, inspect, fingerprint, demo, toy"],
        ["webapp/", "Antarmuka website (Flask, HTML, CSS, JavaScript): kunci, kirim, terima, simulasi serangan, kalkulator kurva"],
        ["attacks/", "Simulasi serangan: nonce reuse, man-in-the-middle, brute force ECDLP (BSGS)"],
        ["tests/", "53 unit test (kebenaran matematis, vektor uji, interoperabilitas, serangan, website)"],
        ["benchmark.py, run_all.py", "Pengukuran kinerja dan eksekusi seluruh pengujian"],
    ], "Struktur modul SecureShare", widths=[4.3, 9.7], key="tab_modul")
    H("3.2 Alur Protokol", 2)
    P(f"Gambar {ref('fig_arch')} memperlihatkan alur protokol SecureShare v1 dari sisi pengirim (Alice) "
      f"dan penerima (Bob), termasuk posisi penyerang di jaringan.")
    FIG(figs["arch"], "Desain sistem dan alur protokol SecureShare v1", 14, key="fig_arch")
    P("**Tahap 0: Pendaftaran kunci.** Setiap pengguna membangkitkan kunci privat d yang disimpan rahasia "
      "serta kunci publik Q = dG beserta fingerprint SHA-256. Kunci publik dibagikan, lalu fingerprint "
      "dicocokkan melalui jalur lain (tatap muka atau telepon) untuk mencegah man-in-the-middle.")
    P("**Tahap 1: Pengiriman dari Alice ke Bob.**", indent=False, space_after=2)
    L(["Bangkitkan kunci efemeral e secara acak dan hitung E = eG.",
       "ECDH: Z = e × Q_B, lalu K = HKDF-SHA256(x(Z), salt acak 16 byte, info = \"SecureShare-v1\" ‖ E ‖ Q_B).",
       "Susun header berisi format, kurva, nama file, timestamp, Q_A, Q_B, E, salt, nonce, dan nama algoritma.",
       "Enkripsi C = AES-256-GCM(K, nonce 12 byte, file, AAD = header).",
       "Tanda tangani (r, s) = ECDSA-Sign(d_A, header ‖ C) dengan nonce RFC 6979.",
       "Kirim paket JSON berisi header, ciphertext, dan tanda tangan."])
    P("**Tahap 2: Penerimaan oleh Bob.**", indent=False, space_after=2)
    L(["Cocokkan Q_A pada paket dengan kunci publik Alice yang dipercaya. Jika berbeda, paket ditolak.",
       "Pastikan Q_B pada paket adalah kunci milik Bob sendiri.",
       "Verifikasi tanda tangan ECDSA atas header ‖ C. Jika tidak sah, paket ditolak karena telah diubah atau dipalsukan.",
       "Jika diaktifkan, tolak paket yang timestamp-nya terlalu lama (mitigasi replay).",
       "Validasi E (format, rentang, dan keberadaan di kurva), lalu hitung Z = d_B × E = e × d_B × G dan turunkan K.",
       "Dekripsi dengan AES-GCM. Tag autentikasi yang tidak cocok juga menyebabkan paket ditolak."])
    P("Urutan verifikasi sebelum dekripsi memastikan data yang tidak sah tidak pernah diproses oleh fungsi "
      "dekripsi. Header yang ditandatangani memuat Q_B dan E, sehingga tanda tangan terikat pada penerima "
      "dan sesi tertentu.")
    H("3.3 Format Paket", 2)
    P("Paket SecureShare disimpan sebagai file JSON berekstensi .ss dengan struktur berikut.")
    CODE('{\n'
         '  "header": {\n'
         '    "format": "SecureShare-v1",\n'
         '    "curve": "P-256",\n'
         '    "filename": "kontrak.txt",\n'
         '    "timestamp": 1797405625,\n'
         '    "sender_pub": "04bce32f...",     // Q_A, SEC1 (65 byte)\n'
         '    "recipient_pub": "041e8f5d...",  // Q_B\n'
         '    "ephemeral_pub": "04c89e8a...",  // E = eG\n'
         '    "salt": "0c87...",               // 16 byte acak\n'
         '    "nonce": "8658...",              // 12 byte acak\n'
         '    "cipher": "AES-256-GCM",\n'
         '    "kdf": "HKDF-SHA256",\n'
         '    "signature_alg": "ECDSA-SHA256"\n'
         '  },\n'
         '  "ciphertext": "<base64: C dan tag GCM 16 byte>",\n'
         '  "signature": "<hex: r dan s, total 64 byte>"\n'
         '}')
    P("Header diserialisasi secara kanonik (kunci diurutkan, tanpa spasi) sebelum dipakai sebagai AAD dan "
      "input tanda tangan, sehingga pengirim dan penerima menghasilkan byte yang identik.")
    H("3.4 Antarmuka Pengguna", 2)
    P("SecureShare menyediakan dua antarmuka yang memanggil modul kriptografi yang sama, yaitu website untuk "
      "penggunaan interaktif dan demonstrasi, serta CLI untuk otomasi dan pengujian.")
    H("3.4.1 Antarmuka Website", 3)
    P("Website dibangun dengan Flask sebagai backend Python serta HTML, CSS, dan JavaScript tanpa framework, "
      "sehingga dapat berjalan sepenuhnya secara lokal. Website dijalankan dengan perintah "
      "`python webapp/app.py` lalu dibuka di `http://127.0.0.1:5000`. Browser hanya bertugas menampilkan "
      "data, sedangkan seluruh operasi ECC, ECDH, ECDSA, HKDF, dan AES-GCM dijalankan di server melalui "
      "modul `secureshare/`. Website memiliki halaman Beranda dan lima tab fungsional berikut.")
    L(["**Kunci**: membangkitkan pasangan kunci (d, Q = dG), menampilkan parameter P-256 dan fingerprint, serta mengunduh kunci publik.",
       "**Kirim**: memilih pengirim dan penerima, mengunggah file atau menulis pesan, lalu menampilkan nilai setiap langkah (E, x(Z), K, nonce, r, s) dan paket yang dapat diunduh.",
       "**Terima**: memverifikasi dan mendekripsi paket dengan daftar periksa tahap demi tahap. Isi paket dapat diedit langsung untuk mencoba manipulasi.",
       "**Serangan**: delapan simulasi serangan (penyadapan, ubah bit, ubah header, menyamar, man-in-the-middle, nonce reuse, invalid-curve, replay) beserta penjelasannya.",
       "**Kurva**: kalkulator kurva y² = x³ + x + 6 mod 11. Titik dapat diklik untuk menghitung P + Q, 2P, dan kP lengkap dengan langkah perhitungan."])
    FIG(IMG / "01_beranda.png", "Halaman Beranda SecureShare", 14)
    FIG(IMG / "02_kunci.png", "Tab Kunci: pembangkitan pasangan kunci, parameter P-256, dan fingerprint", 13)
    FIG(IMG / "03_kirim.png", "Tab Kirim: nilai setiap langkah kriptografi dan paket yang terlihat oleh penyadap", 13)
    FIG(IMG / "04_terima_lolos.png", "Tab Terima: seluruh pemeriksaan lolos dan file berhasil didekripsi", 13, key="fig_recv")
    P("Untuk keperluan demonstrasi, satu server lokal menyimulasikan beberapa pengguna (Alice, Bob, dan "
      "Mallory), sehingga kunci privat mereka disimpan di folder `webapp/data/` dan nilai rahasia seperti d "
      "dan K ditampilkan sebagai mode edukasi. Pada penerapan nyata, setiap pengguna menjalankan aplikasinya "
      "sendiri, kunci privat tidak pernah meninggalkan perangkat pemiliknya, dan nilai rahasia tidak "
      "ditampilkan.")
    H("3.4.2 Antarmuka Baris Perintah (CLI)", 3)
    P("Seluruh fungsi juga tersedia melalui baris perintah, sehingga mudah dipakai untuk otomasi.")
    CODE("python -m secureshare keygen --name alice --out keys\n"
         "python -m secureshare send --key keys/alice.key \\\n"
         "       --to keys/bob.pub --in kontrak.pdf --out kontrak.ss\n"
         "python -m secureshare receive --key keys/bob.key \\\n"
         "       --from keys/alice.pub --in kontrak.ss --out-dir inbox\n"
         "python -m secureshare inspect --in kontrak.ss\n"
         "python -m secureshare demo    # alur lengkap langkah demi langkah\n"
         "python -m secureshare toy     # contoh kurva mod 11 dari slide")
    H("3.5 Publikasi Source Code", 2)
    P(f"Source code lengkap, hasil pengujian, dan laporan ini dipublikasikan pada repositori GitHub "
      f"`{REPO}`. Halaman proyek yang memuat ringkasan cara kerja, tangkapan layar, hasil pengujian, dan "
      f"kalkulator kurva yang berjalan langsung di browser tersedia di `{PAGES}`.")

    # ===== 4 =====
    H("4. ANALISIS KEAMANAN")
    H("4.1 Model Ancaman", 2)
    L([("Eve (penyerang pasif). ", "Dapat menyadap seluruh paket yang lewat di jaringan."),
       ("Mallory (penyerang aktif). ", "Dapat menyadap, mengubah, menyisipkan, dan memutar ulang paket, serta memiliki pasangan kunci ECC sendiri yang sah."),
       ("Asumsi. ", "Kunci privat pengguna tidak bocor, kunci publik lawan bicara sudah diverifikasi lewat "
        "fingerprint, serta ECDLP pada P-256, SHA-256, dan AES-256 dianggap sulit dipecahkan.")], "alpha")
    H("4.2 Properti Keamanan", 2)
    P(f"Tabel {ref('tab_prop')} merangkum properti keamanan yang dijamin SecureShare beserta mekanismenya.")
    TABLE(["Properti", "Mekanisme", "Penjelasan"], [
        ["Kerahasiaan", "ECDH efemeral, HKDF, AES-256-GCM", "Hanya pemilik d_B yang dapat menghitung Z = d_B × E. Untuk memperoleh Z, Eve harus memecahkan ECDLP."],
        ["Integritas", "Tag AES-GCM dan ECDSA atas header ‖ C", "Perubahan 1 bit pada header atau ciphertext menggagalkan verifikasi."],
        ["Autentikasi pengirim", "ECDSA dan kunci publik yang dipercaya", "Hanya pemilik d_A yang dapat membuat tanda tangan yang sah untuk Q_A."],
        ["Nirsangkal", "ECDSA", "Alice tidak dapat menyangkal telah mengirim paket karena tanda tangan hanya dapat dibuat dengan d_A."],
        ["Keterikatan konteks", "Q_B dan E di dalam header yang ditandatangani", "Paket tidak dapat dialihkan ke penerima lain atau disambung dengan kunci efemeral lain."],
        ["Kesegaran (opsional)", "Timestamp ditandatangani dan batas umur paket", "Paket lama yang diputar ulang dapat ditolak."],
    ], "Properti keamanan dan mekanismenya", widths=[3.2, 4.5, 6.3], key="tab_prop")
    H("4.3 Analisis Serangan", 2)
    H("4.3.1 Brute Force ECDLP (Baby-step Giant-step)", 3)
    rows = [[r["bits"], r["p"], idn(r["time_s"], 3), "Berhasil" if r["success"] else "Gagal"] for r in bsgs["experiments"]]
    P(f"Kami mengimplementasikan algoritma baby-step giant-step (kompleksitas waktu dan memori O(√n)) lalu "
      f"menjalankannya untuk memecahkan kunci privat pada kurva acak berukuran 16 sampai 36 bit "
      f"(`attacks/bsgs.py`). Hasilnya tercantum pada Tabel {ref('tab_bsgs')}.")
    TABLE(["Ukuran p (bit)", "p", "Waktu (detik)", "Hasil"], rows, "Hasil serangan BSGS pada kurva kecil",
          widths=[3.0, 4.6, 3.4, 3.0], key="tab_bsgs", center_cols=(0, 2, 3))
    P(f"Waktu serangan naik sekitar empat kali setiap ukuran kurva bertambah 4 bit (sebanding dengan "
      f"2^(bit/2)), sesuai teori. Ekstrapolasi ke kurva 256 bit menghasilkan sekitar {sci(EX256_YEARS)} tahun, "
      f"jauh melampaui umur alam semesta (sekitar 1,4 × 10¹⁰ tahun), dan masih membutuhkan memori sebanyak "
      f"2¹²⁸ titik. Hasil ini menunjukkan bahwa kunci P-256 aman dari brute force. Sebaliknya, kurva "
      f"berukuran kecil (64 bit atau kurang) dapat dipecahkan dalam hitungan jam, sehingga ukuran kurva "
      f"menjadi parameter keamanan yang krusial.")
    H("4.3.2 Penggunaan Ulang Nonce ECDSA", 3)
    P("Jika dua pesan m₁ dan m₂ ditandatangani dengan nonce k yang sama, kedua tanda tangan akan memiliki "
      "nilai r yang sama, dan penyerang dapat menghitung nonce serta kunci privat dengan rumus berikut.")
    EQ("k = (e₁ − e₂)(s₁ − s₂)⁻¹ mod n,      d = (s₁k − e₁)r⁻¹ mod n")
    P(f"Kesalahan seperti ini pernah membobol kunci penandatanganan Sony PlayStation 3 pada tahun 2010 dan "
      f"sejumlah dompet Bitcoin di Android pada tahun 2013. Simulasi kami (`attacks/nonce_reuse.py`) "
      f"{'berhasil' if nonce['private_key_recovered'] else 'gagal'} memulihkan kunci privat korban, lalu "
      f"memalsukan tanda tangan untuk pesan \"transfer Rp 1.000.000.000 ke Mallory\" yang diterima sebagai "
      f"{'sah' if nonce['forgery_valid'] else 'tidak sah'} oleh kunci publik korban (Gambar {ref('fig_nonce')}). "
      f"Sebagai mitigasi, SecureShare memakai nonce deterministik RFC 6979. Pesan yang berbeda selalu "
      f"menghasilkan r yang berbeda, sehingga serangan ini "
      f"{'tidak dapat diterapkan' if nonce['rfc6979_mitigates'] else 'masih mungkin'}. Implementasi RFC 6979 "
      f"kami juga lolos vektor uji resmi RFC 6979 bagian A.2.5.")
    FIG(IMG / "06_serangan_nonce_reuse.png", "Simulasi nonce reuse ECDSA pada website: kunci privat korban berhasil dipulihkan", 13, key="fig_nonce")
    H("4.3.3 Man-in-the-Middle pada ECDH", 3)
    P(f"ECDH murni tidak memiliki autentikasi. Pada skenario A (`attacks/mitm.py`), Mallory mengganti kunci "
      f"publik Alice dan Bob dengan kuncinya sendiri, sehingga ia memiliki kunci bersama dengan masing-masing "
      f"pihak. Mallory dapat membaca PIN rahasia Alice dan mengubahnya sebelum diteruskan ke Bob tanpa "
      f"terdeteksi (serangan {'berhasil' if mitm['unauthenticated_ecdh_broken'] else 'gagal'}). Pada skenario B "
      f"yang memakai SecureShare, serangan yang sama gagal (Gambar {ref('fig_mitm')}) karena alasan berikut.")
    L([f"Mallory tidak dapat mendekripsi paket yang dicegat karena tidak memiliki d_B ({'terbukti' if mitm['mallory_cannot_read'] else 'tidak terbukti'}).",
       f"Mengganti isi file dan kunci efemeral lalu mengaku sebagai Alice ditolak karena tanda tangan tidak sah ({'terbukti' if mitm['substitution_rejected'] else 'tidak terbukti'}).",
       f"Menyambung tanda tangan asli Alice ke data lain juga ditolak ({'terbukti' if mitm['splice_rejected'] else 'tidak terbukti'}).",
       "Jika Mallory memberikan kunci publik palsu sejak awal, fingerprint-nya berbeda sehingga pengguna dapat mendeteksinya saat mencocokkan fingerprint."], "alpha")
    FIG(IMG / "07_serangan_mitm.png", "Simulasi man-in-the-middle: berhasil pada ECDH tanpa tanda tangan, gagal pada SecureShare", 13, key="fig_mitm")
    H("4.3.4 Manipulasi Paket dan Invalid-Curve", 3)
    P(f"Unit test pada `tests/test_protocol.py` menyimulasikan berbagai manipulasi paket, dan semuanya "
      f"ditolak (lihat Tabel {ref('tab_func')}). Gambar {ref('fig_tamper')} memperlihatkan contoh ketika nama "
      f"file pada header diubah menjadi .exe: paket langsung ditolak pada tahap verifikasi ECDSA. Validasi "
      f"titik juga penting. Tanpa pemeriksaan bahwa kunci efemeral E berada di kurva, penyerang dapat "
      f"mengirim titik dari kurva lain yang berorde kecil (invalid-curve attack) dan mempelajari d_B modulo "
      f"bilangan kecil secara bertahap. Fungsi `decode_point` menolak titik yang tidak berada di kurva, "
      f"koordinat di luar rentang [0, p), dan titik O.")
    FIG(IMG / "05_terima_ditolak.png", "Paket yang nama filenya diubah ditolak pada tahap verifikasi ECDSA", 13, key="fig_tamper")
    H("4.3.5 Serangan Lain dan Keterbatasan", 3)
    L([("Side-channel. ", "Montgomery ladder membuat urutan operasi seragam, tetapi bilangan bulat Python dan "
        "pow(x, −1, p) tidak berjalan dalam waktu konstan. Untuk produksi sebaiknya dipakai implementasi "
        "constant-time seperti OpenSSL. Implementasi kami ditujukan untuk pembelajaran."),
       ("Forward secrecy. ", "Kunci efemeral di sisi pengirim membuat bocornya d_A tidak membuka file lama. "
        "Namun jika d_B bocor, semua paket lama untuk Bob dapat didekripsi. Forward secrecy penuh "
        "membutuhkan protokol interaktif seperti ECDHE dua arah pada TLS 1.3 atau Signal."),
       ("Replay. ", "Timestamp ikut ditandatangani dan batas umur paket tersedia. Daftar paket yang pernah "
        "diterima belum disimpan, sehingga replay di dalam jendela waktu masih mungkin."),
       ("Kebocoran metadata. ", "Nama file, ukuran, serta identitas pengirim dan penerima terlihat oleh penyadap."),
       ("Komputer kuantum. ", "Algoritma Shor dapat memecahkan ECDLP dalam waktu polinomial. Migrasi ke "
        "kriptografi pasca-kuantum seperti ML-KEM dan ML-DSA dapat menjadi pengembangan berikutnya.")], "alpha")

    # ===== 5 =====
    H("5. HASIL PENGUJIAN")
    H("5.1 Lingkungan Pengujian", 2)
    env = bench["environment"]
    P(f"Seluruh pengujian dijalankan pada lingkungan yang tercantum pada Tabel {ref('tab_env')}.")
    TABLE(["Komponen", "Spesifikasi"], [
        ["Bahasa", f"Python {env['python']}"],
        ["Sistem operasi", env["platform"]],
        ["Prosesor", env["processor"] or "-"],
        ["Library", "cryptography (AES-GCM dan pembanding OpenSSL), Flask (website), matplotlib (grafik)"],
    ], "Lingkungan pengujian", widths=[3.5, 10.5], key="tab_env")
    H("5.2 Pengujian Kebenaran (Unit Test)", 2)
    classes = OrderedDict()
    for m in re.finditer(r"\(tests\.(test_\w+)\.(\w+)\.(\w+)\)\s.*?\.\.\. (ok|FAIL|ERROR)", unit_txt, re.S):
        classes.setdefault(m.group(2), [0, 0])
        classes[m.group(2)][0] += 1
        classes[m.group(2)][1] += m.group(4) == "ok"
    desc = {
        "TestToyCurveFromSlides": "Contoh slide: jumlah titik, P + Q = (8, 8), 2P = (5, 9), identitas dan invers, orde G",
        "TestGroupLaws": "Sifat grup P-256: tertutup, komutatif, asosiatif, nG = O, ladder sama dengan double-and-add",
        "TestAgainstLibrary": "Kunci publik dan shared secret ECDH identik dengan OpenSSL",
        "TestEncoding": "Encoding SEC1 (terkompresi dan tidak), penolakan titik tidak valid",
        "TestRFC6979Vector": "Vektor uji resmi RFC 6979 A.2.5 (kunci publik, nonce k, tanda tangan r dan s)",
        "TestECDSA": "Tanda tangan dan verifikasi, pesan serta kunci salah ditolak, interoperabilitas dua arah dengan OpenSSL",
        "TestHKDF": "Vektor uji RFC 5869 dan kecocokan dengan library",
        "TestProtocol": "End-to-end, file kosong dan 2 MB, serta 11 skenario serangan dan manipulasi",
        "TestKeyFiles": "Simpan dan muat kunci, proteksi password, password salah ditolak",
        "TestWebApp": "Website: kirim dan terima, paket diubah ditolak, 8 simulasi serangan, kalkulator kurva, validasi nama",
    }
    total = sum(v[0] for v in classes.values())
    passed = sum(v[1] for v in classes.values())
    P(f"Unit test dijalankan dari folder proyek dengan perintah `python -m unittest discover -s tests -t .` "
      f"dan ringkasan hasilnya per kelompok uji tercantum pada Tabel {ref('tab_unit')}.")
    TABLE(["Kelompok uji", "Cakupan", "Jumlah", "Lulus"],
          [[k, desc.get(k, ""), v[0], v[1]] for k, v in classes.items()] + [["Total", "", total, passed]],
          "Ringkasan hasil unit test", widths=[4.1, 6.7, 1.8, 1.4], fs=10, key="tab_unit", center_cols=(2, 3))
    P(f"Seluruh {passed} dari {total} pengujian lulus. Tiga hasil terpenting adalah: hasil perkalian skalar dan "
      f"ECDH implementasi kami identik bit demi bit dengan OpenSSL, tanda tangan ECDSA kami dapat diverifikasi "
      f"oleh OpenSSL dan sebaliknya, serta implementasi lolos vektor uji resmi RFC 6979 dan RFC 5869. Ketiga "
      f"hal ini membuktikan bahwa penerapan ECC kami sesuai standar.")
    H("5.3 Pengujian Fungsional dan Manipulasi Paket", 2)
    P(f"Tabel {ref('tab_func')} memuat skenario fungsional dan manipulasi paket yang diuji terhadap protokol.")
    TABLE(["No", "Skenario", "Hasil yang diharapkan", "Hasil"], [
        [1, "Alice mengirim file ke Bob, Bob menerima dengan kunci yang benar", "File terdekripsi identik", "Sesuai"],
        [2, "File kosong dan file acak 2 MB", "File terdekripsi identik", "Sesuai"],
        [3, "File yang sama dikirim dua kali", "Kunci efemeral dan ciphertext berbeda", "Sesuai"],
        [4, "1 bit ciphertext diubah", "Ditolak (ECDSA tidak sah)", "Sesuai"],
        [5, "Nama file pada header diubah", "Ditolak (ECDSA tidak sah)", "Sesuai"],
        [6, "1 bit tanda tangan diubah", "Ditolak", "Sesuai"],
        [7, "Mallory mengirim dengan kuncinya sendiri", "Ditolak (kunci pengirim tidak dipercaya)", "Sesuai"],
        [8, "Mallory menulis Q_A palsu di header lalu menandatangani dengan kuncinya", "Ditolak (ECDSA tidak sah)", "Sesuai"],
        [9, "Mallory memodifikasi lalu menandatangani ulang", "Ditolak", "Sesuai"],
        [10, "Pihak selain Bob mencoba membuka paket", "Ditolak", "Sesuai"],
        [11, "Kunci efemeral diganti (man-in-the-middle)", "Ditolak", "Sesuai"],
        [12, "Kunci efemeral bukan titik pada kurva (invalid-curve)", "Ditolak", "Sesuai"],
        [13, "Paket lama diputar ulang dengan batas umur paket", "Ditolak (kedaluwarsa)", "Sesuai"],
        [14, "Paket rusak atau format acak", "Ditolak dengan pesan galat", "Sesuai"],
        [15, "Kunci privat terenkripsi dibuka dengan password salah", "Ditolak", "Sesuai"],
    ], "Pengujian fungsional dan manipulasi paket", widths=[1.0, 7.0, 4.4, 1.6], fs=10, key="tab_func", center_cols=(0, 3))
    H("5.4 Ringkasan Simulasi Serangan", 2)
    TABLE(["Serangan", "Terhadap", "Hasil"], [
        ["BSGS brute force ECDLP", "Kurva 16 sampai 36 bit", "Berhasil (kurva kecil tidak aman)"],
        ["BSGS brute force ECDLP", "P-256 (ekstrapolasi)", f"Sekitar {sci(EX256_YEARS)} tahun, aman"],
        ["Nonce reuse ECDSA", "ECDSA dengan k berulang", "Kunci privat bocor, pemalsuan berhasil"],
        ["Nonce reuse ECDSA", "SecureShare (RFC 6979)", "Tidak dapat diterapkan"],
        ["Man-in-the-middle", "ECDH tanpa autentikasi", "Berhasil membaca dan mengubah file"],
        ["Man-in-the-middle", "SecureShare (ECDH dan ECDSA)", "Gagal, paket palsu ditolak"],
        ["Penyadapan, ubah bit, ubah header, menyamar, invalid-curve, replay", "SecureShare (website)", "Seluruhnya ditolak"],
    ], "Ringkasan hasil simulasi serangan", widths=[5.2, 4.4, 4.4])
    H("5.5 Analisis Kinerja", 2)
    ops = bench["operations_ms"]
    P(f"Waktu median operasi kunci publik untuk implementasi kami, OpenSSL, dan RSA-3072 tercantum pada "
      f"Tabel {ref('tab_ops')} dan divisualisasikan pada Gambar {ref('fig_ops')}.")
    TABLE(["Skema", "Keygen (ms)", "ECDH (ms)", "Sign (ms)", "Verify (ms)"],
          [[k, idn(v["keygen"], 3), idn(v["ecdh"], 3), idn(v["sign"], 3), idn(v["verify"], 3)] for k, v in ops.items()],
          "Waktu median operasi kriptografi kunci publik", widths=[5.2, 2.2, 2.2, 2.2, 2.2], fs=10, key="tab_ops",
          center_cols=(1, 2, 3, 4))
    FIG(figs["ops"], "Perbandingan kinerja ECC P-256 dan RSA-3072 (skala logaritmik)", 14, key="fig_ops")
    sz = bench["sizes"]
    e, r_ = sz["ECC P-256"], sz["RSA-3072"]
    TABLE(["Besaran", "ECC P-256", "RSA-3072", "Rasio"], [
        ["Kunci publik (byte)", f"{e['public_key_bytes']} (terkompresi {e['public_key_compressed_bytes']})", r_["public_key_bytes"],
         f"{idn(r_['public_key_bytes'] / e['public_key_bytes'], 1)} kali"],
        ["Kunci privat (byte)", e["private_key_bytes"], r_["private_key_bytes"], f"{idn(r_['private_key_bytes'] / e['private_key_bytes'], 0)} kali"],
        ["Tanda tangan (byte)", e["signature_bytes"], r_["signature_bytes"], f"{idn(r_['signature_bytes'] / e['signature_bytes'], 0)} kali"],
    ], "Perbandingan ukuran kunci dan tanda tangan pada keamanan setara 128 bit", widths=[4.0, 4.0, 3.0, 3.0],
        key="tab_size", center_cols=(1, 2, 3))
    lib = ops["ECC P-256 (library OpenSSL)"]
    own = ops["ECC P-256 (implementasi sendiri)"]
    rsa_ = ops["RSA-3072 (library OpenSSL)"]
    P(f"Pada implementasi yang sama-sama dioptimalkan (OpenSSL), pembangkitan kunci ECC sekitar "
      f"{idn(rsa_['keygen'] / lib['keygen'], 0)} kali lebih cepat daripada RSA-3072, dan penandatanganan ECDSA "
      f"sekitar {idn(rsa_['sign'] / lib['sign'], 0)} kali lebih cepat. Verifikasi RSA sedikit lebih cepat karena "
      f"memakai eksponen publik kecil (e = 65537). Berdasarkan Tabel {ref('tab_size')}, kunci publik ECC "
      f"6,5 kali lebih kecil (13 kali dalam bentuk terkompresi) dan tanda tangannya 6 kali lebih kecil, "
      f"sehingga ECC unggul untuk bandwidth dan penyimpanan terbatas seperti IoT dan blockchain. "
      f"Implementasi Python murni kami sekitar {idn(own['sign'] / lib['sign'], 0)} kali lebih lambat daripada "
      f"OpenSSL yang memakai C, assembly, dan koordinat proyektif, tetapi tetap praktis karena satu operasi "
      f"memakan waktu kurang dari {max(own.values()):.0f} ms.")
    files = bench["files"]
    P(f"Kinerja end-to-end untuk berbagai ukuran file tercantum pada Tabel {ref('tab_files')} dan Gambar "
      f"{ref('fig_files')}.")
    TABLE(["Ukuran file", "Kirim (ms)", "Terima (ms)", "Ukuran paket (byte)", "Overhead"],
          [[r["label"], idn(r["encrypt_ms"], 1), idn(r["decrypt_ms"], 1), idn(r["package_bytes"], 0), f"{idn(r['overhead_pct'], 1)}%"] for r in files],
          "Kinerja end-to-end SecureShare", widths=[2.6, 2.6, 2.6, 3.6, 2.6], key="tab_files", center_cols=(0, 1, 2, 3, 4))
    FIG(figs["files"], "Waktu kirim dan terima SecureShare per ukuran file", 13, key="fig_files")
    P("Waktu proses untuk file kecil (sekitar 30 sampai 50 ms) didominasi oleh operasi ECC, yaitu satu "
      "pembangkitan kunci efemeral, satu ECDH, dan satu tanda tangan saat mengirim, atau satu ECDH dan satu "
      "verifikasi saat menerima. Untuk file besar, biaya bertambah secara linear karena hashing dan AES-GCM. "
      "Overhead ukuran sekitar 33% berasal dari encoding base64 di dalam JSON, sedangkan overhead tetap ECC "
      "(kunci efemeral dan tanda tangan) hanya sekitar 130 byte per file.")

    # ===== 6 =====
    H("6. KESIMPULAN DAN SARAN")
    H("6.1 Kesimpulan", 2)
    L(["Aritmetika kurva eliptik P-256, ECDH, dan ECDSA berhasil diimplementasikan dari nol. Kebenarannya dibuktikan dengan contoh perhitungan dari materi kuliah, vektor uji resmi RFC 6979 dan RFC 5869, serta kecocokan bit demi bit dengan OpenSSL.",
       "Protokol SecureShare yang menggabungkan ECDH efemeral, HKDF, AES-256-GCM, dan ECDSA menjamin kerahasiaan, integritas, dan autentikasi pengirim. Seluruh 15 skenario manipulasi paket berhasil dideteksi dan ditolak.",
       f"Simulasi serangan menunjukkan bahwa kurva kecil mudah dipecahkan dengan BSGS sedangkan P-256 membutuhkan sekitar {sci(EX256_YEARS)} tahun, nonce ECDSA yang berulang membocorkan kunci privat dan dicegah oleh RFC 6979, serta ECDH tanpa autentikasi rentan man-in-the-middle yang dicegah oleh tanda tangan ECDSA dan verifikasi fingerprint.",
       "Pada tingkat keamanan setara, ECC jauh lebih efisien daripada RSA-3072 dalam pembangkitan kunci, penandatanganan, ukuran kunci, dan ukuran tanda tangan."])
    H("6.2 Saran", 2)
    L(["Memakai implementasi constant-time (koordinat Jacobian dan aritmetika medan tanpa percabangan) untuk ketahanan terhadap side-channel.",
       "Menambahkan forward secrecy penuh melalui handshake ECDHE dua arah serta mencatat ID paket untuk mencegah replay.",
       "Menambahkan dukungan kurva Edwards (Ed25519 dan X25519) yang lebih mudah diimplementasikan secara constant-time.",
       "Mengkaji skema hibrida dengan kriptografi pasca-kuantum seperti ML-KEM dan ML-DSA."])

    H("DAFTAR PUSTAKA", 1, center=True, numbered=False)
    refs = [
        "Bos, J. W., Halderman, J. A., Heninger, N., Moore, J., Naehrig, M., & Wustrow, E. (2014). Elliptic curve cryptography in practice. ~Financial Cryptography and Data Security~, hlm. 157-175. Springer.",
        "Certicom Research. (2009). ~SEC 1: Elliptic Curve Cryptography~ (Version 2.0). Standards for Efficient Cryptography Group.",
        "Certicom Research. (2010). ~SEC 2: Recommended Elliptic Curve Domain Parameters~ (Version 2.0). Standards for Efficient Cryptography Group.",
        "fail0verflow. (2010). ~Console Hacking 2010: PS3 Epic Fail~. 27th Chaos Communication Congress, Berlin.",
        "Hankerson, D., Menezes, A., & Vanstone, S. (2004). ~Guide to Elliptic Curve Cryptography~. Springer.",
        "Krawczyk, H., & Eronen, P. (2010). ~RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)~. Internet Engineering Task Force.",
        "Munir, R. (2023). ~Elliptic Curve Cryptography (ECC) Bagian 2~. Bahan kuliah IF4020 Kriptografi, Program Studi Informatika, Institut Teknologi Bandung.",
        "Munir, R. (2025). ~Elliptic Curve Cryptography (ECC) Bagian 1~. Bahan kuliah II4021 Kriptografi, Program Studi Sistem dan Teknologi Informasi, Institut Teknologi Bandung.",
        "National Institute of Standards and Technology. (2007). ~SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC~.",
        "National Institute of Standards and Technology. (2013). ~FIPS PUB 186-4: Digital Signature Standard (DSS)~.",
        "National Institute of Standards and Technology. (2020). ~SP 800-57 Part 1 Rev. 5: Recommendation for Key Management~.",
        "Pornin, T. (2013). ~RFC 6979: Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA)~. Internet Engineering Task Force.",
    ]
    for item in refs:
        p = S["doc"].add_paragraph()
        p.paragraph_format.first_line_indent = Cm(-1.0)
        p.paragraph_format.left_indent = Cm(1.0)
        p.paragraph_format.space_after = Pt(6)
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        _rich(p, item)

    H("LAMPIRAN", 1, center=True, numbered=False)
    P("**A. Tautan**", indent=False, space_after=2)
    L([f"Repositori source code: `{REPO}`", f"Halaman proyek: `{PAGES}`"], "alpha")
    P("**B. Cara Menjalankan Source Code**", indent=False, space_after=2)
    CODE("pip install -r requirements.txt\n"
         "python webapp/app.py              # website, http://127.0.0.1:5000\n"
         "python -m unittest discover -s tests -t . -v\n"
         "python -m secureshare demo        # demo alur lengkap\n"
         "python -m attacks.nonce_reuse     # simulasi nonce reuse\n"
         "python -m attacks.mitm            # simulasi man-in-the-middle\n"
         "python -m attacks.bsgs            # brute force ECDLP\n"
         "python benchmark.py               # analisis kinerja\n"
         "python run_all.py                 # semua pengujian ke results/\n"
         "python laporan/build_laporan.py   # bangun ulang laporan ini")
    P("**C. Struktur Folder**", indent=False, space_after=2)
    CODE("secureshare/   ecc.py, keys.py, ecdh.py, ecdsa.py, protocol.py, cli.py\n"
         "attacks/       nonce_reuse.py, mitm.py, bsgs.py\n"
         "webapp/        app.py, templates/index.html, static/app.js, static/style.css\n"
         "tests/         test_ecc.py, test_ecdsa_ecdh.py, test_protocol.py,\n"
         "               test_webapp.py\n"
         "results/       keluaran pengujian, benchmark, dan grafik\n"
         "laporan/       build_laporan.py, laporan .docx dan .pdf\n"
         "docs/          halaman proyek GitHub Pages")


def main():
    figs = {"cover": OUTDIR / "fig_cover.png", "arch": OUTDIR / "fig_arsitektur.png",
            "ops": OUTDIR / "fig_benchmark_ops.png", "files": OUTDIR / "fig_benchmark_files.png"}
    draw_cover(figs["cover"])
    draw_github_logo(ROOT / "Octicons-mark-github.svg", GITHUB_PNG)
    draw_architecture(figs["arch"])
    draw_bench_ops(figs["ops"])
    draw_bench_files(figs["files"])
    content(Document(), figs)      # lintasan pertama: mengumpulkan nomor gambar dan tabel
    doc = Document()
    content(doc, figs)             # lintasan kedua: rujukan silang sudah benar
    doc.save(OUTFILE)
    print(f"Laporan disimpan: {OUTFILE}")


if __name__ == "__main__":
    main()

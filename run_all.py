"""
Menjalankan seluruh pengujian dan menyimpan hasilnya ke folder results/:
  - unit test (tests/)              -> results/unit_tests.txt
  - simulasi serangan (attacks/)    -> results/*.json + *.txt
  - benchmark kinerja               -> results/benchmark.json + grafik PNG

Jalankan:  python run_all.py
"""

import io
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results"


def run(cmd: list[str], logfile: str) -> int:
    print(f"\n>>> {' '.join(cmd)}")
    p = subprocess.run([sys.executable, *cmd], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"})
    text = p.stdout + p.stderr
    (OUT / logfile).write_text(text, encoding="utf-8")
    print(text[-2500:])
    return p.returncode


def main() -> int:
    OUT.mkdir(exist_ok=True)
    codes = {
        "unit_tests": run(["-m", "unittest", "discover", "-s", "tests", "-t", ".", "-v"], "unit_tests.txt"),
        "nonce_reuse": run(["-m", "attacks.nonce_reuse"], "nonce_reuse.txt"),
        "mitm": run(["-m", "attacks.mitm"], "mitm.txt"),
        "bsgs": run(["-m", "attacks.bsgs", "--max-bits", "36"], "bsgs.txt"),
        "benchmark": run(["benchmark.py"], "benchmark.txt"),
    }
    (OUT / "summary.json").write_text(json.dumps(codes, indent=2))
    print("\nRingkasan exit code (0 = sukses):", codes)
    return 0 if all(c == 0 for c in codes.values()) else 1


if __name__ == "__main__":
    sys.exit(main())

"""Menjalankan tahap pembuatan bukti lalu tahap triase forensik secara berurutan."""

import os
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def main():
    scripts = ["01_build_evidence.py", "02_forensic_triage.py"]
    for script in scripts:
        print("\n>>> Menjalankan", script, flush=True)
        script_path = os.path.join(BASE_DIR, script)
        subprocess.run([sys.executable, script_path], check=True)


if __name__ == "__main__":
    main()

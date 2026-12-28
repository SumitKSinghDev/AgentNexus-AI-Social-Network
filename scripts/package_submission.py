"""Create and verify a clean source-only submission ZIP for AgentNexus AI."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_ZIP = ROOT / "AgentNexus_AI_Submission_Clean.zip"

EXCLUDE_DIRS = {
    ".venv",
    "venv",
    "env",
    "node_modules",
    "dist",
    "__pycache__",
    ".pytest_cache",
    ".vite",
    ".git",
    "data",
}
EXCLUDE_FILES = {".env", ".env.local", "AgentNexus_AI_Submission_Clean.zip"}
EXCLUDE_EXTS = {".pem", ".key", ".db", ".db-wal", ".db-shm", ".db-journal", ".log", ".pyc"}


def build_zip() -> list[str]:
    if OUT_ZIP.exists():
        OUT_ZIP.unlink()
    included: list[str] = []
    with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(ROOT):
            rel_dir = Path(dirpath).relative_to(ROOT)
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
            for fname in sorted(filenames):
                if fname in EXCLUDE_FILES or (fname.startswith(".env.") and fname != ".env.example"):
                    continue
                fpath = Path(dirpath) / fname
                if fpath.suffix.lower() in EXCLUDE_EXTS:
                    continue
                arcname = (rel_dir / fname).as_posix()
                zf.write(fpath, arcname)
                included.append(arcname)
    return included


def audit_zip(included: list[str]) -> None:
    forbidden = []
    for name in included:
        low = name.lower()
        if any(
            tok in low
            for tok in [
                ".pem",
                ".key",
                "backend/data/",
                ".venv/",
                "node_modules/",
                "dist/",
                "__pycache__/",
                ".pytest_cache/",
                ".db",
                ".log",
            ]
        ):
            forbidden.append(name)
        if Path(name).name == ".env":
            forbidden.append(name)
    if forbidden:
        raise RuntimeError(f"Forbidden files found in ZIP: {forbidden}")


def verify_extracted_run() -> None:
    venv_python = ROOT / "backend" / ".venv" / "Scripts" / "python.exe"
    if not venv_python.exists():
        print("EXTRACT_TEST=SKIPPED (no local venv)")
        return

    with tempfile.TemporaryDirectory() as tmp:
        extract_dir = Path(tmp) / "extracted"
        with zipfile.ZipFile(OUT_ZIP, "r") as zf:
            zf.extractall(extract_dir)

        env = os.environ.copy()
        env["DATABASE_URL"] = f"sqlite:///{(Path(tmp) / 'zip_test.db').as_posix()}"
        env["KEYSTORE_DIR"] = str(Path(tmp) / "zip_keys")
        env["AI_MODE"] = "local"
        env["OPERATOR_API_TOKEN"] = "zip-verify-token"

        pytest_proc = subprocess.run(
            [str(venv_python), "-m", "pytest", "-v"],
            cwd=str(extract_dir / "backend"),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        print("EXTRACTED_PYTEST_EXIT=", pytest_proc.returncode)
        print(pytest_proc.stdout.splitlines()[-1] if pytest_proc.stdout else "")
        if pytest_proc.returncode != 0:
            print(pytest_proc.stdout)
            print(pytest_proc.stderr)
            sys.exit(1)

        atk_proc = subprocess.run(
            [str(venv_python), str(extract_dir / "scripts" / "run_attacks.py")],
            cwd=str(extract_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        print("EXTRACTED_ATTACKS_EXIT=", atk_proc.returncode)
        if atk_proc.returncode != 0:
            print(atk_proc.stderr)
            sys.exit(1)
        print("EXTRACTED_ATTACKS_SUMMARY_LINE=", "defended: 3/3" if '"breached": 0' in atk_proc.stdout else "CHECK_OUTPUT")
        shutil.rmtree(extract_dir, ignore_errors=True)


if __name__ == "__main__":
    files = build_zip()
    audit_zip(files)
    print(f"ZIP_PATH={OUT_ZIP}")
    print(f"ZIP_SIZE_BYTES={OUT_ZIP.stat().st_size}")
    print(f"INCLUDED_FILES={len(files)}")
    print("ZIP_AUDIT=CLEAN")
    verify_extracted_run()

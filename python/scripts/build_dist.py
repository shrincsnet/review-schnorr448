#!/usr/bin/env python3
"""Build PyPI source distribution (sdist) and multi-platform binary wheels via Zig."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
PYTHON_DIR = SCRIPT_DIR.parent

WHEEL_MATRIX = (
    ("aarch64-macos.14.0", "macosx_14_0_arm64"),
    ("x86_64-macos.14.0", "macosx_14_0_x86_64"),
    ("x86_64-linux-gnu", "manylinux_2_17_x86_64.manylinux2014_x86_64"),
    ("aarch64-linux-gnu", "manylinux_2_17_aarch64.manylinux2014_aarch64"),
    ("x86_64-linux-musl", "musllinux_1_1_x86_64"),
    ("aarch64-linux-musl", "musllinux_1_1_aarch64"),
    ("x86_64-windows-gnu", "win_amd64"),
    ("aarch64-windows-gnu", "win_arm64"),
)


def _run_build(out_dir: Path, flag: str, env: dict[str, str]) -> None:
    uv_bin = shutil.which("uv")
    if uv_bin:
        cmd = [
            uv_bin,
            "build",
            str(PYTHON_DIR),
            flag,
            "--out-dir",
            str(out_dir),
            "--no-create-gitignore",
        ]
    else:
        cmd = [
            sys.executable,
            "-m",
            "build",
            flag,
            "--outdir",
            str(out_dir),
            str(PYTHON_DIR),
        ]
    subprocess.check_call(cmd, env=env)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=PYTHON_DIR / "dist",
        help="Output directory for built distributions (default: python/dist)",
    )
    parser.add_argument(
        "--host-only",
        action="store_true",
        help="Build only the sdist and a wheel for the current host platform",
    )
    args = parser.parse_args()

    out_dir = args.out_dir.resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    base_env = os.environ.copy()

    print("==> Building sdist (schnorr448-*.tar.gz)...")
    _run_build(out_dir, "--sdist", base_env)

    if args.host_only:
        print("==> Building host wheel...")
        _run_build(out_dir, "--wheel", base_env)
    else:
        for zig_target, wheel_plat in WHEEL_MATRIX:
            print(f"==> Cross-building wheel: {wheel_plat} ({zig_target})...")
            env = base_env.copy()
            env["SCHNORR448_ZIG_TARGET"] = zig_target
            env["SCHNORR448_WHEEL_PLAT"] = wheel_plat
            _run_build(out_dir, "--wheel", env)
            # Clean setuptools intermediate build/ directory between target architectures.
            shutil.rmtree(PYTHON_DIR / "build", ignore_errors=True)
            shutil.rmtree(PYTHON_DIR / "src" / "schnorr448.egg-info", ignore_errors=True)

    shutil.rmtree(PYTHON_DIR / "build", ignore_errors=True)
    shutil.rmtree(PYTHON_DIR / "src" / "schnorr448.egg-info", ignore_errors=True)

    print(f"\nBuilt distributions in {out_dir}:")
    for artifact in sorted(out_dir.iterdir()):
        print(f"  - {artifact.name} ({artifact.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()

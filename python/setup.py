"""Setuptools hooks for bundling native Zig libraries in wheels and Zig sources in sdists."""

from __future__ import annotations

import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from typing import Tuple

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py
from setuptools.command.sdist import sdist as _sdist

try:
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # pragma: no cover - older setuptools fallback
    from wheel.bdist_wheel import bdist_wheel as _bdist_wheel  # type: ignore[no-redef]


PKG_ROOT = Path(__file__).resolve().parent


def _resolve_zig_sources() -> Tuple[Path, Path, Path]:
    zig_dir = PKG_ROOT / "zig"
    if (zig_dir / "src" / "c_api.zig").is_file():
        return (
            (zig_dir / "src").resolve(),
            (zig_dir / "include").resolve(),
            (zig_dir / "decaf448").resolve(),
        )
    repo_root = PKG_ROOT.parent
    if (repo_root / "src" / "c_api.zig").is_file():
        return (
            (repo_root / "src").resolve(),
            (repo_root / "include").resolve(),
            (repo_root / "deps" / "decaf448.zig").resolve(),
        )
    raise FileNotFoundError(f"missing Zig sources under `{zig_dir}`")


def _target_lib_filenames(zig_target: str | None) -> Tuple[str, str, bool]:
    target_lower = (zig_target or "").lower()
    if "windows" in target_lower or (not zig_target and sys.platform == "win32"):
        return ("decaf448.dll", "schnorr448.dll", False)
    if "macos" in target_lower or (not zig_target and sys.platform == "darwin"):
        return ("libdecaf448.dylib", "libschnorr448.dylib", True)
    return ("libdecaf448.so", "libschnorr448.so", True)


def _default_host_zig_target() -> str | None:
    explicit = os.environ.get("SCHNORR448_ZIG_TARGET")
    if explicit:
        return explicit
    if sys.platform == "darwin":
        mach = platform.machine().lower()
        if mach in ("arm64", "aarch64"):
            return "aarch64-macos.14.0"
        if mach in ("x86_64", "amd64"):
            return "x86_64-macos.14.0"
    return None


def _default_wheel_plat(fallback_plat: str) -> str:
    explicit = os.environ.get("SCHNORR448_WHEEL_PLAT")
    if explicit:
        return explicit
    if sys.platform == "darwin":
        mach = platform.machine().lower()
        if mach in ("arm64", "aarch64"):
            return "macosx_14_0_arm64"
        if mach in ("x86_64", "amd64"):
            return "macosx_14_0_x86_64"
    return fallback_plat


def _copy_filtered_tree(src_dir: Path, dst_dir: Path) -> None:
    if dst_dir.is_symlink() or dst_dir.exists():
        if dst_dir.is_symlink() or dst_dir.is_file():
            dst_dir.unlink()
        else:
            shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    for item in sorted(src_dir.rglob("*")):
        if item.is_file() and item.suffix in {".zig", ".h"}:
            rel = item.relative_to(src_dir)
            out = dst_dir / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, out)


class BuildPyWithZig(_build_py):
    """Compile freestanding ``libdecaf448`` and ``libschnorr448`` into ``schnorr448/_lib/``."""

    def run(self) -> None:
        super().run()
        out_lib_dir = Path(self.build_lib) / "schnorr448" / "_lib"
        out_lib_dir.mkdir(parents=True, exist_ok=True)

        zig_target = _default_host_zig_target()
        decaf_name, proto_name, needs_pic = _target_lib_filenames(zig_target)

        prebuilt_dir = os.environ.get("SCHNORR448_LIB_DIR")
        if prebuilt_dir:
            pdir = Path(prebuilt_dir)
            ddir = Path(os.environ.get("DECAF448_LIB_DIR") or prebuilt_dir)
            shutil.copy2(ddir / decaf_name, out_lib_dir / decaf_name)
            shutil.copy2(pdir / proto_name, out_lib_dir / proto_name)
            return

        proto_src, _, decaf_root = _resolve_zig_sources()
        decaf_c_api = decaf_root / "src" / "c_api.zig"
        decaf_mod_root = decaf_root / "src" / "root.zig"
        proto_c_api = proto_src / "c_api.zig"

        zig_bin = os.environ.get("ZIG") or "zig"
        zig_optimize = os.environ.get("SCHNORR448_ZIG_OPTIMIZE") or "ReleaseFast"

        with tempfile.TemporaryDirectory(prefix="schnorr448-py-wheel-") as td:
            td_path = Path(td)
            env = os.environ.copy()
            env["ZIG_LOCAL_CACHE_DIR"] = str(td_path / "lc")
            env["ZIG_GLOBAL_CACHE_DIR"] = str(td_path / "gc")

            for out_path, mod_args in (
                (out_lib_dir / decaf_name, [f"-Mroot={decaf_c_api}"]),
                (
                    out_lib_dir / proto_name,
                    [
                        "--dep",
                        "decaf448",
                        f"-Mroot={proto_c_api}",
                        f"-Mdecaf448={decaf_mod_root}",
                    ],
                ),
            ):
                cmd = [
                    zig_bin,
                    "build-lib",
                    "-dynamic",
                    f"-O{zig_optimize}",
                    "-fstrip",
                    f"-femit-bin={out_path}",
                ]
                if zig_target:
                    cmd.extend(["-target", zig_target])
                if needs_pic:
                    cmd.append("-fPIC")
                cmd.extend(mod_args)
                subprocess.check_call(cmd, env=env)


class BdistWheelPlatform(_bdist_wheel):
    """Tag wheels as ``py3-none-<platform>`` (ABI-independent ``ctypes`` shared libraries)."""

    def finalize_options(self) -> None:
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self) -> Tuple[str, str, str]:
        _, _, plat = super().get_tag()
        return ("py3", "none", _default_wheel_plat(plat))


class SdistDereferenceZig(_sdist):
    """Dereference ``zig/`` symlinks, root ``LICENSE``, and test fixtures into the sdist."""

    def make_release_tree(self, base_dir: str, files: list[str]) -> None:
        filtered_files = [
            f for f in files if not Path(f).as_posix().startswith("zig/")
        ]
        super().make_release_tree(base_dir, filtered_files)

        dest = Path(base_dir)
        proto_src, proto_inc, decaf_root = _resolve_zig_sources()
        _copy_filtered_tree(proto_src, dest / "zig" / "src")
        _copy_filtered_tree(proto_inc, dest / "zig" / "include")
        _copy_filtered_tree(decaf_root / "src", dest / "zig" / "decaf448" / "src")
        _copy_filtered_tree(
            decaf_root / "include", dest / "zig" / "decaf448" / "include"
        )

        license_candidates = [PKG_ROOT / "LICENSE", PKG_ROOT.parent / "LICENSE"]
        for lic in license_candidates:
            if lic.is_file():
                lic_dst = dest / "LICENSE"
                if lic_dst.exists():
                    lic_dst.unlink()
                shutil.copy2(lic, lic_dst)
                break

        tests_src = PKG_ROOT / "tests"
        if tests_src.is_dir():
            tests_dst = dest / "tests"
            tests_dst.mkdir(parents=True, exist_ok=True)
            for py_test in sorted(tests_src.glob("test_*.py")):
                shutil.copy2(py_test, tests_dst / py_test.name)

            fixtures_dst = tests_dst / "fixtures"
            fixtures_dst.mkdir(parents=True, exist_ok=True)
            repo_root = PKG_ROOT.parent
            for src_vec, dst_name in (
                (
                    tests_src / "fixtures" / "rfc9496.txt",
                    "rfc9496.txt",
                ),
                (
                    repo_root / "rust" / "schnorr448" / "tests" / "rfc9496.txt",
                    "rfc9496.txt",
                ),
            ):
                if src_vec.is_file():
                    shutil.copy2(src_vec, fixtures_dst / dst_name)
                    break

            for src_prof, dst_name in (
                (tests_src / "fixtures" / "profile.txt", "profile.txt"),
                (repo_root / "tests" / "profile.txt", "profile.txt"),
            ):
                if src_prof.is_file():
                    shutil.copy2(src_prof, fixtures_dst / dst_name)
                    break


setup(
    cmdclass={
        "build_py": BuildPyWithZig,
        "bdist_wheel": BdistWheelPlatform,
        "sdist": SdistDereferenceZig,
    }
)

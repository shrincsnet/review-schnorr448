"""Shared library resolution and on-demand Zig compilation for ``schnorr448``."""

from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from typing import Tuple


def _shared_lib_candidates(name: str) -> Tuple[str, ...]:
    if sys.platform == "darwin":
        return (f"lib{name}.dylib",)
    if sys.platform == "win32":
        return (f"{name}.dll", f"lib{name}.dll")
    return (f"lib{name}.so",)


def _shared_lib_filename(name: str) -> str:
    return _shared_lib_candidates(name)[0]


def _find_prebuilt_lib(directory: Path, name: str, env_hint: str) -> Path:
    for candidate in _shared_lib_candidates(name):
        path = directory / candidate
        if path.is_file():
            return path
    expected = directory / _shared_lib_filename(name)
    raise FileNotFoundError(
        f"missing prebuilt shared library `{expected}` in {env_hint}"
    )


def _locate_zig_sources() -> Tuple[Path, Path, Path]:
    pkg_dir = Path(__file__).resolve().parent
    manifest_dir = pkg_dir.parent.parent
    zig_dir = manifest_dir / "zig"

    if (zig_dir / "src" / "c_api.zig").is_file():
        return (
            zig_dir / "src",
            zig_dir / "include",
            zig_dir / "decaf448",
        )

    repo_root = manifest_dir.parent
    if (repo_root / "src" / "c_api.zig").is_file():
        return (
            repo_root / "src",
            repo_root / "include",
            repo_root / "deps" / "decaf448.zig",
        )

    raise FileNotFoundError(f"missing bundled Zig sources under `{zig_dir}`")


def _hash_tree(hasher: "hashlib._Hash", label: str, root: Path) -> None:
    if not root.is_dir():
        return
    files = sorted(
        (p for p in root.rglob("*") if p.is_file() and p.suffix in {".zig", ".h"}),
        key=lambda p: p.relative_to(root).as_posix(),
    )
    for path in files:
        rel = path.relative_to(root).as_posix()
        stat = path.stat()
        hasher.update(f"{label}:{rel}:{stat.st_size}:{stat.st_mtime_ns}\n".encode("utf-8"))
        hasher.update(path.read_bytes())


def _compile_zig_shared_lib(
    zig_bin: str,
    staging_dir: Path,
    out_file: Path,
    zig_optimize: str,
    zig_target: str | None,
    module_args: list[str],
) -> None:
    local_cache = staging_dir / "zig-local-cache"
    global_cache = staging_dir / "zig-global-cache"
    local_cache.mkdir(parents=True, exist_ok=True)
    global_cache.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["ZIG_LOCAL_CACHE_DIR"] = str(local_cache)
    env["ZIG_GLOBAL_CACHE_DIR"] = str(global_cache)

    cmd = [
        zig_bin,
        "build-lib",
        "-dynamic",
        f"-O{zig_optimize}",
        f"-femit-bin={out_file}",
    ]
    if zig_target:
        cmd.extend(["-target", zig_target])
    if sys.platform != "win32":
        cmd.append("-fPIC")
    cmd.extend(module_args)

    try:
        proc = subprocess.run(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
        )
    except OSError as err:
        raise RuntimeError(
            f"failed to invoke Zig compiler `{zig_bin}` ({err}); install Zig 0.17.1+ "
            "(or set `ZIG=/path/to/zig`), or set `SCHNORR448_LIB_DIR` to prebuilt shared libraries"
        ) from err

    if proc.returncode != 0:
        stderr = proc.stderr.strip()
        raise RuntimeError(
            f"`{zig_bin} build-lib` failed with exit code {proc.returncode} while building "
            f"{out_file}: {stderr}"
        )


def _try_bundled_lib_dir() -> Tuple[Path, Path] | None:
    bundled_dir = Path(__file__).resolve().parent / "_lib"
    if not bundled_dir.is_dir():
        return None
    decaf_path = next(
        (
            bundled_dir / cand
            for cand in _shared_lib_candidates("decaf448")
            if (bundled_dir / cand).is_file()
        ),
        None,
    )
    proto_path = next(
        (
            bundled_dir / cand
            for cand in _shared_lib_candidates("schnorr448")
            if (bundled_dir / cand).is_file()
        ),
        None,
    )
    if decaf_path is not None and proto_path is not None:
        return decaf_path, proto_path
    return None


def resolve_shared_libraries() -> Tuple[Path, Path]:
    """Resolve paths to ``(libdecaf448, libschnorr448)`` shared libraries."""
    proto_dir_env = os.environ.get("SCHNORR448_LIB_DIR")
    if proto_dir_env:
        proto_dir = Path(proto_dir_env)
        decaf_dir_env = os.environ.get("DECAF448_LIB_DIR")
        decaf_dir = Path(decaf_dir_env) if decaf_dir_env else proto_dir
        proto_lib = _find_prebuilt_lib(proto_dir, "schnorr448", "SCHNORR448_LIB_DIR")
        decaf_lib = _find_prebuilt_lib(
            decaf_dir, "decaf448", "DECAF448_LIB_DIR / SCHNORR448_LIB_DIR"
        )
        return decaf_lib, proto_lib

    bundled = _try_bundled_lib_dir()
    if bundled is not None:
        return bundled

    proto_src, proto_include, decaf_root = _locate_zig_sources()
    proto_c_api = proto_src / "c_api.zig"
    if not proto_c_api.is_file():
        raise FileNotFoundError(f"missing `schnorr448` Zig sources under `{proto_src}`")

    decaf_src = decaf_root / "src"
    decaf_include = decaf_root / "include"
    decaf_c_api = decaf_src / "c_api.zig"
    decaf_mod_root = decaf_src / "root.zig"
    if not decaf_c_api.is_file() or not decaf_mod_root.is_file():
        raise FileNotFoundError(
            f"missing `decaf448.zig` sources under `{decaf_root}`; initialize the submodule "
            "with `git submodule update --init --recursive`"
        )

    zig_bin = os.environ.get("ZIG") or "zig"
    zig_optimize = os.environ.get("SCHNORR448_ZIG_OPTIMIZE") or "ReleaseFast"
    zig_target = os.environ.get("SCHNORR448_ZIG_TARGET") or None

    hasher = hashlib.sha256()
    hasher.update(
        f"platform={sys.platform}|machine={platform.machine()}|zig={zig_bin}|"
        f"opt={zig_optimize}|target={zig_target or ''}\n".encode("utf-8")
    )
    _hash_tree(hasher, "proto_src", proto_src)
    _hash_tree(hasher, "proto_inc", proto_include)
    _hash_tree(hasher, "decaf_src", decaf_src)
    _hash_tree(hasher, "decaf_inc", decaf_include)
    digest = hasher.hexdigest()[:16]

    uid = getattr(os, "getuid", lambda: 0)()
    cache_dir = Path(tempfile.gettempdir()) / f"schnorr448_py_ffi_{uid}_{digest}"
    decaf_out = cache_dir / _shared_lib_filename("decaf448")
    proto_out = cache_dir / _shared_lib_filename("schnorr448")

    if decaf_out.is_file() and proto_out.is_file():
        return decaf_out, proto_out

    cache_dir.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(tempfile.mkdtemp(prefix=".zig_build_", dir=str(cache_dir)))
    try:
        tmp_decaf = staging_dir / decaf_out.name
        tmp_proto = staging_dir / proto_out.name

        _compile_zig_shared_lib(
            zig_bin=zig_bin,
            staging_dir=staging_dir,
            out_file=tmp_decaf,
            zig_optimize=zig_optimize,
            zig_target=zig_target,
            module_args=[f"-Mroot={decaf_c_api}"],
        )
        _compile_zig_shared_lib(
            zig_bin=zig_bin,
            staging_dir=staging_dir,
            out_file=tmp_proto,
            zig_optimize=zig_optimize,
            zig_target=zig_target,
            module_args=[
                "--dep",
                "decaf448",
                f"-Mroot={proto_c_api}",
                f"-Mdecaf448={decaf_mod_root}",
            ],
        )

        if not decaf_out.is_file():
            os.replace(tmp_decaf, decaf_out)
        if not proto_out.is_file():
            os.replace(tmp_proto, proto_out)
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)

    return decaf_out, proto_out


def load_shared_libraries() -> Tuple[ctypes.CDLL, ctypes.CDLL]:
    """Load and return ``(libdecaf448, libschnorr448)`` ``ctypes.CDLL`` handles."""
    decaf_path, proto_path = resolve_shared_libraries()
    decaf_lib = ctypes.CDLL(str(decaf_path))
    proto_lib = ctypes.CDLL(str(proto_path))
    return decaf_lib, proto_lib

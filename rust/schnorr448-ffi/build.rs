#![allow(missing_docs)]

use std::{
    env,
    path::{Path, PathBuf},
    process::Command,
};

fn static_lib_filename(name: &str, target_env: &str) -> String {
    if target_env == "msvc" {
        format!("{name}.lib")
    } else {
        format!("lib{name}.a")
    }
}

fn cargo_target_to_zig(target: &str) -> (String, Option<&'static str>) {
    let arch_cfg = env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH");
    let os_cfg = env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS");
    let env_cfg = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let (arch, cpu) = if target.starts_with("thumbv6m-") {
        ("thumb", Some("cortex_m0"))
    } else if target.starts_with("thumbv7m-") {
        ("thumb", Some("cortex_m3"))
    } else if target.starts_with("thumbv7em-") {
        ("thumb", Some("cortex_m4"))
    } else if target.starts_with("thumbv8m.base-") {
        ("thumb", Some("cortex_m23"))
    } else if target.starts_with("thumbv8m.main-") {
        ("thumb", Some("cortex_m33"))
    } else {
        (arch_cfg.as_str(), None)
    };

    let os = match os_cfg.as_str() {
        "macos" => "macos",
        "ios" => "ios",
        "tvos" => "tvos",
        "watchos" => "watchos",
        "visionos" => "visionos",
        "linux" | "android" => "linux",
        "windows" => "windows",
        "freebsd" => "freebsd",
        "netbsd" => "netbsd",
        "openbsd" => "openbsd",
        "dragonfly" => "dragonfly",
        "wasi" => "wasi",
        "none" | "unknown" => "freestanding",
        other => other,
    };

    let abi = if os_cfg == "android" {
        if arch_cfg == "arm" {
            "androideabi"
        } else {
            "android"
        }
    } else if !env_cfg.is_empty() {
        env_cfg.as_str()
    } else if target.ends_with("-eabihf") {
        "eabihf"
    } else if target.ends_with("-eabi") {
        "eabi"
    } else if os == "freestanding" {
        "none"
    } else {
        ""
    };

    let triple = if abi.is_empty() {
        format!("{arch}-{os}")
    } else {
        format!("{arch}-{os}-{abi}")
    };
    (triple, cpu)
}

fn emit_rerun_zig_tree(dir: &Path) {
    println!("cargo:rerun-if-changed={}", dir.display());
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                println!("cargo:rerun-if-changed={}", path.display());
            } else if path.is_dir() {
                emit_rerun_zig_tree(&path);
            }
        }
    }
}

fn compile_zig_static_lib(
    zig_bin: &str,
    out_dir: &Path,
    out_file: &Path,
    zig_optimize: &str,
    zig_target: Option<&(String, Option<&'static str>)>,
    use_pic: bool,
    module_args: &[String],
) {
    let local_cache = out_dir.join("zig-local-cache");
    let global_cache = out_dir.join("zig-global-cache");

    let mut cmd = Command::new(zig_bin);
    cmd.env("ZIG_LOCAL_CACHE_DIR", &local_cache)
        .env("ZIG_GLOBAL_CACHE_DIR", &global_cache)
        .arg("build-lib")
        .arg("-static")
        .arg(format!("-O{zig_optimize}"))
        .arg(format!("-femit-bin={}", out_file.display()));

    if let Some((triple, cpu)) = zig_target {
        cmd.arg("-target").arg(triple);
        if let Some(cpu_model) = cpu {
            cmd.arg("-mcpu").arg(cpu_model);
        }
    }
    if use_pic {
        cmd.arg("-fPIC");
    }
    cmd.args(module_args);

    let status = cmd.status().unwrap_or_else(|err| {
        panic!(
            "failed to invoke Zig compiler `{zig_bin}` ({err}); install Zig 0.17.1+ \
             (or set `ZIG=/path/to/zig`), or set `SCHNORR448_LIB_DIR` to prebuilt archives"
        )
    });
    if !status.success() {
        panic!(
            "`{zig_bin} build-lib` failed with status {status} while building {}",
            out_file.display()
        );
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=SCHNORR448_LIB_DIR");
    println!("cargo:rerun-if-env-changed=DECAF448_LIB_DIR");
    println!("cargo:rerun-if-env-changed=SCHNORR448_ZIG_OPTIMIZE");
    println!("cargo:rerun-if-env-changed=SCHNORR448_ZIG_TARGET");
    println!("cargo:rerun-if-env-changed=ZIG");

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let zig_dir = manifest_dir.join("zig");
    let (proto_src, proto_include, decaf_root) = if zig_dir.join("src").join("c_api.zig").is_file()
    {
        (
            zig_dir.join("src"),
            zig_dir.join("include"),
            zig_dir.join("decaf448"),
        )
    } else if let Some(repo_root) = manifest_dir.parent().and_then(Path::parent) {
        (
            repo_root.join("src"),
            repo_root.join("include"),
            repo_root.join("deps").join("decaf448.zig"),
        )
    } else {
        panic!("missing bundled Zig sources under `{}`", zig_dir.display());
    };
    let decaf_include = decaf_root.join("include");

    println!("cargo:include={}", proto_include.display());
    println!("cargo:decaf448_include={}", decaf_include.display());

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let proto_filename = static_lib_filename("schnorr448", &target_env);
    let decaf_filename = static_lib_filename("decaf448", &target_env);

    // Path 1: Link prebuilt static archives if `SCHNORR448_LIB_DIR` is provided.
    if let Some(proto_dir_os) = env::var_os("SCHNORR448_LIB_DIR") {
        let proto_dir = PathBuf::from(proto_dir_os);
        let decaf_dir = env::var_os("DECAF448_LIB_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| proto_dir.clone());

        let proto_archive = proto_dir.join(&proto_filename);
        let decaf_archive = decaf_dir.join(&decaf_filename);
        if !proto_archive.is_file() {
            panic!(
                "missing prebuilt protocol archive `{}` in SCHNORR448_LIB_DIR",
                proto_archive.display()
            );
        }
        if !decaf_archive.is_file() {
            panic!(
                "missing prebuilt core archive `{}` in DECAF448_LIB_DIR / SCHNORR448_LIB_DIR",
                decaf_archive.display()
            );
        }

        println!("cargo:rerun-if-changed={}", proto_archive.display());
        println!("cargo:rerun-if-changed={}", decaf_archive.display());
        println!("cargo:lib_dir={}", proto_dir.display());
        println!("cargo:rustc-link-search=native={}", proto_dir.display());
        if decaf_dir != proto_dir {
            println!("cargo:rustc-link-search=native={}", decaf_dir.display());
        }
        println!("cargo:rustc-link-lib=static=schnorr448");
        println!("cargo:rustc-link-lib=static=decaf448");
        return;
    }

    // Path 2: Compile freestanding Zig archives directly into Cargo's `OUT_DIR`.
    let proto_c_api = proto_src.join("c_api.zig");
    if !proto_c_api.is_file() {
        panic!(
            "missing `schnorr448` Zig sources under `{}`",
            proto_src.display()
        );
    }
    let decaf_c_api = decaf_root.join("src").join("c_api.zig");
    let decaf_mod_root = decaf_root.join("src").join("root.zig");
    if !decaf_c_api.is_file() || !decaf_mod_root.is_file() {
        panic!(
            "missing `decaf448.zig` sources under `{}`; initialize the submodule with \
             `git submodule update --init --recursive`",
            decaf_root.display()
        );
    }

    emit_rerun_zig_tree(&proto_src);
    emit_rerun_zig_tree(&proto_include);
    emit_rerun_zig_tree(&decaf_root.join("src"));
    emit_rerun_zig_tree(&decaf_include);

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let zig_bin = env::var("ZIG").unwrap_or_else(|_| "zig".to_string());

    // Default to a release mode to avoid Zig Debug panic/stack-trace runtime
    // dependencies on freestanding targets. Optimization alone gives no
    // constant-time guarantee.
    let opt_level = env::var("OPT_LEVEL").unwrap_or_default();
    let zig_optimize = env::var("SCHNORR448_ZIG_OPTIMIZE").unwrap_or_else(|_| {
        if opt_level == "s" || opt_level == "z" {
            "ReleaseSmall".to_string()
        } else {
            "ReleaseFast".to_string()
        }
    });

    let host = env::var("HOST").expect("HOST");
    let target = env::var("TARGET").expect("TARGET");
    let zig_target = if let Ok(explicit_target) = env::var("SCHNORR448_ZIG_TARGET") {
        Some((explicit_target, None))
    } else if host != target {
        Some(cargo_target_to_zig(&target))
    } else {
        None
    };

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let use_pic = target_os != "windows"
        && target_os != "none"
        && target_os != "unknown"
        && target_arch != "wasm32"
        && target_arch != "wasm64";

    let decaf_out = out_dir.join(&decaf_filename);
    compile_zig_static_lib(
        &zig_bin,
        &out_dir,
        &decaf_out,
        &zig_optimize,
        zig_target.as_ref(),
        use_pic,
        &[format!("-Mroot={}", decaf_c_api.display())],
    );

    let proto_out = out_dir.join(&proto_filename);
    compile_zig_static_lib(
        &zig_bin,
        &out_dir,
        &proto_out,
        &zig_optimize,
        zig_target.as_ref(),
        use_pic,
        &[
            "--dep".to_string(),
            "decaf448".to_string(),
            format!("-Mroot={}", proto_c_api.display()),
            format!("-Mdecaf448={}", decaf_mod_root.display()),
        ],
    );

    println!("cargo:lib_dir={}", out_dir.display());
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=schnorr448");
    println!("cargo:rustc-link-lib=static=decaf448");
}

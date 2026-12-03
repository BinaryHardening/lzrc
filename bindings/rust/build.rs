use std::env;
use std::path::PathBuf;
use std::process::Command;

fn find_library(start: &PathBuf, names: &[&str]) -> Option<PathBuf> {
    let mut dirs = vec![
        start.join("build").join("Release"),
        start.join("build"),
        start.join("build").join("lib"),
    ];
    if let Ok(dir) = env::var("LZRC_LIBRARY_DIR") {
        dirs.insert(0, PathBuf::from(dir));
    }
    for dir in dirs {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn build_native(root: &PathBuf, names: &[&str]) {
    if find_library(root, names).is_some() {
        return;
    }
    let build = root.join("build");
    let status = Command::new("cmake")
        .arg("-S")
        .arg(root)
        .arg("-B")
        .arg(&build)
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .status()
        .expect("cmake is required to build LZRC-MLKEM");
    assert!(status.success(), "cmake configure failed");
    let status = Command::new("cmake")
        .arg("--build")
        .arg(&build)
        .arg("--config")
        .arg("Release")
        .status()
        .expect("cmake is required to build LZRC-MLKEM");
    assert!(status.success(), "cmake build failed");
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let use_shared_windows = target_os == "windows" && target_env == "gnu";

    let candidates: &[&str] = if use_shared_windows {
        &["lzrc.dll", "lzrc.lib", "liblzrc.dll.a"]
    } else if target_os == "windows" {
        &["lzrc_static.lib"]
    } else {
        &["liblzrc_static.a"]
    };

    build_native(&root, candidates);
    let library = find_library(&root, candidates).expect("lzrc native library was not built");
    let canonical = library
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap_or_else(|_| library.parent().unwrap().to_path_buf());
    let dir = canonical.display().to_string();
    let dir = dir.strip_prefix(r"\\?\").unwrap_or(&dir).replace('\\', "/");
    println!("cargo:rustc-link-search=native={}", dir);
    if use_shared_windows {
        println!("cargo:rustc-link-lib=dylib=lzrc");
    } else {
        println!("cargo:rustc-link-lib=static=lzrc_static");
        if target_os == "windows" {
            println!("cargo:rustc-link-lib=dylib=bcrypt");
            println!("cargo:rustc-link-lib=dylib=ws2_32");
        } else if target_os == "macos" {
            println!("cargo:rustc-link-lib=dylib=c++");
        } else {
            println!("cargo:rustc-link-lib=dylib=stdc++");
            println!("cargo:rustc-link-lib=dylib=pthread");
        }
    }
    println!("cargo:rerun-if-env-changed=LZRC_LIBRARY_DIR");
}

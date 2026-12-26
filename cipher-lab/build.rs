#[path = "build_support/profile.rs"]
mod profile;

use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo::rerun-if-changed=profile.toml");
    println!("cargo::rerun-if-changed=profile.lock");
    println!("cargo::rerun-if-changed=build_support/profile.rs");
    let source = fs::read_to_string("profile.toml").expect("cannot read profile.toml");
    let lock = fs::read_to_string("profile.lock").expect("cannot read profile.lock");
    let generated = profile::compile(&source, &lock).unwrap_or_else(|e| panic!("{e}"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    fs::write(out.join("profile.rs"), generated).expect("cannot write generated profile");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo::rustc-link-arg-bins=/Brepro");
    }
}

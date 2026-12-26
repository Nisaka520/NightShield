use std::path::PathBuf;
fn main() {
    let lib = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap()).join(".build/native");
    println!("cargo:rerun-if-changed={}", lib.display());
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=argon2");
    println!("cargo:rustc-link-lib=static=sodium");
    println!("cargo:rustc-link-lib=bcrypt");
    println!("cargo:rustc-link-lib=advapi32");
}

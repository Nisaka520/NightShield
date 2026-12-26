//! 构建时校验并生成的公开参数。两个程序共享常量，各自实现容器解析。
include!(concat!(env!("OUT_DIR"), "/profile.rs"));

pub fn print_profile() {
    let id = std::str::from_utf8(PROFILE).expect("validated ASCII profile");
    println!("{id} {PROFILE_FINGERPRINT}");
}

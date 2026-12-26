//! MSVC 链接器可直接使用的图标资源（16~256px 七档尺寸），无需额外构建依赖。
#[path = "src/icon.rs"]
mod icon;

fn resource(bytes: &mut Vec<u8>, kind: u16, name: u16, body: &[u8]) {
    bytes.extend((body.len() as u32).to_le_bytes());
    bytes.extend(32u32.to_le_bytes());
    for v in [
        0xffff,
        kind,
        0xffff,
        name,
        0,
        0,
        if kind == 0 { 0 } else { 0x1030 },
        0,
        0,
        0,
        0,
        0,
    ] {
        bytes.extend(v.to_le_bytes());
    }
    bytes.extend(body);
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}
fn main() {
    println!("cargo:rerun-if-changed=src/icon.rs");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo:rustc-link-arg-bin=nightshield-gui=/DEBUG:NONE");
    }
    const SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];
    let mut blob = Vec::new();
    resource(&mut blob, 0, 0, &[]);
    let mut group = vec![0, 0, 1, 0, SIZES.len() as u8, 0];
    for (index, n) in SIZES.into_iter().enumerate() {
        let stride = n.div_ceil(32) * 4;
        let mut dib = Vec::new();
        for word in [40, n, n * 2, 0x00200001, 0, n * n * 4, 0, 0, 0, 0] {
            dib.extend(word.to_le_bytes());
        }
        let rgba = icon::shield_pixels(n);
        for row in rgba.chunks_exact(n as usize * 4).rev() {
            for px in row.as_chunks::<4>().0 {
                dib.extend([px[2], px[1], px[0], px[3]]);
            }
        }
        // Keep a matching one-bit AND mask for shell views that ignore alpha.
        for row in rgba.chunks_exact(n as usize * 4).rev() {
            let mut mask = vec![0u8; stride as usize];
            for (x, px) in row.as_chunks::<4>().0.iter().enumerate() {
                if px[3] < 128 {
                    mask[x / 8] |= 0x80 >> (x % 8);
                }
            }
            dib.extend(mask);
        }
        let id = index as u16 + 1;
        resource(&mut blob, 3, id, &dib);
        let dim = if n >= 256 { 0u8 } else { n as u8 };
        group.extend([dim, dim, 0, 0, 1, 0, 32, 0]);
        group.extend((dib.len() as u32).to_le_bytes());
        group.extend(id.to_le_bytes());
    }
    resource(&mut blob, 14, 1, &group);
    let res = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("shield.res");
    std::fs::write(&res, blob).unwrap();
    println!("cargo:rustc-link-arg-bin=nightshield-gui={}", res.display());
}

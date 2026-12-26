//! Does not use the reader, its layout constants, or its native crypto bindings.
use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder, Version};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;
pub const LOW: u32 = 65536;
pub const HIGH: u32 = 262144;
pub const B: usize = 1048576;
pub const PASSWORD: &str = " test-only-password 龙e\u{301} ";
pub const TITLES: [&str; 3] = ["当前", "历史二", "历史一"];
pub const VALUES: [&str; 3] = [
    "test-only-value-3",
    "test-only-value-2",
    "test-only-value-1",
];
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    getrandom::fill(&mut out).unwrap();
    out
}
pub fn seed(i: usize) -> [u8; 20] {
    std::array::from_fn(|n| (i + n) as u8)
}
pub fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}
fn text(v: &mut Vec<u8>, s: &str) {
    v.extend((s.len() as u32).to_le_bytes());
    v.extend(s.as_bytes())
}
pub fn vault(empty: bool) -> Vec<u8> {
    let mut v = b"VDB1".to_vec();
    v.extend(random::<16>());
    v.extend(7u64.to_le_bytes());
    v.extend(u32::from(!empty).to_le_bytes());
    if !empty {
        v.extend(random::<16>());
        v.extend(11u64.to_le_bytes());
        for (i, time) in [12u64, 16, 13].into_iter().enumerate() {
            if i == 1 {
                v.push(2)
            }
            v.extend(time.to_le_bytes());
            for field in [
                TITLES[i],
                "合成测试",
                VALUES[i],
                "https://example.invalid/",
                "e\u{301}\n\x1b[31m\u{202e}",
                "实验",
            ] {
                text(&mut v, field)
            }
            v.push(2);
            text(&mut v, "a");
            text(&mut v, "标签");
            v.extend([1, 1 + i as u8, 8, 30, 0, 20]);
            v.extend(seed(i));
        }
    }
    v
}
pub fn package(records: &[(u8, &str, &[u8])]) -> Vec<u8> {
    let mut v = b"PKG1".to_vec();
    v.extend([records[0].0, 0, 0, 0]);
    v.extend((records.len() as u32).to_le_bytes());
    for &(kind, path, data) in records {
        v.extend([kind, 0]);
        v.extend((path.len() as u16).to_le_bytes());
        v.extend((data.len() as u64).to_le_bytes());
        v.extend(path.as_bytes());
        v.extend(data);
    }
    v
}
pub fn seal(
    archive: bool,
    plain: &[u8],
    mem: u32,
    factor: Option<&[u8; 32]>,
    carry: bool,
) -> Vec<u8> {
    let magic = if archive { b"USBENC01" } else { b"USBVLT01" };
    let mut h = magic.to_vec();
    h.extend([1, 0, 80, 0, 1, 19, 1, u8::from(factor.is_some())]);
    for num in [mem, 3, 4, if archive { 1048576 } else { 0 }] {
        h.extend(num.to_le_bytes())
    }
    let (salt, mut n) = loop {
        let s = random::<16>();
        let nonce = random::<24>();
        if (!carry || nonce[0] == 255) && nonce[23] < 255 {
            break (s, nonce);
        }
    };
    h.extend(salt);
    h.extend(n);
    h.extend((plain.len() as u64).to_le_bytes());
    assert_eq!(h.len(), 80);
    let mut dk = Zeroizing::new([0u8; 32]);
    {
        let params = ParamsBuilder::new()
            .m_cost(mem)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(AssociatedData::new(magic).unwrap())
            .build()
            .unwrap();
        let mut work = Zeroizing::new(vec![Block::default(); params.block_count()]);
        let kdf = Argon2::new_with_secret(
            factor.map_or(&[], |s| s.as_slice()),
            Algorithm::Argon2id,
            Version::V0x13,
            params,
        )
        .unwrap();
        kdf.hash_password_into_with_memory(PASSWORD.as_bytes(), &salt, &mut dk[..], &mut work[..])
            .unwrap();
    }
    let cipher = XChaCha20Poly1305::new_from_slice(&dk[..]).unwrap();
    let mut file = h.clone();
    let mut blocks = plain
        .chunks(if archive { B } else { plain.len() })
        .enumerate()
        .peekable();
    while let Some((i, block)) = blocks.next() {
        let mut aad = h.clone();
        if archive {
            aad.extend((i as u64).to_le_bytes());
            aad.extend((block.len() as u32).to_le_bytes());
            aad.extend([u8::from(blocks.peek().is_none()), 0, 0, 0]);
            file.extend(&aad[80..]);
        }
        let mut buf = block.to_vec();
        let tag = cipher
            .encrypt_inout_detached(&XNonce::from(n), &aad, buf.as_mut_slice().into())
            .unwrap();
        file.extend(buf);
        file.extend(tag);
        if blocks.peek().is_some() {
            for b in &mut n {
                *b = b.wrapping_add(1);
                if *b != 0 {
                    break;
                }
            }
        }
    }
    file
}

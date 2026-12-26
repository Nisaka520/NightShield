use crate::{
    Fail,
    codec::{self, Packet},
};
use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};
use std::{fmt::Write as _, io::Write};
use zeroize::Zeroizing;

type Text = Zeroizing<String>;

fn qr<'a>(data: &str, out: &'a mut [u8]) -> Result<QrCode<'a>, Fail> {
    let mut work = Zeroizing::new([0u8; 4096]);
    QrCode::encode_text(
        data,
        &mut work[..],
        out,
        QrCodeEcc::High,
        Version::MIN,
        Version::MAX,
        None,
        false,
    )
    .map_err(|_| "QR encoding failed")
}

fn label(packet: &Packet) -> String {
    match packet {
        Packet::Whole(_) => "WHOLE / KEEP SEALED".into(),
        Packet::Part(s) => format!("SHARE {} OF {} / NEED {}", s.x, s.n, s.m),
    }
}

pub fn screen(packet: &Packet) -> Result<(), Fail> {
    let raw = codec::pack(packet);
    let mut buf = Zeroizing::new([0u8; 4096]);
    let code = qr(&codec::qr_text(&raw), &mut buf[..])?;
    let size = code.size();
    let words = codec::words(&raw);
    let mut out = std::io::stdout().lock();
    let error = |_| "Terminal unavailable";
    writeln!(out, "\n{}   /   UV1   /   QR-H", label(packet)).map_err(error)?;
    for (i, word) in words.split_ascii_whitespace().enumerate() {
        write!(
            out,
            "{:02} {word:<12}{}",
            i + 1,
            if i % 5 == 4 { "\n" } else { " " }
        )
        .map_err(error)?;
    }
    writeln!(
        out,
        "\nUse a light background, at least {} columns.",
        (size + 8) * 2
    )
    .map_err(error)?;
    for y in -4..size + 4 {
        write!(out, "\x1b[30;107m").map_err(error)?;
        for x in -4..size + 4 {
            out.write_all(if code.get_module(x, y) {
                "██".as_bytes()
            } else {
                b"  "
            })
            .map_err(error)?;
        }
        writeln!(out, "\x1b[0m").map_err(error)?;
    }
    out.flush().map_err(error)
}

// Only for an expressly requested FINAL document on a dedicated offline medium.
// No web fonts, links, external resources, scripts, HTML or intermediate files.
pub fn svg(packet: &Packet) -> Result<Text, Fail> {
    let raw = codec::pack(packet);
    let mut buf = Zeroizing::new([0u8; 4096]);
    let code = qr(&codec::qr_text(&raw), &mut buf[..])?;
    let size = code.size();
    let mut out = Zeroizing::new(String::with_capacity(160_000));
    writeln!(out, r#"<svg xmlns="http://www.w3.org/2000/svg" width="180mm" height="238mm" viewBox="0 0 900 1190">
<rect width="900" height="1190" fill="white"/>
<text x="45" y="55" font-family="sans-serif" font-size="25">UV1  /  {1}  /  QR-H</text>
<svg x="175" y="85" width="550" height="550" viewBox="-4 -4 {0} {0}" shape-rendering="crispEdges">"#,
        size+8, label(packet)).unwrap();
    for y in 0..size {
        for x in 0..size {
            if code.get_module(x, y) {
                writeln!(out, r#"<rect x="{x}" y="{y}" width="1" height="1"/>"#).unwrap();
            }
        }
    }
    out.push_str("</svg><g font-family=\"monospace\" font-size=\"19\">\n");
    for (i, word) in codec::words(&raw).split_ascii_whitespace().enumerate() {
        writeln!(
            out,
            r#"<text x="{}" y="{}">{:02} {word}</text>"#,
            45 + (i / 12) * 280,
            680 + (i % 12) * 36,
            i + 1
        )
        .unwrap();
    }
    out.push_str("</g><text x=\"45\" y=\"1155\" font-size=\"18\">OFFLINE ONLY   /   Never share or scan online   /   Keep separate from vault</text></svg>");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_qr_decode_after_damage() {
        let sample = crate::sample();
        let share = crate::shamir::split(&sample, 2, 3).unwrap().remove(0);
        for packet in [Packet::Whole(sample), Packet::Part(share)] {
            let bytes = codec::pack(&packet);
            let mut buf = Zeroizing::new([0u8; 4096]);
            let code = qr(&codec::qr_text(&bytes), &mut buf[..]).unwrap();
            let size = code.size();
            let side = ((size + 8) * 6) as usize;
            let mut pixels = Zeroizing::new(vec![255u8; side * side]);
            for y in 0..size {
                for x in 0..size {
                    // Invert all pixels of a 3 x 3 module region, away from finders.
                    let damage = (12..15).contains(&x) && (12..15).contains(&y);
                    if code.get_module(x, y) ^ damage {
                        for row in (y + 4) * 6..(y + 5) * 6 {
                            let i = row as usize * side + ((x + 4) * 6) as usize;
                            pixels[i..i + 6].fill(0);
                        }
                    }
                }
            }
            let mut decoder = quircs::Quirc::default();
            let found = decoder
                .identify(side, side, &pixels)
                .next()
                .unwrap()
                .unwrap();
            let data = found.decode().unwrap();
            assert!(matches!(data.ecc_level, quircs::EccLevel::H));
            let scanned = Zeroizing::new(data.payload);
            let restored = codec::decode(std::str::from_utf8(&scanned).unwrap()).unwrap();
            assert!(codec::pack(&restored) == bytes);
            assert!(svg(&packet).unwrap().ends_with("</svg>"));
        }
    }
}

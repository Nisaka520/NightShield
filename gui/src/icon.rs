//! 运行时 SDF 抗锯齿「黑金保险箱徽章」图标生成器（零外部图片资源，支持 2×2 超采样）。

const SHIELD_PTS: [(f32, f32); 16] = [
    (0.0, 22.0),
    (12.5, 24.8),
    (24.5, 28.2),
    (34.0, 32.5),
    (34.8, 51.0),
    (31.8, 69.0),
    (24.0, 85.0),
    (12.0, 98.5),
    (0.0, 105.5),
    (-12.0, 98.5),
    (-24.0, 85.0),
    (-31.8, 69.0),
    (-34.8, 51.0),
    (-34.0, 32.5),
    (-24.5, 28.2),
    (-12.5, 24.8),
];

/// 到圆润凸多边形（屏幕坐标 y 向下、顺时针顶点）的精确有符号距离。
fn sd_rounded_shield(u: f32, v: f32, radius: f32) -> f32 {
    let mut min_d2 = f32::INFINITY;
    let mut inside = true;
    for i in 0..SHIELD_PTS.len() {
        let a = SHIELD_PTS[i];
        let b = SHIELD_PTS[(i + 1) % SHIELD_PTS.len()];
        let ex = b.0 - a.0;
        let ey = b.1 - a.1;
        let wx = u - a.0;
        let wy = v - a.1;
        if ex * wy - ey * wx < 0.0 {
            inside = false;
        }
        let denom = ex * ex + ey * ey;
        let t = ((wx * ex + wy * ey) / denom).clamp(0.0, 1.0);
        let dx = wx - ex * t;
        let dy = wy - ey * t;
        min_d2 = min_d2.min(dx * dx + dy * dy);
    }
    let dist = min_d2.sqrt();
    (if inside { -dist } else { dist }) - radius
}

/// 超椭圆（Squircle）圆角矩形 SDF，中心位于 (u, v) = (0, 0)。
fn sd_rounded_box(u: f32, v: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = u.abs() - (bx - r);
    let qy = v.abs() - (by - r);
    let mx = qx.max(0.0);
    let my = qy.max(0.0);
    (mx * mx + my * my).sqrt() + qx.max(qy).min(0.0) - r
}

/// 等腰梯形 SDF（py 向上为正；r1 为底半宽，r2 为顶半宽，he 为半高）。
fn sd_trapezoid(px: f32, py: f32, r1: f32, r2: f32, he: f32) -> f32 {
    let px = px.abs();
    let k1x = r2;
    let k1y = he;
    let k2x = r2 - r1;
    let k2y = 2.0 * he;
    let cap_r = if py < 0.0 { r1 } else { r2 };
    let cax = (px - cap_r).max(0.0);
    let cay = py.abs() - he;
    let dot_k2 = k2x * k2x + k2y * k2y;
    let t = (((k1x - px) * k2x + (k1y - py) * k2y) / dot_k2).clamp(0.0, 1.0);
    let cbx = px - k1x + k2x * t;
    let cby = py - k1y + k2y * t;
    let s = if cbx < 0.0 && cay < 0.0 { -1.0 } else { 1.0 };
    s * (cax * cax + cay * cay).min(cbx * cbx + cby * cby).sqrt()
}

/// 居中钥匙孔（圆头 + 微圆角梯形）SDF。
fn sd_keyhole(u: f32, v: f32, scale_k: f32) -> f32 {
    let su = u / scale_k;
    let sv = (v - 61.5) / scale_k;
    let d_circle = (su * su + (sv + 8.5) * (sv + 8.5)).sqrt() - 9.8;
    let d_trap = sd_trapezoid(su, -(sv - 8.5), 7.8, 4.3, 10.2) - 1.1;
    d_circle.min(d_trap) * scale_k
}

#[inline]
fn coverage(d: f32, aa: f32) -> f32 {
    let t = ((0.5 * aa - d) / aa).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

#[inline]
fn mix3(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

/// 香槟金金属流光渐变：左上高光 `#F7DC9A` → 主香槟金 `#DFB468` → 右下古铜金 `#9A6F26`。
#[inline]
fn champagne_gold(u: f32, v: f32) -> [f32; 3] {
    const HI: [f32; 3] = [247.0, 220.0, 154.0]; // #F7DC9A
    const MID: [f32; 3] = [223.0, 180.0, 104.0]; // #DFB468
    const LO: [f32; 3] = [154.0, 111.0, 38.0]; // #9A6F26
    let t = (((u + 44.0) * 0.62 + (v - 16.0) * 0.78) / 118.0).clamp(0.0, 1.0);
    if t < 0.48 {
        mix3(HI, MID, t / 0.48)
    } else {
        mix3(MID, LO, (t - 0.48) / 0.52)
    }
}

/// 在 128×128 虚拟画布上对单点采样黑金保险箱徽章，返回预乘前 `[r, g, b, a]`（0.0..=1.0）。
fn sample_badge(u: f32, v: f32, aa: f32, small: bool) -> [f32; 4] {
    // 底层轻微深影
    let d_shadow = sd_rounded_box(u, v - 66.5, 57.5, 57.5, 22.0);
    let shadow_alpha = coverage(d_shadow, aa.max(2.6)) * 0.34;

    // 外底牌：哑光黑曜超椭圆
    let d_tile = sd_rounded_box(u, v - 64.0, 58.0, 58.0, 22.0);
    let tile_cov = coverage(d_tile, aa);

    let mut rgb = [0.0_f32; 3];
    let mut alpha = shadow_alpha;

    if tile_cov > 0.0 {
        let g_t = (v / 128.0).clamp(0.0, 1.0);
        let tile_top = [23.0, 28.0, 38.0]; // #171C26
        let tile_bot = [12.0, 15.0, 22.0]; // #0C0F16
        let mut base = mix3(tile_top, tile_bot, g_t);

        // 顶部柔和微光晕
        let radial = ((u * u + (v - 24.0) * (v - 24.0)).sqrt() / 76.0).clamp(0.0, 1.0);
        let glow = (1.0 - radial) * (1.0 - radial) * 0.085;
        base = mix3(base, [223.0, 180.0, 104.0], glow);

        // 底牌暗香槟金描边
        let rim_w = 1.8;
        let rim_cov = 1.0 - coverage(d_tile + rim_w, aa);
        let rim_col = mix3(
            [102.0, 80.0, 44.0],
            [184.0, 146.0, 80.0],
            (1.0 - g_t) * 0.65,
        );
        base = mix3(base, rim_col, rim_cov * if small { 0.42 } else { 0.92 });

        // 立体双面黑金盾
        let outer_r = 3.8;
        let d_shield = sd_rounded_shield(u, v, outer_r);
        let sh_shadow = coverage(sd_rounded_shield(u, v - 2.6, outer_r), aa.max(2.0)) * 0.42;
        base = mix3(base, [4.0, 6.0, 9.0], sh_shadow);

        let sh_cov = coverage(d_shield, aa);
        if sh_cov > 0.0 {
            let border_w = if small { 9.0 } else { 6.6 };
            let inner_cov = coverage(d_shield + border_w, aa);
            let mut gold = champagne_gold(u, v);
            if small {
                gold = mix3(gold, [240.0, 199.0, 127.0], 0.42);
            }

            // 左右双斜切折面
            let facet_t = ((u + 0.8) / 1.6).clamp(0.0, 1.0);
            let left_face = mix3([22.0, 27.0, 38.0], [14.0, 18.0, 26.0], (v - 20.0) / 88.0);
            let right_face = mix3([36.0, 43.0, 58.0], [22.0, 27.0, 39.0], (v - 20.0) / 88.0);
            let mut sh_col = mix3(left_face, right_face, facet_t);

            // 顶部柔光月牙反光
            let sheen_band = ((1.0 - ((v - 34.0) / 22.0).abs()).clamp(0.0, 1.0)).powf(2.0);
            let sheen_side = (1.0 - (u.abs() / 36.0).clamp(0.0, 1.0)).clamp(0.0, 1.0);
            sh_col = mix3(
                sh_col,
                [247.0, 220.0, 154.0],
                sheen_band * sheen_side * 0.14,
            );

            // 中轴暖金暗棱
            if !small {
                let spine_cov = coverage(u.abs() - 0.55, aa);
                sh_col = mix3(sh_col, [160.0, 126.0, 66.0], spine_cov * 0.24);
                // A subpixel bevel blurs the outline at notification sizes.
                let bevel_d = (d_shield + border_w + 1.8).abs() - 0.55;
                let bevel_cov = coverage(bevel_d, aa) * 0.30;
                sh_col = mix3(sh_col, [247.0, 220.0, 154.0], bevel_cov);
            }

            // 居中凹槽钥匙孔
            let key_scale = if small { 1.16 } else { 1.0 };
            let d_key = sd_keyhole(if small { u * 0.84 } else { u }, v, key_scale);
            let recess_cov = coverage(d_key - (if small { 1.8 } else { 1.3 }), aa);
            let key_cov = coverage(d_key, aa);
            sh_col = mix3(sh_col, [6.0, 8.0, 12.0], recess_cov * 0.88);
            let key_gold = mix3(
                gold,
                [247.0, 220.0, 154.0],
                (1.0 - (v - 42.0) / 42.0).clamp(0.0, 0.45),
            );
            sh_col = mix3(sh_col, key_gold, key_cov);

            // 合成金色盾框
            let border_mix = 1.0 - inner_cov;
            sh_col = mix3(sh_col, gold, border_mix);

            base = mix3(base, sh_col, sh_cov);
        }

        // 将底牌叠加到阴影上。
        let out_a = tile_cov + alpha * (1.0 - tile_cov);
        if out_a > 0.0 {
            rgb = [
                (base[0] * tile_cov + rgb[0] * alpha * (1.0 - tile_cov)) / out_a,
                (base[1] * tile_cov + rgb[1] * alpha * (1.0 - tile_cov)) / out_a,
                (base[2] * tile_cov + rgb[2] * alpha * (1.0 - tile_cov)) / out_a,
            ];
            alpha = out_a;
        }
    }

    [rgb[0], rgb[1], rgb[2], alpha]
}

/// 生成 n×n RGBA8 像素数据：哑光黑曜超椭圆底牌 + 双面折面盾 + 香槟金流光边框与凹槽钥匙孔（2×2 超采样）。
pub fn shield_pixels(n: u32) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let scale = 128.0 / n as f32;
    let small = n <= 32;
    let aa = if small { scale * 0.64 } else { scale.max(0.75) };
    const SUB: [f32; 2] = [0.25, 0.75];

    let mut rgba = Vec::with_capacity((n * n * 4) as usize);
    for y in 0..n {
        for x in 0..n {
            let mut pr = 0.0_f32;
            let mut pg = 0.0_f32;
            let mut pb = 0.0_f32;
            let mut pa = 0.0_f32;
            for sy in SUB {
                let v = (y as f32 + sy) * scale;
                for sx in SUB {
                    let u = (x as f32 + sx) * scale - 64.0;
                    let s = sample_badge(u, v, aa, small);
                    pr += s[0] * s[3];
                    pg += s[1] * s[3];
                    pb += s[2] * s[3];
                    pa += s[3];
                }
            }
            let avg_a = (pa * 0.25).clamp(0.0, 1.0);
            if avg_a <= 1e-4 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let inv = 1.0 / pa;
                rgba.extend_from_slice(&[
                    (pr * inv).round().clamp(0.0, 255.0) as u8,
                    (pg * inv).round().clamp(0.0, 255.0) as u8,
                    (pb * inv).round().clamp(0.0, 255.0) as u8,
                    (avg_a * 255.0).round().clamp(0.0, 255.0) as u8,
                ]);
            }
        }
    }
    rgba
}

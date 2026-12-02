//! Gerador vetorial/SDF da Logo Oficial do Antidetect (`.ico` multi-resolução 32-bit ARGB + `.svg`).
//! Permite gerar tanto a logo principal Verde Neon do Painel quanto ícones personalizados
//! na cor exata de cada perfil aberto (`WM_SETICON`, `Google Profile.ico`, Favicon e Header).

/// Converte uma string hexadecimal (`#52f21d` ou `#2563eb`) em `(R, G, B)`.
pub fn parse_hex_color(hex: &str) -> (u8, u8, u8) {
    let clean = hex.trim().trim_start_matches('#');
    if clean.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&clean[0..2], 16),
            u8::from_str_radix(&clean[2..4], 16),
            u8::from_str_radix(&clean[4..6], 16),
        ) {
            return (r, g, b);
        }
    }
    (0x52, 0xf2, 0x1d) // Verde Neon padrão
}

/// Retorna o SVG vetorial da Logo Cyber-Shield do Antidetect na cor `accent_hex`.
pub fn generate_cyber_logo_svg(accent_hex: &str) -> String {
    let (r, g, b) = parse_hex_color(accent_hex);
    let color = format!("#{r:02x}{g:02x}{b:02x}");
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect x="3" y="3" width="58" height="58" rx="14" fill="#0c1218" stroke="{color}" stroke-width="2.6"/>
  <path d="M32 10L50 17.5V31.5C50 43.2 42.3 51.6 32 55C21.7 51.6 14 43.2 14 31.5V17.5L32 10Z" fill="#131c26" stroke="{color}" stroke-width="2.8" stroke-linejoin="round"/>
  <path d="M19.5 26.5L29.5 30.2L27.5 34.2L18.5 30.8L19.5 26.5Z" fill="{color}"/>
  <path d="M44.5 26.5L34.5 30.2L36.5 34.2L45.5 30.8L44.5 26.5Z" fill="{color}"/>
  <circle cx="32" cy="42.5" r="2.8" fill="#f8fafc"/>
  <path d="M32 45.3V49.5" stroke="{color}" stroke-width="2.4" stroke-linecap="round"/>
</svg>"##
    )
}

/// Distância assinada para um segmento de reta `a -> b`.
fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let c1 = vx * wx + vy * wy;
    if c1 <= 0.0 {
        return ((px - ax).powi(2) + (py - ay).powi(2)).sqrt();
    }
    let c2 = vx * vx + vy * vy;
    if c2 <= c1 {
        return ((px - bx).powi(2) + (py - by).powi(2)).sqrt();
    }
    let t = c1 / c2;
    let proj_x = ax + t * vx;
    let proj_y = ay + t * vy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}

/// Verifica se `(x, y)` em coordenadas normalizadas `[0..64]` está dentro de um polígono convexo/simples.
fn point_in_poly(px: f32, py: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let intersect =
            ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi + 1e-6) + xi);
        if intersect {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn min_dist_poly_edges(px: f32, py: f32, poly: &[(f32, f32)]) -> f32 {
    let mut best = f32::MAX;
    for i in 0..poly.len() {
        let (ax, ay) = poly[i];
        let (bx, by) = poly[(i + 1) % poly.len()];
        let d = dist_to_segment(px, py, ax, ay, bx, by);
        if d < best {
            best = d;
        }
    }
    best
}

/// Avalia a cor RGBA `[R, G, B, A]` de uma sub-amostra normalizada `(nx, ny)` em `[0.0, 64.0]`.
fn sample_logo_point(nx: f32, ny: f32, accent: (u8, u8, u8)) -> [f32; 4] {
    let (ar, ag, ab) = (
        accent.0 as f32 / 255.0,
        accent.1 as f32 / 255.0,
        accent.2 as f32 / 255.0,
    );

    // 1. Squircle / Rounded Rect externo: centro (32,32), semi-tamanho 28.5, raio 13.0
    let qx = (nx - 32.0).abs() - (28.5 - 13.0);
    let qy = (ny - 32.0).abs() - (28.5 - 13.0);
    let sdf_box =
        (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - 13.0;

    if sdf_box > 0.8 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    let alpha = (0.8 - sdf_box).clamp(0.0, 1.0);

    // Fundo escuro obsidiana com leve gradiente vertical
    let grad = (ny / 64.0).clamp(0.0, 1.0);
    let mut r = 0.05 + (1.0 - grad) * 0.04;
    let mut g = 0.075 + (1.0 - grad) * 0.05;
    let mut b = 0.105 + (1.0 - grad) * 0.06;

    // Borda externa luminosa do squircle
    let border_dist = sdf_box.abs();
    if border_dist < 2.2 {
        let w = (1.0 - border_dist / 2.2).clamp(0.0, 1.0);
        r = r * (1.0 - w) + ar * w;
        g = g * (1.0 - w) + ag * w;
        b = b * (1.0 - w) + ab * w;
    }

    // 2. Escudo Tático Hexagonal interno
    let shield_poly: &[(f32, f32)] = &[
        (32.0, 10.5),
        (49.5, 17.8),
        (49.5, 32.5),
        (43.2, 46.2),
        (32.0, 54.5),
        (20.8, 46.2),
        (14.5, 32.5),
        (14.5, 17.8),
    ];

    let in_shield = point_in_poly(nx, ny, shield_poly);
    let shield_edge_d = min_dist_poly_edges(nx, ny, shield_poly);

    if in_shield {
        // Interior metálico do escudo + brilho radial sutil da cor do perfil
        let center_d = ((nx - 32.0).powi(2) + (ny - 31.0).powi(2)).sqrt();
        let glow = (1.0 - center_d / 24.0).clamp(0.0, 1.0) * 0.22;
        r = 0.085 + ar * glow;
        g = 0.12 + ag * glow;
        b = 0.165 + ab * glow;
    }

    // Contorno neon do escudo
    if shield_edge_d < 2.1 {
        let w = (1.0 - shield_edge_d / 2.1).clamp(0.0, 1.0);
        r = r * (1.0 - w) + ar * w;
        g = g * (1.0 - w) + ag * w;
        b = b * (1.0 - w) + ab * w;
    }

    // 3. Visor Cyber Stealth (dois olhos/lentes angulares brilhantes)
    let left_eye: &[(f32, f32)] = &[(19.0, 26.0), (29.8, 30.0), (27.8, 34.4), (18.2, 30.8)];
    let right_eye: &[(f32, f32)] = &[(45.0, 26.0), (34.2, 30.0), (36.2, 34.4), (45.8, 30.8)];

    let in_visor = point_in_poly(nx, ny, left_eye) || point_in_poly(nx, ny, right_eye);
    let visor_d = min_dist_poly_edges(nx, ny, left_eye).min(min_dist_poly_edges(nx, ny, right_eye));

    if in_visor {
        // Núcleo super brilhante do visor
        r = (ar * 0.8 + 0.2).min(1.0);
        g = (ag * 0.8 + 0.2).min(1.0);
        b = (ab * 0.8 + 0.2).min(1.0);
    } else if visor_d < 2.4 {
        let halo = (1.0 - visor_d / 2.4).clamp(0.0, 1.0) * 0.55;
        r = (r + ar * halo).min(1.0);
        g = (g + ag * halo).min(1.0);
        b = (b + ab * halo).min(1.0);
    }

    // 4. Núcleo de chave/circuito inferior
    let core_d = ((nx - 32.0).powi(2) + (ny - 42.2).powi(2)).sqrt();
    if core_d < 2.7 {
        let w = (1.0 - core_d / 2.7).clamp(0.0, 1.0);
        r = r * (1.0 - w) + 0.96 * w;
        g = g * (1.0 - w) + 0.98 * w;
        b = b * (1.0 - w) + 1.0 * w;
    } else {
        let stem_d = dist_to_segment(nx, ny, 32.0, 44.5, 32.0, 49.2);
        if stem_d < 1.5 {
            let w = (1.0 - stem_d / 1.5).clamp(0.0, 1.0);
            r = r * (1.0 - w) + ar * w;
            g = g * (1.0 - w) + ag * w;
            b = b * (1.0 - w) + ab * w;
        }
    }

    [r, g, b, alpha]
}

/// Renderiza um frame `size × size` em formato DIB 32-bit BGRA do Windows `.ico` (com supersampling 3×3).
fn render_dib_ico_frame(size: u32, accent: (u8, u8, u8)) -> Vec<u8> {
    let and_row_bytes = size.div_ceil(32) * 4;
    let xor_bytes = size * size * 4;
    let and_bytes = and_row_bytes * size;
    let total_size = 40 + xor_bytes + and_bytes;

    let mut buf = Vec::with_capacity(total_size as usize);

    // BITMAPINFOHEADER (40 bytes)
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(size as i32).to_le_bytes());
    buf.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // XOR + AND height
    buf.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    buf.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    buf.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    buf.extend_from_slice(&(xor_bytes + and_bytes).to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    let mut and_mask = vec![0u8; and_bytes as usize];

    // Linhas bottom-up (y de size-1 até 0)
    let scale = 64.0 / (size as f32);
    let sub = 3;
    let inv_samples = 1.0 / ((sub * sub) as f32);

    for row_bottom in 0..size {
        let py = (size - 1) - row_bottom;
        for px in 0..size {
            let mut sr = 0.0;
            let mut sg = 0.0;
            let mut sb = 0.0;
            let mut sa = 0.0;

            for sy in 0..sub {
                for sx in 0..sub {
                    let u = (px as f32 + (sx as f32 + 0.5) / (sub as f32)) * scale;
                    let v = (py as f32 + (sy as f32 + 0.5) / (sub as f32)) * scale;
                    let [r, g, b, a] = sample_logo_point(u, v, accent);
                    sr += r * a;
                    sg += g * a;
                    sb += b * a;
                    sa += a;
                }
            }

            sa *= inv_samples;
            let (r8, g8, b8, a8) = if sa > 0.004 {
                let nr = (sr * inv_samples / sa).clamp(0.0, 1.0);
                let ng = (sg * inv_samples / sa).clamp(0.0, 1.0);
                let nb = (sb * inv_samples / sa).clamp(0.0, 1.0);
                (
                    (nr * 255.0).round() as u8,
                    (ng * 255.0).round() as u8,
                    (nb * 255.0).round() as u8,
                    (sa * 255.0).round() as u8,
                )
            } else {
                (0, 0, 0, 0)
            };

            // Formato BGRA
            buf.push(b8);
            buf.push(g8);
            buf.push(r8);
            buf.push(a8);

            if a8 == 0 {
                let byte_idx = (row_bottom * and_row_bytes + (px / 8)) as usize;
                let bit_idx = 7 - (px % 8);
                and_mask[byte_idx] |= 1 << bit_idx;
            }
        }
    }

    buf.extend_from_slice(&and_mask);
    buf
}

/// Gera um arquivo `.ico` completo multi-resolução (`64x64`, `48x48`, `32x32`, `16x16`)
/// 100% compatível com `LoadImageW`, Barra de Tarefas do Windows, `Alt+Tab` e navegadores.
pub fn generate_cyber_logo_ico(accent_hex: &str) -> Vec<u8> {
    let accent = parse_hex_color(accent_hex);
    let sizes: &[u32] = &[64, 48, 32, 16];
    let frames: Vec<Vec<u8>> = sizes
        .iter()
        .map(|&s| render_dib_ico_frame(s, accent))
        .collect();

    let count = sizes.len() as u16;
    let mut ico = Vec::new();

    // ICONDIR (6 bytes)
    ico.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // Type = 1 (Icon)
    ico.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + (sizes.len() as u32) * 16;
    for (idx, &s) in sizes.iter().enumerate() {
        let len = frames[idx].len() as u32;
        ico.push(s as u8); // bWidth
        ico.push(s as u8); // bHeight
        ico.push(0); // bColorCount
        ico.push(0); // bReserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        ico.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        ico.extend_from_slice(&len.to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += len;
    }

    for frame in frames {
        ico.extend_from_slice(&frame);
    }

    ico
}

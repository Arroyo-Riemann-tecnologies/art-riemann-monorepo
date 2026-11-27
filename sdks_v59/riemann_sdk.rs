use num_bigint::BigUint;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use native_tls::{Protocol, TlsConnector};
use std::path::Path;
use std::sync::{Mutex, Once};
use std::sync::atomic::{AtomicBool, AtomicU32, compiler_fence, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
extern "C" {
    fn mlock(addr: *const core::ffi::c_void, len: usize) -> i32;
    fn munlock(addr: *const core::ffi::c_void, len: usize) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
}

// ==============================================================================
//  ARROYO RIEMANN TECHNOLOGIES SpA — SDK B2B RUST (V5.9 FINAL)
//  Protocolos: GAP32-V5 (Sponge-1024 Keyed-First 64-Block O(1)) + GAP32-V4
//  Incluye: 13 Motores + XMSS/WOTS-D1024 + Blok AEAD + Sobres ART-AEAD-V59
//  Blindaje: Ratchet AEAD (R58A) + mlock + flock + Wipe Físico + Multi-Pin TLS
// ==============================================================================

const GOLDEN_HEX: u64 = 0x9e3779b97f4a7c15;
const PRIME_DISP_1: u64 = 0xbf58476d1ce4e5b9;
const PRIME_DISP_2: u64 = 0x94d049bb133111eb;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

const SPONGE_IV_16: [u64; 16] = [
    0x9e3779b97f4a7c15, 0xb7e151628aed2a6b, 0x243f6a8885a308d3, 0x6a09e667f3bcc908,
    0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0x93c467e37db0c7a4, 0xb17217f7d1cf79ac,
    0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179, 0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17,
];

static POST_RS_ONCE: Once = Once::new();
static POST_RS_OK: AtomicBool = AtomicBool::new(false);
static POST_RS_SAC_X100: AtomicU32 = AtomicU32::new(0);

#[repr(align(64))]
pub struct RiemannSDK {
    tx_lock: Mutex<()>,
    api_key: Vec<u8>,
    ratchet_state: Vec<u8>,
    archivo_estado: String,
    delta_ms_chronos: i64,
    p_hex: BigUint,
    e_hex: BigUint,
    mod_hex: BigUint,
    base_host: String,
    base_port: u16,
    huella_hardware: String,
    tpm_activo: bool,
    protocol: String,
    cert_pins_hex: Vec<String>,
    strict_shm: bool,
    pub ratchet_tamper_detectado: bool,
}

fn zeroize_slice(slice: &mut [u8]) {
    unsafe {
        for b in slice.iter_mut() {
            std::ptr::write_volatile(b as *mut u8, 0);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

fn zeroize_u64_slice(slice: &mut [u64]) {
    unsafe {
        for w in slice.iter_mut() {
            std::ptr::write_volatile(w as *mut u64, 0);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    compiler_fence(Ordering::SeqCst);
    diff == 0
}

fn hex_encode_ct(data: &[u8]) -> Vec<u8> {
    let mut hex = Vec::with_capacity(data.len() * 2);
    for &b in data {
        let hi = (b >> 4) & 0x0f;
        let lo = b & 0x0f;
        let m_hi = (((9i32 - hi as i32) >> 31) & 1) as u8;
        let m_lo = (((9i32 - lo as i32) >> 31) & 1) as u8;
        hex.push(48 + hi + m_hi * 39);
        hex.push(48 + lo + m_lo * 39);
    }
    hex
}

#[inline]
fn hex_nibble_ct(c: u8) -> (u8, u8) {
    let ci = c as i32;
    let is_digit = ((((ci - b'0' as i32) >> 31) & 1) ^ 1) & ((((b'9' as i32 - ci) >> 31) & 1) ^ 1);
    let is_lower = ((((ci - b'a' as i32) >> 31) & 1) ^ 1) & ((((b'f' as i32 - ci) >> 31) & 1) ^ 1);
    let is_upper = ((((ci - b'A' as i32) >> 31) & 1) ^ 1) & ((((b'F' as i32 - ci) >> 31) & 1) ^ 1);
    let val = (is_digit * (ci - b'0' as i32)
        + is_lower * (ci - b'a' as i32 + 10)
        + is_upper * (ci - b'A' as i32 + 10)) as u8;
    let ok = (is_digit | is_lower | is_upper) as u8;
    (val, ok)
}

fn hex_decode_ct(s: &[u8]) -> Vec<u8> {
    if s.len() % 2 != 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut all_ok: u8 = 1;
    for i in (0..s.len()).step_by(2) {
        let (hi, ok1) = hex_nibble_ct(s[i]);
        let (lo, ok2) = hex_nibble_ct(s[i + 1]);
        all_ok &= ok1 & ok2;
        out.push((hi << 4) | lo);
    }
    if all_ok == 0 {
        zeroize_slice(&mut out);
        return Vec::new();
    }
    out
}

fn es_hex_estricto(s: &str, min_len: usize, max_len: usize) -> bool {
    let b = s.as_bytes();
    if b.len() < min_len || b.len() > max_len {
        return false;
    }
    let mut all_ok: u8 = 1;
    for &c in b {
        let (_, ok) = hex_nibble_ct(c);
        all_ok &= ok;
    }
    all_ok == 1
}

// ==============================================================================
// ESPONJA DIOFÁNTICA-ARX 1024-BIT (BIT-IDÉNTICA A motor_core.so V5.1)
// ==============================================================================
#[inline(always)]
fn mix4_biyectivo(mut a: u64, mut b: u64, mut c: u64, mut d: u64, rc: u64) -> (u64, u64, u64, u64) {
    a = a.wrapping_add(b ^ rc);
    d = (d ^ a).rotate_left(32);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(24);
    a = a.wrapping_add(b).wrapping_mul(PRIME_DISP_1);
    a ^= a >> 31;
    d = (d ^ a).rotate_left(16);
    c = c.wrapping_add(d).wrapping_mul(PRIME_DISP_2);
    c ^= c >> 29;
    b = (b ^ c).rotate_left(7);
    (a, b, c, d)
}

fn sponge1024_permute(s: &mut [u64; 16], domain_rc: u64) {
    for r in 0u64..24 {
        let rc0 = domain_rc ^ GOLDEN_HEX.wrapping_mul(r * 4 + 1);
        let rc1 = domain_rc ^ GOLDEN_HEX.wrapping_mul(r * 4 + 2);
        let rc2 = domain_rc ^ GOLDEN_HEX.wrapping_mul(r * 4 + 3);
        let rc3 = domain_rc ^ GOLDEN_HEX.wrapping_mul(r * 4 + 4);

        let t0 = mix4_biyectivo(s[0], s[4], s[8], s[12], rc0);
        s[0] = t0.0; s[4] = t0.1; s[8] = t0.2; s[12] = t0.3;
        let t1 = mix4_biyectivo(s[1], s[5], s[9], s[13], rc1);
        s[1] = t1.0; s[5] = t1.1; s[9] = t1.2; s[13] = t1.3;
        let t2 = mix4_biyectivo(s[2], s[6], s[10], s[14], rc2);
        s[2] = t2.0; s[6] = t2.1; s[10] = t2.2; s[14] = t2.3;
        let t3 = mix4_biyectivo(s[3], s[7], s[11], s[15], rc3);
        s[3] = t3.0; s[7] = t3.1; s[11] = t3.2; s[15] = t3.3;

        let d0 = mix4_biyectivo(s[0], s[5], s[10], s[15], rc0.rotate_left(19));
        s[0] = d0.0; s[5] = d0.1; s[10] = d0.2; s[15] = d0.3;
        let d1 = mix4_biyectivo(s[1], s[6], s[11], s[12], rc1.rotate_left(29));
        s[1] = d1.0; s[6] = d1.1; s[11] = d1.2; s[12] = d1.3;
        let d2 = mix4_biyectivo(s[2], s[7], s[8], s[13], rc2.rotate_left(37));
        s[2] = d2.0; s[7] = d2.1; s[8] = d2.2; s[13] = d2.3;
        let d3 = mix4_biyectivo(s[3], s[4], s[9], s[14], rc3.rotate_left(47));
        s[3] = d3.0; s[4] = d3.1; s[9] = d3.2; s[14] = d3.3;

        let (r0, r1, r2, r3) = (s[0], s[1], s[2], s[3]);
        s[0] = s[4];  s[1] = s[5];  s[2] = s[6];  s[3] = s[7];
        s[4] = s[8];  s[5] = s[9];  s[6] = s[10]; s[7] = s[11];
        s[8] = s[12]; s[9] = s[13]; s[10] = s[14]; s[11] = s[15];
        s[12] = r0;   s[13] = r1;   s[14] = r2;   s[15] = r3;
    }
}

fn sponge1024_digest(domain_sep: u64, campos: &[&[u8]], out_bytes: usize, min_blocks_ct: u64) -> Vec<u8> {
    let mut s = SPONGE_IV_16;
    s[12] ^= domain_sep;
    s[15] ^= domain_sep.rotate_left(31) ^ GOLDEN_HEX;

    let total_bytes: usize = campos.iter().map(|c| 8 + c.len()).sum();
    let mut stream = Vec::with_capacity(total_bytes);
    for c in campos {
        stream.extend_from_slice(&(c.len() as u64).to_le_bytes());
        stream.extend_from_slice(c);
    }

    let mut blocks_absorbed: u64 = 0;
    let mut off = 0usize;
    while off + 64 <= total_bytes {
        for i in 0..8 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&stream[off + i * 8..off + i * 8 + 8]);
            s[i] ^= u64::from_le_bytes(w);
        }
        sponge1024_permute(&mut s, domain_sep ^ blocks_absorbed);
        blocks_absorbed += 1;
        off += 64;
    }

    let mut tail = [0u8; 64];
    let rem = total_bytes - off;
    if rem > 0 {
        tail[..rem].copy_from_slice(&stream[off..]);
    }
    tail[rem] = 0x80;
    tail[63] ^= 0x01;
    s[13] ^= (total_bytes as u64).wrapping_mul(GOLDEN_HEX);
    for i in 0..8 {
        let mut w = [0u8; 8];
        w.copy_from_slice(&tail[i * 8..i * 8 + 8]);
        s[i] ^= u64::from_le_bytes(w);
    }
    sponge1024_permute(&mut s, domain_sep ^ blocks_absorbed);
    blocks_absorbed += 1;

    if blocks_absorbed < min_blocks_ct {
        let mut dummy = SPONGE_IV_16;
        for b in blocks_absorbed..min_blocks_ct {
            sponge1024_permute(&mut dummy, domain_sep ^ b);
        }
    }

    let mut out = Vec::with_capacity(out_bytes);
    let mut blk = [0u8; 64];
    let mut sq_ctr: u64 = 0;
    while out.len() < out_bytes {
        for i in 0..8 {
            let w = s[i] ^ s[i + 8].rotate_left(29);
            blk[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        let need = std::cmp::min(64, out_bytes - out.len());
        out.extend_from_slice(&blk[..need]);
        if out.len() < out_bytes {
            sq_ctr += 1;
            sponge1024_permute(&mut s, domain_sep ^ 0x53515545455A4500 ^ sq_ctr);
        }
    }

    zeroize_slice(&mut stream);
    zeroize_slice(&mut tail);
    zeroize_slice(&mut blk);
    zeroize_u64_slice(&mut s);
    out
}

fn forjar_mac_gap32_v5(txt: &[u8], key: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut tag = sponge1024_digest(0x47415033325F5635, &[key, nonce, txt], 128, 64);
    let hex = hex_encode_ct(&tag);
    zeroize_slice(&mut tag);
    hex
}

pub fn forjar_mac_gap32_v5_hex(txt: &[u8], key: &[u8], nonce: &[u8]) -> String {
    let mut h = forjar_mac_gap32_v5(txt, key, nonce);
    let s = String::from_utf8_lossy(&h).into_owned();
    zeroize_slice(&mut h);
    s
}

#[cfg(target_arch = "x86_64")]
fn extraer_jitter_puro() -> u64 {
    let mut ent = GOLDEN_HEX;
    for _ in 0..512 {
        let t1 = unsafe { std::arch::x86_64::_rdtsc() };
        unsafe { std::arch::x86_64::_mm_lfence() };
        let t2 = unsafe { std::arch::x86_64::_rdtsc() };
        ent = ent.rotate_left(7) ^ t2.wrapping_sub(t1);
    }
    ent
}

#[cfg(not(target_arch = "x86_64"))]
fn extraer_jitter_puro() -> u64 {
    let mut ent = GOLDEN_HEX;
    for _ in 0..512 {
        let t1 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
        let t2 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
        ent = ent.rotate_left(7) ^ t2.wrapping_sub(t1);
    }
    ent
}

fn fill_os_random(buf: &mut [u8]) {
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(buf).is_ok() {
            return;
        }
    }
    let mut state = extraer_jitter_puro() ^ (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64);
    for b in buf.iter_mut() {
        state = state.wrapping_mul(PRIME_DISP_1).wrapping_add(GOLDEN_HEX);
        *b = (state >> 56) as u8;
    }
}

fn extraer_entropia_ignicion() -> u64 {
    let mut ent = extraer_jitter_puro();
    let mut os_rnd = [0u8; 8];
    fill_os_random(&mut os_rnd);
    ent ^= u64::from_be_bytes(os_rnd);
    zeroize_slice(&mut os_rnd);
    ent = (ent ^ (ent >> 30)).wrapping_mul(PRIME_DISP_1);
    ent = (ent ^ (ent >> 27)).wrapping_mul(PRIME_DISP_2);
    ent ^ (ent >> 31)
}

// ==============================================================================
// AEAD SPONGE-1024 (R58A) — PERSISTENCIA .ram Y SOBRES ART-AEAD-V59
// ==============================================================================
fn sellar_aead_sponge1024(plano: &[u8], clave: &[u8], contexto: &[u8]) -> Vec<u8> {
    let mut rnd32 = [0u8; 32];
    fill_os_random(&mut rnd32);
    let mut meta = [0u8; 16];
    let now_ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
    meta[0..8].copy_from_slice(&now_ns.to_le_bytes());
    meta[8..16].copy_from_slice(&extraer_entropia_ignicion().to_le_bytes());

    let nonce16 = sponge1024_digest(0x4E4F4E43455F5635, &[&rnd32, &meta, contexto], 16, 1);
    zeroize_slice(&mut rnd32);
    zeroize_slice(&mut meta);

    let mut ks = sponge1024_digest(0x5241545F454E4335, &[clave, contexto, &nonce16], plano.len(), 2);
    let mut ct = vec![0u8; plano.len()];
    for i in 0..plano.len() {
        ct[i] = plano[i] ^ ks[i];
    }
    let mac32 = sponge1024_digest(0x5241545F4D414335, &[clave, contexto, &nonce16, &ct], 32, 2);
    zeroize_slice(&mut ks);

    let mut out = Vec::with_capacity(4 + 16 + 32 + ct.len());
    out.extend_from_slice(b"R58A");
    out.extend_from_slice(&nonce16);
    out.extend_from_slice(&mac32);
    out.extend_from_slice(&ct);
    zeroize_slice(&mut ct);
    out
}

fn abrir_aead_sponge1024(paquete: &[u8], clave: &[u8], contexto: &[u8]) -> Option<Vec<u8>> {
    if paquete.len() < 52 || &paquete[0..4] != b"R58A" {
        return None;
    }
    let nonce16 = &paquete[4..20];
    let mac32 = &paquete[20..52];
    let ct = &paquete[52..];
    let mut mac_calc = sponge1024_digest(0x5241545F4D414335, &[clave, contexto, nonce16, ct], 32, 2);
    let ok = ct_eq_bytes(&mac_calc, mac32);
    zeroize_slice(&mut mac_calc);
    if !ok {
        return None;
    }
    let mut ks = sponge1024_digest(0x5241545F454E4335, &[clave, contexto, nonce16], ct.len(), 2);
    let mut plano = vec![0u8; ct.len()];
    for i in 0..ct.len() {
        plano[i] = ct[i] ^ ks[i];
    }
    zeroize_slice(&mut ks);
    Some(plano)
}

pub fn abrir_sobre_credencial_aead(sobre_texto: &str, codigo_apertura: &str, corporacion: &str) -> Result<Vec<u8>, String> {
    let trimmed = sobre_texto.trim();
    let hex_part = match trimmed.split_once(':') {
        Some((_, r)) => r.trim(),
        None => trimmed,
    };
    let paquete = hex_decode_ct(hex_part.as_bytes());
    if paquete.is_empty() {
        return Err(String::from("DISONANCIA AEAD: sobre hexadecimal invalido."));
    }
    let mut pin_b = codigo_apertura.trim().as_bytes().to_vec();
    let res = abrir_aead_sponge1024(&paquete, &pin_b, corporacion.trim().as_bytes())
        .ok_or_else(|| String::from("DISONANCIA AEAD: codigo de apertura, corporacion o sobre invalido."));
    zeroize_slice(&mut pin_b);
    res
}

fn post_cripto_rust() {
    POST_RS_ONCE.call_once(|| {
        let m1: Vec<u8> = (0..4200usize).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
        let mut m2 = m1.clone();
        m2[0] ^= 0x5A;
        m2[4095] ^= 0x5A;

        let t1 = sponge1024_digest(0x47415033325F5635, &[b"K_POST", b"N_POST", &m1], 32, 1);
        let t2 = sponge1024_digest(0x47415033325F5635, &[b"K_POST", b"N_POST", &m2], 32, 1);
        let diff: u32 = (0..32).map(|i| (t1[i] ^ t2[i]).count_ones()).sum();
        let sac_x100 = (diff * 10000) / 256;

        let mut k_t = b"CLAVE_POST_B2B_V59".to_vec();
        let mut p_t = b"ESTADO_RATCHET_0123456789ABCDEF".to_vec();
        let mut pkt = sellar_aead_sponge1024(&p_t, &k_t, b"CTX_B2B");
        let dec_ok = abrir_aead_sponge1024(&pkt, &k_t, b"CTX_B2B");
        let last = pkt.len() - 1;
        pkt[last] ^= 0x01;
        let dec_bad = abrir_aead_sponge1024(&pkt, &k_t, b"CTX_B2B");
        let aead_ok = dec_ok.as_deref() == Some(p_t.as_slice()) && dec_bad.is_none();

        zeroize_slice(&mut k_t);
        zeroize_slice(&mut p_t);
        if let Some(mut v) = dec_ok {
            zeroize_slice(&mut v);
        }

        if t1 == t2 || !(3400..=6600).contains(&sac_x100) || !aead_ok {
            panic!("FALLO_POST_SDK_RS_V59: SAC={:.2}% AEAD={}", (sac_x100 as f64) / 100.0, aead_ok);
        }
        POST_RS_SAC_X100.store(sac_x100, Ordering::SeqCst);
        POST_RS_OK.store(true, Ordering::SeqCst);
    });
}

fn json_escape_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x80 => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    let adj = cp - 0x10000;
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", 0xD800 | (adj >> 10), 0xDC00 | (adj & 0x3FF)));
                }
            }
        }
    }
    out
}

fn verificar_enclave_tpm() -> bool {
    Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists()
}

fn derivar_sustrato_10hex(p_hex: &BigUint, e_hex: &BigUint, mod_hex: &BigUint) -> String {
    let mut seed = String::new();
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = std::fs::read_to_string(p) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                seed.push_str(trimmed);
                break;
            }
        }
    }
    if let Ok(hn) = std::fs::read_to_string("/etc/hostname") {
        seed.push('|');
        seed.push_str(hn.trim());
    }
    seed.push('|');
    seed.push_str(std::env::consts::ARCH);

    let two = BigUint::from(2u32);
    let mut acc = p_hex ^ e_hex;
    for &b in seed.as_bytes().iter().take(128) {
        acc = (acc + BigUint::from(b as u32)).modpow(&two, mod_hex);
    }
    let full = format!("{:0>64x}", acc);
    let h10 = &full[full.len() - 10..];
    if h10 == "0000000000" {
        String::from("1618033988")
    } else {
        h10.to_string()
    }
}

fn extraer_identificador_hardware(tpm_presente: bool, p_hex: &BigUint, e_hex: &BigUint, mod_hex: &BigUint) -> String {
    let mut mac_clean = String::new();
    if let Ok(paths) = std::fs::read_dir("/sys/class/net/") {
        for path in paths.filter_map(Result::ok) {
            let name = path.file_name().into_string().unwrap_or_default();
            if name != "lo" && !name.is_empty() {
                if let Ok(mac) = std::fs::read_to_string(path.path().join("address")) {
                    let clean = mac.trim().replace(':', "").to_lowercase();
                    if clean.len() >= 10 && &clean[..10] != "0000000000" {
                        mac_clean = clean[..10].to_string();
                        break;
                    }
                }
            }
        }
    }
    if mac_clean.is_empty() {
        mac_clean = derivar_sustrato_10hex(p_hex, e_hex, mod_hex);
    }
    let mut pcr_hash = String::new();
    if tpm_presente {
        if let Ok(pcr_data) = std::fs::read_to_string("/sys/class/tpm/tpm0/pcr-sha256/0") {
            let trimmed = pcr_data.trim();
            if trimmed.len() >= 8 {
                pcr_hash = format!("-{}", &trimmed[..8]);
            }
        }
    }
    format!(
        "0x{}{}",
        mac_clean,
        if tpm_presente { format!("-TPM2{}", pcr_hash) } else { format!("-{}", std::env::consts::ARCH) }
    )
}

fn cargar_ratchet_seguro_libre(
    ruta: &str,
    api_key: &[u8],
    hw_bytes: &[u8],
    ratchet_state: &mut [u8],
    strict_shm: bool,
) -> bool {
    ratchet_state.copy_from_slice(api_key);
    let meta = match std::fs::symlink_metadata(ruta) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        if strict_shm {
            panic!("KILL_SWITCH_RATCHET_SHM_SYMLINK");
        }
        return true;
    }
    #[cfg(unix)]
    if (meta.permissions().mode() & 0o077) != 0 {
        if strict_shm {
            panic!("KILL_SWITCH_RATCHET_SHM_PERMISOS");
        }
        return true;
    }
    let mut raw = match std::fs::read(ruta) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let mut tamper = false;
    if raw.len() >= 52 && &raw[..4] == b"R58A" {
        if let Some(mut plano) = abrir_aead_sponge1024(&raw, api_key, hw_bytes) {
            if plano.len() == api_key.len() {
                ratchet_state.copy_from_slice(&plano);
            } else {
                tamper = true;
            }
            zeroize_slice(&mut plano);
        } else {
            tamper = true;
        }
    } else if raw.len() == api_key.len() {
        ratchet_state.copy_from_slice(&raw);
    } else {
        tamper = true;
    }
    zeroize_slice(&mut raw);
    if tamper && strict_shm {
        panic!("KILL_SWITCH_RATCHET_SHM_MAC");
    }
    tamper
}

fn guardar_ratchet_atomico_libre(ruta: &str, ratchet_state: &[u8], api_key: &[u8], hw_bytes: &[u8]) {
    let mut paquete = sellar_aead_sponge1024(ratchet_state, api_key, hw_bytes);
    let tmp_path = format!("{}.{}.tmp", ruta, std::process::id());
    if let Ok(mut f) = OpenOptions::new().write(true).create(true).truncate(true).open(&tmp_path) {
        #[cfg(unix)]
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        let ok = f.write_all(&paquete).is_ok() && f.sync_all().is_ok();
        drop(f);
        if ok {
            let _ = std::fs::rename(&tmp_path, ruta);
        } else {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
    zeroize_slice(&mut paquete);
}

fn verificar_pin_cert_tls(tls_stream: &native_tls::TlsStream<TcpStream>, cert_pins: &[String]) -> bool {
    if cert_pins.is_empty() {
        return true;
    }
    let cert_opt = match tls_stream.peer_certificate() {
        Ok(c) => c,
        Err(_) => return false,
    };
    let cert = match cert_opt {
        Some(c) => c,
        None => return false,
    };
    let der = match cert.to_der() {
        Ok(d) => d,
        Err(_) => return false,
    };
    let pin_calc = hex_encode_ct(&sponge1024_digest(0x434552545F50494E, &[&der], 32, 1));
    cert_pins.iter().any(|p| ct_eq_bytes(&pin_calc, p.as_bytes()))
}

fn leer_respuesta_delimitada(tls_stream: &mut native_tls::TlsStream<TcpStream>, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut resp = Vec::with_capacity(8192);
    let mut buf = [0u8; 8192];
    let mut sep_idx: Option<usize> = None;
    let mut expected_len: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let now = Instant::now();
        if now >= deadline {
            zeroize_slice(&mut resp);
            return Err(String::from("TIMEOUT_TOTAL_TRANSPORTE"));
        }
        let _ = tls_stream.get_ref().set_read_timeout(Some(deadline.saturating_duration_since(now)));
        match tls_stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if resp.len() + n > MAX_RESPONSE_BYTES {
                    zeroize_slice(&mut resp);
                    return Err(String::from("RESPUESTA_EXCEDE_COTA_16MB"));
                }
                resp.extend_from_slice(&buf[..n]);
                if sep_idx.is_none() {
                    if let Some(idx) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                        sep_idx = Some(idx);
                        let hdr_s = String::from_utf8_lossy(&resp[..idx]);
                        for ln in hdr_s.split("\r\n").skip(1) {
                            if let Some((k, v)) = ln.split_once(':') {
                                let kl = k.trim().to_lowercase();
                                let vh = v.trim();
                                if kl == "content-length" {
                                    if let Ok(cl) = vh.parse::<usize>() {
                                        expected_len = Some(cl);
                                    }
                                } else if kl == "transfer-encoding" && vh.to_lowercase().contains("chunked") {
                                    is_chunked = true;
                                }
                            }
                        }
                    }
                }
                if let Some(idx) = sep_idx {
                    let body_len = resp.len() - (idx + 4);
                    if let Some(el) = expected_len {
                        if body_len >= el {
                            break;
                        }
                    }
                    if is_chunked && resp.ends_with(b"0\r\n\r\n") {
                        break;
                    }
                }
            }
            Err(e) => {
                if sep_idx.is_some() && !resp.is_empty() {
                    break;
                }
                zeroize_slice(&mut resp);
                return Err(e.to_string());
            }
        }
    }
    zeroize_slice(&mut buf);
    Ok(resp)
}

impl RiemannSDK {
    pub fn new(key_bytes: Vec<u8>, host: &str) -> Self {
        Self::new_with_options(key_bytes, host, "GAP32-V5", "", false)
    }

    pub fn new_with_options(
        key_bytes: Vec<u8>,
        host: &str,
        protocol: &str,
        cert_pin_hex: &str,
        strict_shm: bool,
    ) -> Self {
        post_cripto_rust();

        if key_bytes.is_empty() {
            panic!("VIOLACION ESTRUCTURAL: Credencial vacia.");
        }
        if !host.starts_with("https://") || host.chars().any(|c| c == '\r' || c == '\n' || c == ' ' || c == '@' || c == '\0') {
            panic!("DOCTRINA ZERO-TRUST: Solo esquema HTTPS limpio permitido.");
        }
        let authority = host.trim_start_matches("https://").split('/').next().unwrap_or("");
        let (clean_host, base_port) = match authority.split_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().expect("Puerto TLS invalido.")),
            None => (authority, 443u16),
        };
        if clean_host.is_empty() {
            panic!("DOCTRINA ZERO-TRUST: Host de Gateway invalido.");
        }

        let proto_norm = match protocol.trim().to_uppercase().as_str() {
            "GAP32-V4" => String::from("GAP32-V4"),
            _ => String::from("GAP32-V5"),
        };
        let cert_pins_hex: Vec<String> = cert_pin_hex
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let p_hex = BigUint::parse_bytes(b"F618033988749894848204586834365638117720309179805762862135448622705260462818902449707207204189391137484754088075386891752126633862223536931793180060766726354433389086", 16).unwrap();
        let e_hex = BigUint::parse_bytes(b"F718281828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132328", 16).unwrap();
        let mod_str = format!("F{}1", "0".repeat(254));
        let mod_hex = BigUint::parse_bytes(mod_str.as_bytes(), 16).unwrap();

        let two = BigUint::from(2u32);
        let mut acc_tag = p_hex.clone();
        let lim_tag = std::cmp::min(64, key_bytes.len());
        for &b in &key_bytes[..lim_tag] {
            acc_tag = (acc_tag + BigUint::from(b as u32)).modpow(&two, &mod_hex);
        }
        let tag_full = format!("{:0>64x}", acc_tag);
        let key_tag = &tag_full[tag_full.len() - 16..];

        let archivo_estado = if cfg!(target_os = "linux") {
            format!("/dev/shm/art_cliente_{}.ram", key_tag)
        } else {
            std::env::temp_dir().join(format!("art_cliente_{}.ram", key_tag)).to_string_lossy().into_owned()
        };

        let has_tpm = verificar_enclave_tpm();
        let huella_hardware = extraer_identificador_hardware(has_tpm, &p_hex, &e_hex, &mod_hex);

        let mut ratchet_state = key_bytes.clone();
        let tamper = cargar_ratchet_seguro_libre(
            &archivo_estado,
            &key_bytes,
            huella_hardware.as_bytes(),
            &mut ratchet_state,
            strict_shm,
        );

        #[cfg(unix)]
        unsafe {
            let _ = mlock(key_bytes.as_ptr() as *const core::ffi::c_void, key_bytes.len());
            let _ = mlock(ratchet_state.as_ptr() as *const core::ffi::c_void, ratchet_state.len());
        }

        RiemannSDK {
            tx_lock: Mutex::new(()),
            ratchet_state,
            api_key: key_bytes,
            archivo_estado,
            delta_ms_chronos: 0,
            base_host: clean_host.to_string(),
            base_port,
            tpm_activo: has_tpm,
            huella_hardware,
            p_hex,
            e_hex,
            mod_hex,
            protocol: proto_norm,
            cert_pins_hex,
            strict_shm,
            ratchet_tamper_detectado: tamper,
        }
    }

    pub fn post_diagnostico_local(&self) -> String {
        format!(
            r#"{{"sdk":"rust","version":"V5.9-SPONGE1024-AEAD-SHM","protocolo_defecto":"{}","post_ok":{},"sac_256_pct":{:.2},"aead_ram_sellado":true,"ratchet_tamper_detectado":{},"huella_hardware":"{}","chronos_delta_ms":{}}}"#,
            self.protocol,
            POST_RS_OK.load(Ordering::SeqCst),
            (POST_RS_SAC_X100.load(Ordering::SeqCst) as f64) / 100.0,
            self.ratchet_tamper_detectado,
            json_escape_ascii(&self.huella_hardware),
            self.delta_ms_chronos
        )
    }

    pub fn calibrar_reloj_chronos(&mut self) {
        let addr = format!("{}:{}", self.base_host, self.base_port);
        if let Ok(tcp_stream) = TcpStream::connect(&addr) {
            let _ = tcp_stream.set_nodelay(true);
            let _ = tcp_stream.set_read_timeout(Some(Duration::from_secs(6)));
            let _ = tcp_stream.set_write_timeout(Some(Duration::from_secs(6)));
            if let Ok(connector) = TlsConnector::builder()
                .min_protocol_version(Some(Protocol::Tlsv13))
                .build()
            {
                if let Ok(mut tls_stream) = connector.connect(&self.base_host, tcp_stream) {
                    if !verificar_pin_cert_tls(&tls_stream, &self.cert_pins_hex) {
                        return;
                    }
                    let end_idx = self.api_key.iter().position(|&x| x == 0).unwrap_or(self.api_key.len());
                    let mut req = Vec::with_capacity(256);
                    req.extend_from_slice(b"GET /v1/audit HTTP/1.1\r\nHost: ");
                    req.extend_from_slice(self.base_host.as_bytes());
                    req.extend_from_slice(b"\r\nX-Riemann-API-Key: ");
                    req.extend_from_slice(&self.api_key[..end_idx]);
                    req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");

                    let t_start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64;
                    let _ = tls_stream.write_all(&req);
                    let mut resp_buf = [0u8; 4096];
                    if let Ok(n) = tls_stream.read(&mut resp_buf) {
                        let t_end = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64;
                        let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
                        let mut lines = resp_str.split("\r\n");
                        if lines.next().map(|l| l.contains(" 200 ")).unwrap_or(false) {
                            for line in lines {
                                if line.to_lowercase().starts_with("x-riemann-chronos:") {
                                    if let Some(val_str) = line.splitn(2, ':').nth(1) {
                                        if let Ok(ts_srv) = val_str.trim().parse::<i64>() {
                                            let delta_cand = ts_srv - (t_start + ((t_end - t_start) / 2));
                                            if delta_cand.abs() < 86_400_000 {
                                                self.delta_ms_chronos = delta_cand;
                                            }
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    zeroize_slice(&mut req);
                }
            }
        }
    }

    fn desencapsular_chunked(body: &[u8]) -> Vec<u8> {
        let mut ensamblado = Vec::with_capacity(body.len());
        let mut cursor = 0;
        let l_body = body.len();
        while cursor < l_body {
            if let Some(rel_rn) = body[cursor..].windows(2).position(|w| w == b"\r\n") {
                let rn_idx = cursor + rel_rn;
                let line_str = String::from_utf8_lossy(&body[cursor..rn_idx]);
                let tam_hex = line_str.split(';').next().unwrap_or("").trim();
                if tam_hex.is_empty() {
                    break;
                }
                if let Ok(tam_chunk) = usize::from_str_radix(tam_hex, 16) {
                    if tam_chunk == 0 {
                        break;
                    }
                    let inicio_datos = rn_idx + 2;
                    if inicio_datos + tam_chunk > l_body {
                        break;
                    }
                    ensamblado.extend_from_slice(&body[inicio_datos..inicio_datos + tam_chunk]);
                    cursor = inicio_datos + tam_chunk + 2;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if !ensamblado.is_empty() { ensamblado } else { body.to_vec() }
    }

    pub fn ejecutar(&mut self, endpoint: &str, payload_bytes: &[u8], method: &str, air_gap: bool) -> String {
        self.ejecutar_con_protocolo(endpoint, payload_bytes, method, air_gap, "")
    }

    pub fn ejecutar_con_protocolo(
        &mut self,
        endpoint: &str,
        payload_bytes: &[u8],
        method: &str,
        air_gap: bool,
        protocol_override: &str,
    ) -> String {
        if method != "GET" && method != "POST" {
            return String::from(r#"{"error":"METODO_NO_PERMITIDO"}"#);
        }
        if endpoint.is_empty() || !endpoint.starts_with('/') || endpoint.len() > 256
            || endpoint.contains("..") || endpoint.chars().any(|c| c == '\r' || c == '\n' || c == ' ' || c == '\0')
        {
            return String::from(r#"{"error":"ENDPOINT_INVALIDO"}"#);
        }

        let _guard = self.tx_lock.lock().unwrap_or_else(|e| e.into_inner());

        #[cfg(unix)]
        let lock_file_opt = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(format!("{}.lock", self.archivo_estado))
            .ok();
        #[cfg(unix)]
        if let Some(ref lf) = lock_file_opt {
            let _ = lf.set_permissions(std::fs::Permissions::from_mode(0o600));
            unsafe { let _ = flock(lf.as_raw_fd(), 2); } // LOCK_EX
        }

        let tamper_now = cargar_ratchet_seguro_libre(
            &self.archivo_estado,
            &self.api_key,
            self.huella_hardware.as_bytes(),
            &mut self.ratchet_state,
            self.strict_shm,
        );
        if tamper_now {
            self.ratchet_tamper_detectado = true;
        }

        let resultado = {
            let mut ascii_vec: Vec<u8> = Vec::new();
            let raw_payload: &[u8] = if payload_bytes.is_empty() {
                b"vacio_absoluto"
            } else if payload_bytes.iter().any(|&b| b >= 128) {
                let s_utf8 = String::from_utf8_lossy(payload_bytes);
                for ch in s_utf8.chars() {
                    let cp = ch as u32;
                    if cp < 128 {
                        ascii_vec.push(cp as u8);
                    } else if cp <= 0xFFFF {
                        ascii_vec.extend_from_slice(format!("\\u{:04x}", cp).as_bytes());
                    } else {
                        let adj = cp - 0x10000;
                        ascii_vec.extend_from_slice(format!("\\u{:04x}\\u{:04x}", 0xD800 | (adj >> 10), 0xDC00 | (adj & 0x3FF)).as_bytes());
                    }
                }
                ascii_vec.as_slice()
            } else {
                payload_bytes
            };

            let mut braid_hex = Vec::new();
            let mut data = Vec::new();
            if method != "GET" && !raw_payload.is_empty() && raw_payload != b"vacio_absoluto" {
                let mut rand_b = [0u8; 8];
                fill_os_random(&mut rand_b);
                if self.tpm_activo {
                    if let Ok(mut f) = File::open("/dev/hwrng") {
                        let mut hw8 = [0u8; 8];
                        if f.read_exact(&mut hw8).is_ok() {
                            for i in 0..8 { rand_b[i] ^= hw8[i]; }
                        }
                    }
                }
                let jitter_b = extraer_entropia_ignicion().to_le_bytes();
                for i in 0..8 { rand_b[i] ^= jitter_b[i]; }
                braid_hex = hex_encode_ct(&rand_b);
                zeroize_slice(&mut rand_b);

                data.reserve(31 + braid_hex.len() + raw_payload.len());
                data.extend_from_slice(b"{\"X-Braid\": \"");
                data.extend_from_slice(&braid_hex);
                data.extend_from_slice(b"\", \"payload\": ");
                data.extend_from_slice(raw_payload);
                data.push(b'}');
            } else {
                data.extend_from_slice(raw_payload);
            }

            let payload_len = data.len();
            let end_idx = self.api_key.iter().position(|&x| x == 0).unwrap_or(self.api_key.len());
            let llave_original = &self.api_key[..end_idx];
            let usar_estatica = endpoint == "/v1/audit"
                || endpoint.starts_with("/v1/admin/")
                || endpoint.starts_with("/v1/bastion/")
                || endpoint.starts_with("/v1/almacen_frio/");

            let proto_ef = if usar_estatica {
                "GAP32-V4"
            } else if !protocol_override.trim().is_empty() {
                if protocol_override.trim().eq_ignore_ascii_case("GAP32-V4") { "GAP32-V4" } else { "GAP32-V5" }
            } else {
                self.protocol.as_str()
            };

            let two = BigUint::from(2u32);
            let mut est_txt_opt: Option<BigUint> = None;
            let mut est_key_base_opt: Option<BigUint> = None;

            if proto_ef != "GAP32-V5" {
                let mut txt_padded = [0u8; 4096];
                let limite_txt = std::cmp::min(payload_len, 4095);
                txt_padded[..limite_txt].copy_from_slice(&data[..limite_txt]);
                if payload_len > 4095 {
                    for i in 4095..payload_len {
                        let pos_f = i % 4095;
                        let v = (txt_padded[pos_f] ^ data[i] ^ (((i >> 8) as u8) & 0x7F)) & 0x7F;
                        txt_padded[pos_f] = if v != 0 { v } else { 0x01 };
                    }
                }
                let mut est_txt = self.p_hex.clone();
                for &b in &txt_padded {
                    est_txt = (est_txt + BigUint::from(b as u32)).modpow(&two, &self.mod_hex);
                }
                let key_raw: &[u8] = if usar_estatica { llave_original } else { &self.ratchet_state };
                let mut key_padded = [0u8; 256];
                let limit_k = std::cmp::min(key_raw.len(), 256);
                key_padded[..limit_k].copy_from_slice(&key_raw[..limit_k]);
                let mut est_key_base = self.e_hex.clone();
                for &b in &key_padded {
                    est_key_base = (est_key_base + BigUint::from(b as u32)).modpow(&two, &self.mod_hex);
                }
                zeroize_slice(&mut txt_padded);
                zeroize_slice(&mut key_padded);
                est_txt_opt = Some(est_txt);
                est_key_base_opt = Some(est_key_base);
            }

            let deadline = Instant::now() + Duration::from_secs(60);
            let addr = format!("{}:{}", self.base_host, self.base_port);
            let tcp_res = TcpStream::connect(&addr);
            match tcp_res {
                Err(e) => {
                    zeroize_slice(&mut data);
                    format!(r#"{{"error": "FALLO_ENLACE_TCP", "detalle": "{}"}}"#, json_escape_ascii(&e.to_string()))
                }
                Ok(tcp_stream) => {
                    let _ = tcp_stream.set_nodelay(true);
                    let _ = tcp_stream.set_read_timeout(Some(Duration::from_secs(60)));
                    let _ = tcp_stream.set_write_timeout(Some(Duration::from_secs(60)));
                    let conn_res = TlsConnector::builder()
                        .min_protocol_version(Some(Protocol::Tlsv13))
                        .build()
                        .and_then(|c| c.connect(&self.base_host, tcp_stream).map_err(|_| native_tls::Error::from(std::io::Error::new(std::io::ErrorKind::Other, "TLS_HANDSHAKE"))));

                    match conn_res {
                        Err(e) => {
                            zeroize_slice(&mut data);
                            format!(r#"{{"error": "FALLO_NEGOCIACION_TLS", "detalle": "{}"}}"#, json_escape_ascii(&e.to_string()))
                        }
                        Ok(mut tls_stream) => {
                            if !verificar_pin_cert_tls(&tls_stream, &self.cert_pins_hex) {
                                zeroize_slice(&mut data);
                                String::from(r#"{"error":"PINNING_CERTIFICADO","detalle":"Discrepancia MITM detectada."}"#)
                            } else {
                                let t_local = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64;
                                let ts_absoluto = t_local + self.delta_ms_chronos;
                                let mut nonce = format!("{}-{:016x}", ts_absoluto, extraer_entropia_ignicion()).into_bytes();

                                let hw_real = extraer_identificador_hardware(self.tpm_activo, &self.p_hex, &self.e_hex, &self.mod_hex);
                                let hw_alterado = !ct_eq_bytes(self.huella_hardware.as_bytes(), hw_real.as_bytes());

                                let mut firma = if proto_ef == "GAP32-V5" {
                                    let mut key_copy = self.ratchet_state.clone();
                                    if hw_alterado && !key_copy.is_empty() {
                                        key_copy[0] ^= 0xFF;
                                    }
                                    let masa_v5: &[u8] = if method == "GET" || payload_len == 0 { b"vacio_absoluto" } else { &data };
                                    let f = forjar_mac_gap32_v5(masa_v5, &key_copy, &nonce);
                                    zeroize_slice(&mut key_copy);
                                    f
                                } else {
                                    let mut est_key = est_key_base_opt.take().unwrap();
                                    let mut nonce_padded = [0u8; 64];
                                    let limit_n = std::cmp::min(nonce.len(), 64);
                                    nonce_padded[..limit_n].copy_from_slice(&nonce[..limit_n]);
                                    for &b in &nonce_padded {
                                        est_key = (est_key + BigUint::from(b as u32)).modpow(&two, &self.mod_hex);
                                    }
                                    zeroize_slice(&mut nonce_padded);
                                    if hw_alterado {
                                        est_key = (est_key + &self.p_hex) % &self.mod_hex;
                                    }
                                    let colapso = (est_txt_opt.take().unwrap() + est_key).modpow(&two, &self.mod_hex);
                                    let full = format!("{:0>256x}", colapso);
                                    full[full.len() - 256..].as_bytes().to_vec()
                                };

                                let mut ratchet_hex = hex_encode_ct(&self.ratchet_state);
                                let mut full_req = Vec::with_capacity(8192);
                                full_req.extend_from_slice(method.as_bytes());
                                full_req.push(b' ');
                                full_req.extend_from_slice(endpoint.as_bytes());
                                full_req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
                                full_req.extend_from_slice(self.base_host.as_bytes());
                                full_req.extend_from_slice(b"\r\n");

                                if method != "GET" {
                                    full_req.extend_from_slice(b"Content-Type: application/json\r\nContent-Length: ");
                                    full_req.extend_from_slice(payload_len.to_string().as_bytes());
                                    full_req.extend_from_slice(b"\r\n");
                                    if !braid_hex.is_empty() {
                                        full_req.extend_from_slice(b"X-Braid: ");
                                        full_req.extend_from_slice(&braid_hex);
                                        full_req.extend_from_slice(b"\r\n");
                                    }
                                }

                                full_req.extend_from_slice(b"X-Riemann-API-Key: ");
                                full_req.extend_from_slice(llave_original);
                                full_req.extend_from_slice(b"\r\nX-Riemann-Ratchet-State: ");
                                full_req.extend_from_slice(&ratchet_hex);
                                full_req.extend_from_slice(b"\r\nX-GAP32-Signature: ");
                                full_req.extend_from_slice(&firma);
                                full_req.extend_from_slice(b"\r\nX-Riemann-Nonce: ");
                                full_req.extend_from_slice(&nonce);
                                full_req.extend_from_slice(b"\r\nX-GAP32-Hardware: ");
                                full_req.extend_from_slice(self.huella_hardware.as_bytes());
                                full_req.extend_from_slice(b"\r\n");
                                if proto_ef == "GAP32-V5" {
                                    full_req.extend_from_slice(b"X-Riemann-Protocol: GAP32-V5\r\n");
                                }
                                if self.tpm_activo {
                                    full_req.extend_from_slice(b"X-Riemann-TPM-Enclave: Verified\r\n");
                                }
                                if air_gap {
                                    full_req.extend_from_slice(b"X-Riemann-Air-Gap: True\r\n");
                                }
                                full_req.extend_from_slice(b"Connection: close\r\n\r\n");

                                let _ = tls_stream.write_all(&full_req);
                                if method != "GET" {
                                    let _ = tls_stream.write_all(&data);
                                }

                                zeroize_slice(&mut firma);
                                zeroize_slice(&mut nonce);
                                zeroize_slice(&mut ratchet_hex);
                                zeroize_slice(&mut full_req);
                                zeroize_slice(&mut data);
                                zeroize_slice(&mut braid_hex);

                                match leer_respuesta_delimitada(&mut tls_stream, deadline) {
                                    Err(e) => format!(r#"{{"error": "FALLO_TRANSPORTE", "detalle": "{}"}}"#, json_escape_ascii(&e)),
                                    Ok(mut response_data) => {
                                        let sep_opt = response_data.windows(4).position(|w| w == b"\r\n\r\n");
                                        if sep_opt.is_none() {
                                            zeroize_slice(&mut response_data);
                                            String::from(r#"{"error": "RESPUESTA_HTTP_INCOMPLETA"}"#)
                                        } else {
                                            let sep_idx = sep_opt.unwrap();
                                            let hdr_text = String::from_utf8_lossy(&response_data[..sep_idx]).into_owned();
                                            let body_slice = &response_data[sep_idx + 4..];

                                            let mut lines = hdr_text.split("\r\n");
                                            let status_code: u16 = lines
                                                .next()
                                                .and_then(|l| l.split_whitespace().nth(1))
                                                .and_then(|s| s.parse::<u16>().ok())
                                                .unwrap_or(0);

                                            let mut hdr_map: HashMap<String, String> = HashMap::new();
                                            for line in lines {
                                                if let Some((k, v)) = line.split_once(':') {
                                                    hdr_map.insert(k.trim().to_lowercase(), v.trim().to_string());
                                                }
                                            }

                                            if let Some(chr_val) = hdr_map.get("x-riemann-chronos") {
                                                if let Ok(ts_srv) = chr_val.parse::<i64>() {
                                                    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64;
                                                    let delta_cand = ts_srv - now_ms;
                                                    if delta_cand.abs() < 86_400_000 {
                                                        self.delta_ms_chronos = delta_cand;
                                                    }
                                                }
                                            }

                                            let body_vec = if hdr_map.get("transfer-encoding").map(|v| v.to_lowercase().contains("chunked")).unwrap_or(false) {
                                                Self::desencapsular_chunked(body_slice)
                                            } else {
                                                body_slice.to_vec()
                                            };
                                            let body_str = String::from_utf8_lossy(&body_vec).into_owned();
                                            zeroize_slice(&mut response_data);

                                            if status_code != 200 {
                                                let trimmed = body_str.trim();
                                                let detalle = if trimmed.is_empty() { "\"KILL_SWITCH_OPACO\"" } else { trimmed };
                                                format!(r#"{{"error": "RECHAZO_CAPA_CERO", "status": {}, "detalle": {}}}"#, status_code, detalle)
                                            } else if !usar_estatica
                                                && (!hdr_map.get("x-gap32-signature").map(|s| es_hex_estricto(s, 64, 256)).unwrap_or(false)
                                                    || !hdr_map.get("x-riemann-krein-metric").map(|s| s == "0.50000000").unwrap_or(false))
                                            {
                                                String::from(r#"{"error": "DISONANCIA_ATESTACION_SERVIDOR", "detalle": "Falta sello de atestacion mutua L2."}"#)
                                            } else {
                                                if let Some(r_hex) = hdr_map.get("x-riemann-ratchet") {
                                                    if r_hex.len() == 64 {
                                                        let mut ratchet_b = hex_decode_ct(r_hex.as_bytes());
                                                        if ratchet_b.len() == 32 {
                                                            for i in 0..self.ratchet_state.len() {
                                                                self.ratchet_state[i] ^= ratchet_b[i % ratchet_b.len()];
                                                            }
                                                            guardar_ratchet_atomico_libre(
                                                                &self.archivo_estado,
                                                                &self.ratchet_state,
                                                                &self.api_key,
                                                                self.huella_hardware.as_bytes(),
                                                            );
                                                        }
                                                        zeroize_slice(&mut ratchet_b);
                                                    }
                                                }
                                                body_str
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        #[cfg(unix)]
        if let Some(ref lf) = lock_file_opt {
            unsafe { let _ = flock(lf.as_raw_fd(), 8); } // LOCK_UN
        }

        resultado
    }

    // --- 13 MOTORES SOBERANOS ---
    pub fn riemann_mat(&mut self, matriz: &[&str], air_gap: bool) -> Result<String, String> {
        if matriz.is_empty() {
            return Err(String::from("DISONANCIA IEEE-754: Vector vacio."));
        }
        let mut items = Vec::with_capacity(matriz.len());
        for s in matriz {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.len() > 64 {
                return Err(format!("DISONANCIA IEEE-754: Longitud invalida ({})", s));
            }
            let val = trimmed.parse::<f64>().map_err(|_| format!("DISONANCIA IEEE-754: Valor invalido ({})", s))?;
            if !val.is_finite() {
                return Err(format!("DISONANCIA IEEE-754: Valor no finito ({}) bloqueado.", s));
            }
            items.push(format!("\"{}\"", json_escape_ascii(trimmed)));
        }
        let body = format!(r#"{{"datos":[{}]}}"#, items.join(","));
        Ok(self.ejecutar("/v1/oraculo", body.as_bytes(), "POST", air_gap))
    }
    pub fn riemann_cripto(&mut self, msg: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"msg":"{}"}}"#, json_escape_ascii(msg));
        self.ejecutar("/v1/cripto", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_vault(&mut self, b64: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"archivo_base64":"{}"}}"#, json_escape_ascii(b64));
        self.ejecutar("/v1/vault", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_blok(&mut self, tx: &[&str], air_gap: bool) -> String {
        let items: Vec<String> = tx.iter().map(|s| format!("\"{}\"", json_escape_ascii(s))).collect();
        let body = format!(r#"{{"tx":[{}]}}"#, items.join(","));
        self.ejecutar("/v1/por", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_vortice(&mut self, b64: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"archivo_base64":"{}"}}"#, json_escape_ascii(b64));
        self.ejecutar("/v1/vortice", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_firm(&mut self, b64: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"documento_base64":"{}"}}"#, json_escape_ascii(b64));
        self.ejecutar("/v1/firm", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_fin(&mut self, air_gap: bool) -> String {
        self.ejecutar("/v1/rng", b"vacio_absoluto", "GET", air_gap)
    }
    pub fn riemann_signature(&mut self, semilla: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"semilla":"{}"}}"#, json_escape_ascii(semilla));
        self.ejecutar("/v1/diofantica", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_spectra(&mut self, trama: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"trama":"{}"}}"#, json_escape_ascii(trama));
        self.ejecutar("/v1/spectra", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_chronos(&mut self, nodo: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"nodo":"{}"}}"#, json_escape_ascii(nodo));
        self.ejecutar("/v1/chronos", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_zk(&mut self, cipher: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"cipher":"{}"}}"#, json_escape_ascii(cipher));
        self.ejecutar("/v1/zk_audit", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_nexus(&mut self, telemetria_bio: &str, air_gap: bool) -> String {
        let body = format!(r#"{{"telemetria_bio":"{}"}}"#, json_escape_ascii(telemetria_bio));
        self.ejecutar("/v1/nexus", body.as_bytes(), "POST", air_gap)
    }
    pub fn riemann_supra(&mut self, air_gap: bool) -> String {
        self.ejecutar("/v1/supra", b"vacio_absoluto", "POST", air_gap)
    }
    pub fn auditoria(&mut self) -> String {
        self.ejecutar("/v1/audit", b"vacio_absoluto", "GET", false)
    }

    // --- PRIMITIVAS POST-CUÁNTICAS Y AEAD V5.9 ---
    pub fn pq_keygen(&mut self, modo: &str, altura: u32) -> String {
        let m = if modo.is_empty() { "xmss" } else { modo };
        let body = format!(r#"{{"altura":{},"modo":"{}"}}"#, altura, json_escape_ascii(m));
        self.ejecutar("/v1/pq/keygen", body.as_bytes(), "POST", false)
    }
    pub fn pq_sign(&mut self, mensaje: &str, private_key: &str, public_key: &str, modo: &str, leaf_index: Option<u32>) -> String {
        let m = if modo.is_empty() { "xmss" } else { modo };
        let leaf_json = match leaf_index {
            Some(idx) => idx.to_string(),
            None => String::from("\"auto\""),
        };
        let body = format!(
            r#"{{"leaf_index":{},"mensaje":"{}","modo":"{}","private_key":"{}","public_key":"{}"}}"#,
            leaf_json,
            json_escape_ascii(mensaje),
            json_escape_ascii(m),
            json_escape_ascii(private_key),
            json_escape_ascii(public_key),
        );
        self.ejecutar("/v1/pq/sign", body.as_bytes(), "POST", false)
    }
    pub fn pq_verify(&mut self, mensaje: &str, firma: &str, public_key: &str, modo: &str) -> String {
        let m = if modo.is_empty() { "xmss" } else { modo };
        let body = format!(
            r#"{{"firma":"{}","mensaje":"{}","modo":"{}","public_key":"{}"}}"#,
            json_escape_ascii(firma),
            json_escape_ascii(mensaje),
            json_escape_ascii(m),
            json_escape_ascii(public_key),
        );
        self.ejecutar("/v1/pq/verify", body.as_bytes(), "POST", false)
    }
    pub fn blok_cifrar(&mut self, datos: &str, hash_anterior: &str) -> String {
        let ha = if hash_anterior.is_empty() { "GENESIS" } else { hash_anterior };
        let body = format!(r#"{{"datos":"{}","hash_anterior":"{}"}}"#, json_escape_ascii(datos), json_escape_ascii(ha));
        self.ejecutar("/v1/blok/cifrar", body.as_bytes(), "POST", false)
    }
    pub fn blok_descifrar_aead(&mut self, cifrado_hex: &str, sello_bloque: &str, hash_anterior: &str) -> String {
        let ha = if hash_anterior.is_empty() { "GENESIS" } else { hash_anterior };
        let body = format!(
            r#"{{"cifrado_hex":"{}","hash_anterior":"{}","sello_bloque":"{}"}}"#,
            json_escape_ascii(cifrado_hex),
            json_escape_ascii(ha),
            json_escape_ascii(sello_bloque),
        );
        self.ejecutar("/v1/blok/descifrar_aead", body.as_bytes(), "POST", false)
    }

    fn purgar_ram(&mut self) {
        zeroize_slice(&mut self.api_key);
        zeroize_slice(&mut self.ratchet_state);
        #[cfg(unix)]
        unsafe {
            if !self.api_key.is_empty() {
                let _ = munlock(self.api_key.as_ptr() as *const core::ffi::c_void, self.api_key.len());
            }
            if !self.ratchet_state.is_empty() {
                let _ = munlock(self.ratchet_state.as_ptr() as *const core::ffi::c_void, self.ratchet_state.len());
            }
        }
    }

    pub fn destruir_llave(&mut self) {
        let k_len = self.api_key.len();
        self.purgar_ram();
        if let Ok(meta) = std::fs::symlink_metadata(&self.archivo_estado) {
            if meta.file_type().is_file() && !meta.file_type().is_symlink() {
                if let Ok(mut f) = OpenOptions::new().write(true).open(&self.archivo_estado) {
                    let zeros = vec![0u8; std::cmp::max(meta.len() as usize, k_len + 64)];
                    let _ = f.write_all(&zeros);
                    let _ = f.sync_all();
                }
            }
        }
        let _ = std::fs::remove_file(&self.archivo_estado);
        let _ = std::fs::remove_file(format!("{}.lock", self.archivo_estado));
    }
}

impl Drop for RiemannSDK {
    fn drop(&mut self) {
        self.purgar_ram();
    }
}

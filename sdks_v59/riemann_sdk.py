import time
import os
import stat
import socket
import ctypes
import ssl
import struct
import gmpy2
import orjson
import gc
import secrets
import threading
import uuid
import platform
from decimal import Decimal, InvalidOperation
from urllib.parse import urlparse
from typing import List, Any

try:
    import fcntl
except ImportError:
    fcntl = None

# ==============================================================================
#  ARROYO RIEMANN TECHNOLOGIES SpA — SDK B2B PYTHON (V5.9 FINAL)
#  Protocolos: GAP32-V5 (Sponge-1024 Keyed-First 64-Block O(1)) + GAP32-V4 CT
#  Incluye: 13 Motores + XMSS/WOTS-D1024 + Blok AEAD + Apertura Sobres ART-AEAD-V59
#  Blindaje: Ratchet AEAD (R58A) + mlock/VirtualLock + POST + Multi-Pin TLS 1.3
# ==============================================================================

C_ID  = gmpy2.mpz("F618033988749894848204586834365638117720309179805762862135448622705260462818902449707207204189391137484754088075386891752126633862223536931793180060766726354433389086", 16)
C_PAY = gmpy2.mpz("F718281828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132328", 16)
C_RAT = gmpy2.mpz("F818481828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132329", 16)
MOD_HEX = gmpy2.mpz("F" + "0" * 254 + "1", 16)
_EXP_TWO = gmpy2.mpz(2)
_TIENE_POWMOD_SEC = hasattr(gmpy2, "powmod_sec")
_POWMOD_CT = gmpy2.powmod_sec if _TIENE_POWMOD_SEC else gmpy2.powmod

SPONGE_IV_16 = (
    0x9e3779b97f4a7c15, 0xb7e151628aed2a6b, 0x243f6a8885a308d3, 0x6a09e667f3bcc908,
    0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0x93c467e37db0c7a4, 0xb17217f7d1cf79ac,
    0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179, 0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17,
)
GOLDEN_HEX   = 0x9e3779b97f4a7c15
PRIME_DISP_1 = 0xbf58476d1ce4e5b9
PRIME_DISP_2 = 0x94d049bb133111eb
M64 = 0xFFFFFFFFFFFFFFFF
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
HEX_CHARS_SET = frozenset("0123456789abcdefABCDEF")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_POST_CACHE = {"ok": False, "sac_256_pct": 0.0, "aead_ok": False, "powmod_sec": _TIENE_POWMOD_SEC}

def inmolacion_fisica(buffer: bytearray) -> None:
    if isinstance(buffer, bytearray) and len(buffer) > 0:
        try:
            ctypes.memset(ctypes.addressof(ctypes.c_char.from_buffer(buffer)), 0, len(buffer))
        except Exception:
            for i in range(len(buffer)):
                buffer[i] = 0

def _rotl64(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & M64

def _hex_encode_ct_bytearray(src) -> bytearray:
    out = bytearray(len(src) * 2)
    for i, b in enumerate(src):
        hi = (b >> 4) & 0x0F
        lo = b & 0x0F
        out[i * 2]     = (48 + hi) + (((9 - hi) >> 31) & 1) * 39
        out[i * 2 + 1] = (48 + lo) + (((9 - lo) >> 31) & 1) * 39
    return out

def _validar_vector_finito(matriz: List[Any]) -> List[str]:
    if not matriz or not isinstance(matriz, (list, tuple)):
        raise ValueError("DISONANCIA IEEE-754: El vector numerico no puede estar vacio.")
    salida = []
    for d in matriz:
        if isinstance(d, bool):
            raise ValueError("DISONANCIA IEEE-754: Booleano no permitido en vector numerico.")
        s_d = str(d).strip()
        if not s_d or len(s_d) > 64 or "nan" in s_d.lower() or "inf" in s_d.lower():
            raise ValueError(f"DISONANCIA IEEE-754: Valor no finito o fuera de cota ({d}).")
        try:
            dec = Decimal(s_d)
        except InvalidOperation:
            raise ValueError(f"DISONANCIA IEEE-754: Decimal invalido ({d}).")
        if not dec.is_finite() or (dec != 0 and abs(dec.adjusted()) > 1000):
            raise ValueError(f"DISONANCIA IEEE-754: Exponente fuera de cota ({d}).")
        salida.append(s_d)
    return salida

# ==============================================================================
# ESPONJA DIOFÁNTICA-ARX 1024-BIT (BIT-IDÉNTICA A motor_core.so V5.1)
# ==============================================================================
def _mix4_biyectivo(a: int, b: int, c: int, d: int, rc: int):
    a = (a + (b ^ rc)) & M64
    d = _rotl64(d ^ a, 32)
    c = (c + d) & M64
    b = _rotl64(b ^ c, 24)
    a = ((a + b) * PRIME_DISP_1) & M64
    a ^= (a >> 31)
    d = _rotl64(d ^ a, 16)
    c = ((c + d) * PRIME_DISP_2) & M64
    c ^= (c >> 29)
    b = _rotl64(b ^ c, 7)
    return a, b, c, d

def _sponge1024_permute(s: list, domain_rc: int) -> None:
    for r in range(24):
        rc0 = domain_rc ^ ((GOLDEN_HEX * (r * 4 + 1)) & M64)
        rc1 = domain_rc ^ ((GOLDEN_HEX * (r * 4 + 2)) & M64)
        rc2 = domain_rc ^ ((GOLDEN_HEX * (r * 4 + 3)) & M64)
        rc3 = domain_rc ^ ((GOLDEN_HEX * (r * 4 + 4)) & M64)

        s[0], s[4], s[8],  s[12] = _mix4_biyectivo(s[0], s[4], s[8],  s[12], rc0)
        s[1], s[5], s[9],  s[13] = _mix4_biyectivo(s[1], s[5], s[9],  s[13], rc1)
        s[2], s[6], s[10], s[14] = _mix4_biyectivo(s[2], s[6], s[10], s[14], rc2)
        s[3], s[7], s[11], s[15] = _mix4_biyectivo(s[3], s[7], s[11], s[15], rc3)

        s[0], s[5], s[10], s[15] = _mix4_biyectivo(s[0], s[5], s[10], s[15], _rotl64(rc0, 19))
        s[1], s[6], s[11], s[12] = _mix4_biyectivo(s[1], s[6], s[11], s[12], _rotl64(rc1, 29))
        s[2], s[7], s[8],  s[13] = _mix4_biyectivo(s[2], s[7], s[8],  s[13], _rotl64(rc2, 37))
        s[3], s[4], s[9],  s[14] = _mix4_biyectivo(s[3], s[4], s[9],  s[14], _rotl64(rc3, 47))

        r0, r1, r2, r3 = s[0], s[1], s[2], s[3]
        s[0], s[1], s[2], s[3]     = s[4],  s[5],  s[6],  s[7]
        s[4], s[5], s[6], s[7]     = s[8],  s[9],  s[10], s[11]
        s[8], s[9], s[10], s[11]   = s[12], s[13], s[14], s[15]
        s[12], s[13], s[14], s[15] = r0, r1, r2, r3

def sponge1024_digest(domain_sep: int, campos: list, out_bytes: int = 32, min_blocks_ct: int = 1) -> bytes:
    s = list(SPONGE_IV_16)
    stream = bytearray()
    tail = bytearray(64)
    try:
        s[12] ^= domain_sep
        s[15] ^= _rotl64(domain_sep, 31) ^ GOLDEN_HEX

        for campo in campos:
            stream.extend(struct.pack("<Q", len(campo)))
            if campo:
                stream.extend(campo)

        total_bytes = len(stream)
        blocks_absorbed = 0
        off = 0
        while off + 64 <= total_bytes:
            words = struct.unpack_from("<8Q", stream, off)
            for i in range(8):
                s[i] ^= words[i]
            _sponge1024_permute(s, domain_sep ^ blocks_absorbed)
            blocks_absorbed += 1
            off += 64

        rem = total_bytes - off
        if rem > 0:
            tail[:rem] = stream[off:]
        tail[rem] = 0x80
        tail[63] ^= 0x01
        s[13] ^= (total_bytes * GOLDEN_HEX) & M64
        words = struct.unpack("<8Q", tail)
        for i in range(8):
            s[i] ^= words[i]
        _sponge1024_permute(s, domain_sep ^ blocks_absorbed)
        blocks_absorbed += 1

        if blocks_absorbed < min_blocks_ct:
            dummy = list(SPONGE_IV_16)
            for b in range(blocks_absorbed, min_blocks_ct):
                _sponge1024_permute(dummy, domain_sep ^ b)

        out = bytearray()
        sq_ctr = 0
        while len(out) < out_bytes:
            blk = struct.pack("<8Q", *(s[i] ^ _rotl64(s[i + 8], 29) for i in range(8)))
            need = out_bytes - len(out)
            out.extend(blk[:need])
            if len(out) < out_bytes:
                sq_ctr += 1
                _sponge1024_permute(s, domain_sep ^ 0x53515545455A4500 ^ sq_ctr)
        return bytes(out)
    finally:
        inmolacion_fisica(stream)
        inmolacion_fisica(tail)
        for i in range(16):
            s[i] = 0

def forjar_mac_gap32_v5_ba(txt, key, nonce) -> bytearray:
    tag = bytearray(sponge1024_digest(0x47415033325F5635, [key, nonce, txt], out_bytes=128, min_blocks_ct=64))
    try:
        return _hex_encode_ct_bytearray(tag)
    finally:
        inmolacion_fisica(tag)

def espectrometria_l1_cache():
    max_jitter, entropia = 0, GOLDEN_HEX
    for _ in range(512):
        t1, t2 = time.perf_counter_ns(), time.perf_counter_ns()
        delta = (t2 - t1) & M64
        if delta > max_jitter:
            max_jitter = delta
        entropia = _rotl64(entropia, 7) ^ delta
    entropia ^= int.from_bytes(os.urandom(8), "big")
    entropia = ((entropia ^ (entropia >> 30)) * PRIME_DISP_1) & M64
    entropia = ((entropia ^ (entropia >> 27)) * PRIME_DISP_2) & M64
    return (entropia ^ (entropia >> 31)) & M64, max_jitter > 2000

# ==============================================================================
# AEAD SPONGE-1024 (R58A) — PERSISTENCIA .ram Y APERTURA DE SOBRES ART-AEAD-V59
# ==============================================================================
def sellar_aead_sponge1024(plano: bytearray, clave: bytearray, contexto: bytes) -> bytes:
    jitter, _ = espectrometria_l1_cache()
    nonce16 = sponge1024_digest(
        0x4E4F4E43455F5635,
        [os.urandom(32), struct.pack("<QQ", time.perf_counter_ns(), jitter), contexto],
        out_bytes=16,
        min_blocks_ct=1
    )
    ks = bytearray(sponge1024_digest(0x5241545F454E4335, [clave, contexto, nonce16], out_bytes=len(plano), min_blocks_ct=2))
    ct = bytearray(len(plano))
    try:
        for i in range(len(plano)):
            ct[i] = plano[i] ^ ks[i]
        mac32 = sponge1024_digest(0x5241545F4D414335, [clave, contexto, nonce16, ct], out_bytes=32, min_blocks_ct=2)
        return b"R58A" + nonce16 + mac32 + bytes(ct)
    finally:
        inmolacion_fisica(ks)
        inmolacion_fisica(ct)

def abrir_aead_sponge1024(paquete: bytes, clave: bytearray, contexto: bytes):
    if not isinstance(paquete, (bytes, bytearray)) or len(paquete) < 52 or paquete[:4] != b"R58A":
        return None
    nonce16 = bytes(paquete[4:20])
    mac32 = bytes(paquete[20:52])
    ct = bytes(paquete[52:])
    mac_calc = sponge1024_digest(0x5241545F4D414335, [clave, contexto, nonce16, ct], out_bytes=32, min_blocks_ct=2)
    if not secrets.compare_digest(mac_calc, mac32):
        return None
    ks = bytearray(sponge1024_digest(0x5241545F454E4335, [clave, contexto, nonce16], out_bytes=len(ct), min_blocks_ct=2))
    plano = bytearray(len(ct))
    try:
        for i in range(len(ct)):
            plano[i] = ct[i] ^ ks[i]
        return plano
    finally:
        inmolacion_fisica(ks)

def abrir_sobre_credencial_aead(sobre_texto: str, codigo_apertura: str, corporacion: str) -> bytearray:
    """Abre un sobre ART-AEAD-V59:<HEX> recibido por correo y retorna bytearray mutable listo para RiemannSDK."""
    limpio = sobre_texto.strip()
    if ":" in limpio:
        limpio = limpio.split(":", 1)[1].strip()
    paquete = bytes.fromhex(limpio)
    pin_ba = bytearray(codigo_apertura.strip().encode("ascii"))
    try:
        plano = abrir_aead_sponge1024(paquete, pin_ba, corporacion.strip().encode("utf-8"))
        if plano is None:
            raise ValueError("DISONANCIA AEAD: Codigo de apertura, corporacion o sobre invalido.")
        return plano
    finally:
        inmolacion_fisica(pin_ba)

def _post_cripto_b2b() -> None:
    if _POST_CACHE["ok"]:
        return
    m1 = bytes((i * 37 + 11) & 0xFF for i in range(4200))
    m2 = bytearray(m1)
    m2[0] ^= 0x5A
    m2[4095] ^= 0x5A
    t1 = sponge1024_digest(0x47415033325F5635, [b"K_POST", b"N_POST", m1], out_bytes=32, min_blocks_ct=1)
    t2 = sponge1024_digest(0x47415033325F5635, [b"K_POST", b"N_POST", bytes(m2)], out_bytes=32, min_blocks_ct=1)
    diff = (int.from_bytes(t1, "big") ^ int.from_bytes(t2, "big")).bit_count()
    sac_pct = round((diff * 100.0) / 256.0, 2)

    k_t = bytearray(b"CLAVE_POST_B2B_V59")
    p_t = bytearray(b"ESTADO_RATCHET_0123456789ABCDEF")
    pkt = bytearray(sellar_aead_sponge1024(p_t, k_t, b"CTX_B2B"))
    dec_ok = abrir_aead_sponge1024(bytes(pkt), k_t, b"CTX_B2B")
    pkt[-1] ^= 0x01
    dec_bad = abrir_aead_sponge1024(bytes(pkt), k_t, b"CTX_B2B")
    aead_ok = (dec_ok == p_t) and (dec_bad is None)
    inmolacion_fisica(k_t)
    inmolacion_fisica(p_t)
    if dec_ok is not None:
        inmolacion_fisica(dec_ok)

    if t1 == t2 or not (34.0 <= sac_pct <= 66.0) or not aead_ok:
        raise RuntimeError(f"FALLO_POST_SDK_B2B_V59: SAC={sac_pct}% AEAD={aead_ok}")
    _POST_CACHE["ok"] = True
    _POST_CACHE["sac_256_pct"] = sac_pct
    _POST_CACHE["aead_ok"] = aead_ok

def _derivar_etiqueta_estado(key_bytes: bytearray) -> str:
    acc = C_ID
    lim = min(len(key_bytes), 64)
    for i in range(lim):
        acc = _POWMOD_CT(gmpy2.add(acc, key_bytes[i] & 0xFF), _EXP_TWO, MOD_HEX)
    return gmpy2.digits(acc, 16).zfill(64)[-16:].lower()

def _derivar_id_sustrato_10hex() -> str:
    material = bytearray()
    for ruta_hw in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        if os.path.exists(ruta_hw):
            try:
                fd = os.open(ruta_hw, os.O_RDONLY | _O_NOFOLLOW)
                try:
                    raw_id = os.read(fd, 128).strip()
                finally:
                    os.close(fd)
                if raw_id:
                    material.extend(raw_id)
                    break
            except Exception:
                pass
    material.extend(f"|{platform.node()}|{platform.machine()}".encode("utf-8", errors="ignore"))
    acc = C_ID ^ C_PAY
    for b in material[:128]:
        acc = _POWMOD_CT(gmpy2.add(acc, b), _EXP_TWO, MOD_HEX)
    inmolacion_fisica(material)
    res = gmpy2.digits(acc, 16).zfill(64)[-10:].lower()
    return res if not all(c == "0" for c in res) else "1618033988"

def _obtener_huella_hardware() -> bytes:
    mac_val = uuid.getnode() & 0xFFFFFFFFFF
    mac_hex = f"{mac_val:010x}"
    if all(c == "0" for c in mac_hex):
        mac_hex = _derivar_id_sustrato_10hex()
    if os.name == "nt":
        sufijo = "-WIN_x86_64"
        try:
            if ctypes.windll.LoadLibrary("tbs.dll"):
                sufijo = "-TPM2_WIN"
        except Exception:
            pass
        return f"0x{mac_hex}{sufijo}".encode("ascii")
    tpm_ok = os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0")
    pcr_tag = ""
    if tpm_ok and os.path.exists("/sys/class/tpm/tpm0/pcr-sha256/0"):
        try:
            with open("/sys/class/tpm/tpm0/pcr-sha256/0", "r", encoding="ascii", errors="ignore") as fp:
                val = fp.read().strip()
                if len(val) >= 8:
                    pcr_tag = f"-{val[:8]}"
        except Exception:
            pass
    return f"0x{mac_hex}{f'-TPM2{pcr_tag}' if tpm_ok else '-BAREMETAL_L1'}".encode("ascii")

def _validar_endpoint_y_metodo(endpoint: bytes, method: bytes) -> None:
    if method not in (b"GET", b"POST"):
        raise ValueError("DOCTRINA ZERO-TRUST: Solo metodos GET/POST permitidos.")
    if not endpoint or not endpoint.startswith(b"/") or len(endpoint) > 256:
        raise ValueError("DOCTRINA ZERO-TRUST: Endpoint invalido.")
    if b".." in endpoint or b"\r" in endpoint or b"\n" in endpoint or b"\x00" in endpoint or b" " in endpoint:
        raise ValueError("DOCTRINA ZERO-TRUST: Caracteres ilegales en endpoint.")

class RiemannSDK:
    __slots__ = [
        'api_key_bytes', 'ratchet_state', 'base_host', 'base_port',
        'huella_hardware', 'libc', 'delta_ms_chronos', 'archivo_estado',
        '_lock', '_mlock_regs', 'protocol', 'cert_pins_hex',
        'strict_shm', 'ratchet_tamper_detectado'
    ]

    def __init__(self, api_key_bytes: bytearray, gateway_url: str = "https://artriemann.com",
                 protocol: str = "GAP32-V5", cert_pin_hex: str = "", strict_shm: bool = False) -> None:
        _post_cripto_b2b()

        if not isinstance(api_key_bytes, bytearray) or len(api_key_bytes) == 0:
            raise TypeError("VIOLACION ESTRUCTURAL: La credencial debe ser bytearray mutable no vacio.")
        if not isinstance(gateway_url, str) or not gateway_url.startswith("https://"):
            raise ValueError("DOCTRINA ZERO-TRUST: Solo esquema https:// permitido en Capa Cero.")
        if any(ch in gateway_url for ch in ("\r", "\n", " ", "\x00")):
            raise ValueError("DOCTRINA ZERO-TRUST: Caracteres de control prohibidos en URL.")

        parsed = urlparse(gateway_url.strip())
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("DOCTRINA ZERO-TRUST: URL de Gateway invalida.")

        self._lock = threading.Lock()
        self.base_host = parsed.hostname
        self.base_port = parsed.port or 443
        self.api_key_bytes = api_key_bytes
        self.protocol = protocol.strip().upper() if protocol.strip().upper() in ("GAP32-V4", "GAP32-V5") else "GAP32-V5"
        self.cert_pins_hex = [p.strip().lower() for p in cert_pin_hex.split(",") if p.strip()]
        self.strict_shm = bool(strict_shm)
        self.ratchet_tamper_detectado = False
        self.huella_hardware = _obtener_huella_hardware()
        etiqueta = _derivar_etiqueta_estado(self.api_key_bytes)

        if os.name == "nt":
            dir_volatil = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "ART_SpA_State")
            os.makedirs(dir_volatil, exist_ok=True)
            self.archivo_estado = os.path.join(dir_volatil, f"art_cliente_{etiqueta}.ram")
        else:
            self.archivo_estado = f"/dev/shm/art_cliente_{etiqueta}.ram"

        self.ratchet_state = self._cargar_ratchet_desde_disco_seguro()
        self.delta_ms_chronos = 0
        self._mlock_regs = []

        try:
            addr_k = ctypes.addressof(ctypes.c_char.from_buffer(self.api_key_bytes))
            addr_r = ctypes.addressof(ctypes.c_char.from_buffer(self.ratchet_state))
            if os.name == "nt":
                self.libc = ctypes.windll.kernel32
                self.libc.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                self.libc.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                if self.libc.VirtualLock(ctypes.c_void_p(addr_k), len(self.api_key_bytes)):
                    self._mlock_regs.append((addr_k, len(self.api_key_bytes)))
                if self.libc.VirtualLock(ctypes.c_void_p(addr_r), len(self.ratchet_state)):
                    self._mlock_regs.append((addr_r, len(self.ratchet_state)))
            else:
                self.libc = ctypes.CDLL("libc.so.6")
                self.libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                self.libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                if self.libc.mlock(ctypes.c_void_p(addr_k), len(self.api_key_bytes)) == 0:
                    self._mlock_regs.append((addr_k, len(self.api_key_bytes)))
                if self.libc.mlock(ctypes.c_void_p(addr_r), len(self.ratchet_state)) == 0:
                    self._mlock_regs.append((addr_r, len(self.ratchet_state)))
        except Exception:
            self.libc = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.destruir_llave()
        return False

    def _cargar_ratchet_desde_disco_seguro(self) -> bytearray:
        if not os.path.exists(self.archivo_estado):
            return bytearray(self.api_key_bytes)
        try:
            fd = os.open(self.archivo_estado, os.O_RDONLY | _O_NOFOLLOW)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    self.ratchet_tamper_detectado = True
                    if self.strict_shm:
                        raise RuntimeError("KILL_SWITCH_RATCHET_SHM_TIPO")
                    return bytearray(self.api_key_bytes)
                if os.name != "nt" and (st.st_uid != os.geteuid() or (st.st_mode & 0o077) != 0):
                    self.ratchet_tamper_detectado = True
                    if self.strict_shm:
                        raise RuntimeError("KILL_SWITCH_RATCHET_SHM_PERMISOS")
                    return bytearray(self.api_key_bytes)
                raw = os.read(fd, len(self.api_key_bytes) + 64)
            finally:
                os.close(fd)

            if raw.startswith(b"R58A"):
                plano = abrir_aead_sponge1024(raw, self.api_key_bytes, self.huella_hardware)
                if plano is not None and len(plano) == len(self.api_key_bytes):
                    return plano
                self.ratchet_tamper_detectado = True
                if self.strict_shm:
                    raise RuntimeError("KILL_SWITCH_RATCHET_SHM_MAC")
                return bytearray(self.api_key_bytes)

            if len(raw) == len(self.api_key_bytes):
                return bytearray(raw)
        except RuntimeError:
            raise
        except Exception:
            pass
        return bytearray(self.api_key_bytes)

    def _guardar_ratchet_atomico(self) -> None:
        ruta_tmp = f"{self.archivo_estado}.{os.getpid()}.tmp"
        paquete_aead = sellar_aead_sponge1024(self.ratchet_state, self.api_key_bytes, self.huella_hardware)
        try:
            fd_out = os.open(ruta_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW, 0o600)
            if os.name != "nt":
                os.fchmod(fd_out, 0o600)
            with os.fdopen(fd_out, "wb") as f:
                f.write(paquete_aead)
                f.flush()
                os.fsync(f.fileno())
            os.replace(ruta_tmp, self.archivo_estado)
        except Exception:
            if os.path.exists(ruta_tmp):
                try:
                    os.remove(ruta_tmp)
                except Exception:
                    pass

    def _extraer_llave_limpia_ba(self) -> bytearray:
        idx0 = self.api_key_bytes.find(b"\x00")
        fin = idx0 if idx0 >= 0 else len(self.api_key_bytes)
        ini = 0
        while ini < fin and self.api_key_bytes[ini] in (32, 9, 10, 13):
            ini += 1
        while fin > ini and self.api_key_bytes[fin - 1] in (32, 9, 10, 13):
            fin -= 1
        return bytearray(self.api_key_bytes[ini:fin])

    def _abrir_tunel_tls13(self, timeout: float = 60.0) -> ssl.SSLSocket:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        ctx.options |= getattr(ssl, "OP_NO_TICKET", 0)

        sock = socket.create_connection((self.base_host, self.base_port), timeout=min(10.0, timeout))
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tls_sock = ctx.wrap_socket(sock, server_hostname=self.base_host)
        if self.cert_pins_hex:
            der = tls_sock.getpeercert(binary_form=True)
            if not der:
                tls_sock.close()
                raise ssl.SSLError("PINNING_CERTIFICADO: Sin certificado binario.")
            pin_calc = sponge1024_digest(0x434552545F50494E, [der], out_bytes=32, min_blocks_ct=1).hex()
            if not any(secrets.compare_digest(pin_calc, p) for p in self.cert_pins_hex):
                tls_sock.close()
                raise ssl.SSLError("PINNING_CERTIFICADO: Discrepancia MITM detectada.")
        return tls_sock

    def post_diagnostico_local(self) -> dict:
        return {
            "sdk": "python",
            "version": "V5.9-SPONGE1024-AEAD-SHM",
            "protocolo_defecto": self.protocol,
            "post_ok": _POST_CACHE["ok"],
            "sac_256_pct": _POST_CACHE["sac_256_pct"],
            "powmod_sec_ct": _POST_CACHE["powmod_sec"],
            "aead_ram_sellado": _POST_CACHE["aead_ok"],
            "ratchet_tamper_detectado": self.ratchet_tamper_detectado,
            "huella_hardware": self.huella_hardware.decode("ascii"),
            "chronos_delta_ms": self.delta_ms_chronos,
            "mlock_paginas": len(self._mlock_regs),
        }

    def calibrar_reloj_chronos(self) -> None:
        tls_sock = None
        key_ba = bytearray()
        req_ba = bytearray()
        try:
            tls_sock = self._abrir_tunel_tls13(timeout=6.0)
            key_ba = self._extraer_llave_limpia_ba()
            req_ba.extend(b"GET /v1/audit HTTP/1.1\r\nHost: " + self.base_host.encode("ascii") + b"\r\nX-Riemann-API-Key: ")
            req_ba.extend(key_ba)
            req_ba.extend(b"\r\nConnection: close\r\n\r\n")

            t_start = time.time_ns() // 1000000
            tls_sock.sendall(memoryview(req_ba))
            resp_bytes = tls_sock.recv(4096)
            t_end = time.time_ns() // 1000000

            resp_str = resp_bytes.decode("utf-8", errors="ignore")
            lineas = resp_str.split("\r\n")
            if not lineas or " 200 " not in lineas[0]:
                return
            chronos_match = next(
                (line.split(":", 1)[1].strip() for line in lineas[1:] if line.lower().startswith("x-riemann-chronos:")),
                None
            )
            if chronos_match and chronos_match.isdigit():
                delta_cand = int(chronos_match) - (t_start + ((t_end - t_start) // 2))
                if abs(delta_cand) < 86_400_000:
                    self.delta_ms_chronos = delta_cand
        except Exception:
            pass
        finally:
            inmolacion_fisica(key_ba)
            inmolacion_fisica(req_ba)
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except Exception:
                    pass

    def ejecutar(self, endpoint: bytes, data: bytearray, method: bytes = b"POST",
                 air_gap: bool = False, protocol_override: str = "") -> bytearray:
        _validar_endpoint_y_metodo(endpoint, method)
        with self._lock:
            lock_f = None
            if fcntl is not None:
                try:
                    fd_l = os.open(f"{self.archivo_estado}.lock", os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
                    os.fchmod(fd_l, 0o600)
                    lock_f = os.fdopen(fd_l, "r+")
                    fcntl.flock(lock_f, fcntl.LOCK_EX)
                except Exception:
                    lock_f = None
            try:
                recargado = self._cargar_ratchet_desde_disco_seguro()
                self.ratchet_state[:] = recargado
                inmolacion_fisica(recargado)
                return self._ejecutar_sincronizado(endpoint, bytearray(data), method, air_gap, protocol_override)
            finally:
                if lock_f is not None:
                    try:
                        fcntl.flock(lock_f, fcntl.LOCK_UN)
                        lock_f.close()
                    except Exception:
                        pass

    def _ejecutar_sincronizado(self, endpoint: bytes, data: bytearray, method: bytes = b"POST",
                               air_gap: bool = False, protocol_override: str = "") -> bytearray:
        gc_estaba_activo = gc.isenabled()
        tls_sock = None
        req_buffer = bytearray()
        firma_hex = bytearray()
        nonce = bytearray()
        txt_padded = bytearray(4096)
        key_padded = bytearray(256)
        nonce_padded = bytearray(64)
        ratchet_bytes = bytearray()
        llave_orig_ba = bytearray()
        key_raw_ba = bytearray()
        ratchet_hex_ba = bytearray()

        try:
            if gc_estaba_activo:
                gc.disable()

            braid_str = secrets.token_hex(8).encode("ascii") if method != b"GET" and len(data) > 0 and data != b"vacio_absoluto" else b""
            if braid_str:
                env = bytearray(b'{"X-Braid": "' + braid_str + b'", "payload": ' + bytes(data) + b'}')
                inmolacion_fisica(data)
                data = env

            payload_len = len(data)
            usar_estatica = (
                endpoint == b"/v1/audit"
                or endpoint.startswith(b"/v1/admin/")
                or endpoint.startswith(b"/v1/bastion/")
                or endpoint.startswith(b"/v1/almacen_frio/")
            )
            proto_ef = (protocol_override or self.protocol).strip().upper()
            if usar_estatica:
                proto_ef = "GAP32-V4"

            llave_orig_ba = self._extraer_llave_limpia_ba()
            key_raw_ba = bytearray(llave_orig_ba) if usar_estatica else bytearray(self.ratchet_state)

            est_txt = None
            est_key_base = None
            if proto_ef != "GAP32-V5":
                limite_txt = payload_len if payload_len < 4096 else 4095
                txt_padded[:limite_txt] = data[:limite_txt]
                if payload_len > 4095:
                    for idx_extra in range(4095, payload_len):
                        pos_f = idx_extra % 4095
                        v = (txt_padded[pos_f] ^ data[idx_extra] ^ ((idx_extra >> 8) & 0x7F)) & 0x7F
                        txt_padded[pos_f] = v if v != 0 else 0x01

                est_txt = C_ID
                for i in range(4096):
                    est_txt = _POWMOD_CT(gmpy2.add(est_txt, txt_padded[i] & 0xFF), _EXP_TWO, MOD_HEX)

                limit_k = min(len(key_raw_ba), 256)
                key_padded[:limit_k] = key_raw_ba[:limit_k]
                est_key_base = C_PAY
                for i in range(256):
                    est_key_base = _POWMOD_CT(gmpy2.add(est_key_base, key_padded[i] & 0xFF), _EXP_TWO, MOD_HEX)

            deadline = time.monotonic() + 60.0
            tls_sock = self._abrir_tunel_tls13(timeout=60.0)

            ts_abs = (time.time_ns() // 1000000) + self.delta_ms_chronos
            entropia, _ = espectrometria_l1_cache()
            nonce = bytearray(f"{ts_abs}-{entropia:016x}".encode("ascii"))

            hw_real = _obtener_huella_hardware()
            hw_alterado = not secrets.compare_digest(bytes(self.huella_hardware), hw_real)

            if proto_ef == "GAP32-V5":
                if hw_alterado:
                    key_raw_ba[0] ^= 0xFF
                masa_v5 = b"vacio_absoluto" if (method == b"GET" or payload_len == 0) else data
                firma_hex = forjar_mac_gap32_v5_ba(masa_v5, key_raw_ba, nonce)
            else:
                est_key = est_key_base
                limit_n = min(len(nonce), 64)
                nonce_padded[:limit_n] = nonce[:limit_n]
                for i in range(64):
                    est_key = _POWMOD_CT(gmpy2.add(est_key, nonce_padded[i] & 0xFF), _EXP_TWO, MOD_HEX)
                if hw_alterado:
                    est_key = gmpy2.add(est_key, C_RAT)
                colapso = _POWMOD_CT(gmpy2.add(est_txt, est_key), _EXP_TWO, MOD_HEX)
                firma_hex = bytearray(gmpy2.digits(colapso, 16).zfill(256)[-256:].lower().encode("ascii"))

            ratchet_hex_ba = _hex_encode_ct_bytearray(self.ratchet_state)

            req_buffer.extend(method + b" " + endpoint + b" HTTP/1.1\r\nHost: " + self.base_host.encode("ascii") + b"\r\n")
            if method != b"GET":
                req_buffer.extend(b"Content-Type: application/json\r\nContent-Length: " + str(payload_len).encode("ascii") + b"\r\n")
                if braid_str:
                    req_buffer.extend(b"X-Braid: " + braid_str + b"\r\n")

            req_buffer.extend(b"X-Riemann-API-Key: ");       req_buffer.extend(llave_orig_ba);  req_buffer.extend(b"\r\n")
            req_buffer.extend(b"X-Riemann-Ratchet-State: "); req_buffer.extend(ratchet_hex_ba); req_buffer.extend(b"\r\n")
            req_buffer.extend(b"X-GAP32-Signature: ");       req_buffer.extend(firma_hex);      req_buffer.extend(b"\r\n")
            req_buffer.extend(b"X-Riemann-Nonce: ");         req_buffer.extend(nonce);          req_buffer.extend(b"\r\n")
            req_buffer.extend(b"X-GAP32-Hardware: " + self.huella_hardware + b"\r\n")
            if proto_ef == "GAP32-V5":
                req_buffer.extend(b"X-Riemann-Protocol: GAP32-V5\r\n")
            if air_gap:
                req_buffer.extend(b"X-Riemann-Air-Gap: True\r\n")
            req_buffer.extend(b"Connection: close\r\n\r\n")

            tls_sock.sendall(memoryview(req_buffer))
            if method != b"GET":
                tls_sock.sendall(memoryview(data))

            response_bytes = bytearray()
            sep_idx_live = -1
            expected_len = None
            is_chunked_live = False
            while True:
                restante = deadline - time.monotonic()
                if restante <= 0:
                    inmolacion_fisica(response_bytes)
                    return bytearray(b'{"error": "TIMEOUT_TOTAL_TRANSPORTE"}')
                tls_sock.settimeout(restante)
                chunk = tls_sock.recv(8192)
                if not chunk:
                    break
                if len(response_bytes) + len(chunk) > MAX_RESPONSE_BYTES:
                    inmolacion_fisica(response_bytes)
                    return bytearray(b'{"error": "RESPUESTA_EXCEDE_COTA_16MB"}')
                response_bytes.extend(chunk)
                if sep_idx_live < 0:
                    sep_idx_live = response_bytes.find(b"\r\n\r\n")
                    if sep_idx_live >= 0:
                        for ln in bytes(response_bytes[:sep_idx_live]).decode("utf-8", errors="ignore").split("\r\n")[1:]:
                            if ":" in ln:
                                kh, vh = ln.split(":", 1)
                                kl = kh.strip().lower()
                                if kl == "content-length" and vh.strip().isdigit():
                                    expected_len = int(vh.strip())
                                elif kl == "transfer-encoding" and "chunked" in vh.lower():
                                    is_chunked_live = True
                if sep_idx_live >= 0:
                    body_len = len(response_bytes) - (sep_idx_live + 4)
                    if expected_len is not None and body_len >= expected_len:
                        break
                    if is_chunked_live and response_bytes.endswith(b"0\r\n\r\n"):
                        break

            if sep_idx_live < 0:
                inmolacion_fisica(response_bytes)
                return bytearray(b'{"error": "RESPUESTA_HTTP_INCOMPLETA"}')

            headers_text = bytes(response_bytes[:sep_idx_live]).decode("utf-8", errors="ignore")
            body = response_bytes[sep_idx_live + 4:]
            lineas_hdr = headers_text.split("\r\n")
            try:
                status_code = int(lineas_hdr[0].split()[1])
            except Exception:
                status_code = 0

            hdr_map = {}
            for linea in lineas_hdr[1:]:
                if ":" in linea:
                    k_h, v_h = linea.split(":", 1)
                    hdr_map[k_h.strip().lower()] = v_h.strip()

            if "chunked" in hdr_map.get("transfer-encoding", "").lower():
                try:
                    ensamblado = bytearray()
                    cursor = 0
                    l_body = len(body)
                    while cursor < l_body:
                        rn_idx = body.find(b"\r\n", cursor)
                        if rn_idx == -1:
                            break
                        tam_hex = body[cursor:rn_idx].split(b";")[0].strip()
                        if not tam_hex:
                            break
                        tam_chunk = int(tam_hex, 16)
                        if tam_chunk <= 0:
                            break
                        inicio_datos = rn_idx + 2
                        if inicio_datos + tam_chunk > l_body:
                            break
                        ensamblado.extend(body[inicio_datos:inicio_datos + tam_chunk])
                        cursor = inicio_datos + tam_chunk + 2
                    if ensamblado:
                        body = ensamblado
                except Exception:
                    pass

            chronos_hdr = hdr_map.get("x-riemann-chronos")
            if chronos_hdr and chronos_hdr.isdigit():
                delta_cand = int(chronos_hdr) - (time.time_ns() // 1000000)
                if abs(delta_cand) < 86_400_000:
                    self.delta_ms_chronos = delta_cand

            if status_code != 200:
                cuerpo_err = body.decode("utf-8", errors="replace").strip()
                try:
                    orjson.loads(cuerpo_err)
                    return bytearray(f'{{"error": "RECHAZO_CAPA_CERO", "status": {status_code}, "detalle": {cuerpo_err}}}'.encode("utf-8"))
                except Exception:
                    return bytearray(orjson.dumps({"error": "KILL_SWITCH_OPACO", "status": status_code, "raw": cuerpo_err[:120]}))

            if not usar_estatica:
                sig_srv = hdr_map.get("x-gap32-signature", "")
                krein_srv = hdr_map.get("x-riemann-krein-metric", "")
                sig_hex_ok = (64 <= len(sig_srv) <= 256) and all(c in HEX_CHARS_SET for c in sig_srv)
                if not sig_hex_ok or krein_srv != "0.50000000":
                    return bytearray(b'{"error": "DISONANCIA_ATESTACION_SERVIDOR", "detalle": "Falta sello de atestacion mutua L2."}')

            ratchet_hex_resp = hdr_map.get("x-riemann-ratchet")
            if ratchet_hex_resp and len(ratchet_hex_resp) == 64 and all(c in HEX_CHARS_SET for c in ratchet_hex_resp):
                ratchet_bytes = bytearray.fromhex(ratchet_hex_resp)
                l_rb = len(ratchet_bytes)
                for i in range(len(self.ratchet_state)):
                    self.ratchet_state[i] ^= ratchet_bytes[i % l_rb]
                self._guardar_ratchet_atomico()

            return body

        except Exception as e:
            return bytearray(orjson.dumps({"error": "FALLO_FISICO", "detalle": str(e)}))
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except Exception:
                    pass
            inmolacion_fisica(data)
            inmolacion_fisica(req_buffer)
            inmolacion_fisica(firma_hex)
            inmolacion_fisica(nonce)
            inmolacion_fisica(txt_padded)
            inmolacion_fisica(key_padded)
            inmolacion_fisica(nonce_padded)
            inmolacion_fisica(ratchet_bytes)
            inmolacion_fisica(llave_orig_ba)
            inmolacion_fisica(key_raw_ba)
            inmolacion_fisica(ratchet_hex_ba)
            if gc_estaba_activo:
                gc.enable()

    def destruir_llave(self) -> None:
        key_len = len(self.api_key_bytes)
        inmolacion_fisica(self.api_key_bytes)
        inmolacion_fisica(self.ratchet_state)
        if self.libc:
            for addr, length in self._mlock_regs:
                try:
                    if os.name == "nt":
                        self.libc.VirtualUnlock(ctypes.c_void_p(addr), length)
                    else:
                        self.libc.munlock(ctypes.c_void_p(addr), length)
                except Exception:
                    pass
        self._mlock_regs.clear()
        try:
            fd = os.open(self.archivo_estado, os.O_WRONLY | _O_NOFOLLOW)
            try:
                st = os.fstat(fd)
                if stat.S_ISREG(st.st_mode):
                    os.write(fd, b"\x00" * max(key_len + 64, st.st_size))
                    os.fsync(fd)
            finally:
                os.close(fd)
        except Exception:
            pass
        for ruta in (self.archivo_estado, f"{self.archivo_estado}.lock"):
            try:
                if os.path.exists(ruta):
                    os.remove(ruta)
            except Exception:
                pass

    def _pack(self, obj: Any) -> bytearray:
        if not obj:
            return bytearray(b"vacio_absoluto")
        raw = orjson.dumps(obj, option=orjson.OPT_SORT_KEYS)
        if all(b < 128 for b in raw):
            return bytearray(raw)
        out = bytearray()
        for ch in raw.decode("utf-8"):
            cp = ord(ch)
            if cp < 128:
                out.append(cp)
            elif cp <= 0xFFFF:
                out.extend(f"\\u{cp:04x}".encode("ascii"))
            else:
                cp -= 0x10000
                out.extend(f"\\u{0xD800 | (cp >> 10):04x}\\u{0xDC00 | (cp & 0x3FF):04x}".encode("ascii"))
        return out

    # --- 13 MOTORES SOBERANOS ---
    def Riemann_Mat(self, matriz: List[str], air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/oraculo", self._pack({"datos": _validar_vector_finito(matriz)}), b"POST", air_gap)
    def Riemann_Cripto(self, msg: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/cripto", self._pack({"msg": msg}), b"POST", air_gap)
    def Riemann_Vault(self, b64: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/vault", self._pack({"archivo_base64": b64}), b"POST", air_gap)
    def Riemann_Blok(self, tx: List[str], air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/por", self._pack({"tx": tx}), b"POST", air_gap)
    def Riemann_Vortice(self, b64: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/vortice", self._pack({"archivo_base64": b64}), b"POST", air_gap)
    def Riemann_Firm(self, b64: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/firm", self._pack({"documento_base64": b64}), b"POST", air_gap)
    def Riemann_Fin(self, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/rng", bytearray(b"vacio_absoluto"), b"GET", air_gap)
    def Riemann_Signature(self, semilla: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/diofantica", self._pack({"semilla": semilla}), b"POST", air_gap)
    def Riemann_Spectra(self, trama: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/spectra", self._pack({"trama": trama}), b"POST", air_gap)
    def Riemann_Chronos(self, nodo: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/chronos", self._pack({"nodo": nodo}), b"POST", air_gap)
    def Riemann_ZK(self, cipher: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/zk_audit", self._pack({"cipher": cipher}), b"POST", air_gap)
    def Riemann_Nexus(self, telemetria_bio: str, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/nexus", self._pack({"telemetria_bio": telemetria_bio}), b"POST", air_gap)
    def Riemann_Supra(self, air_gap: bool = False) -> bytearray: return self.ejecutar(b"/v1/supra", bytearray(b"vacio_absoluto"), b"POST", air_gap)
    def Auditoria(self) -> bytearray: return self.ejecutar(b"/v1/audit", bytearray(b"vacio_absoluto"), b"GET", False)

    # --- PRIMITIVAS POST-CUÁNTICAS Y AEAD V5.9 ---
    def PQ_Keygen(self, modo: str = "xmss", altura: int = 4) -> bytearray:
        return self.ejecutar(b"/v1/pq/keygen", self._pack({"modo": modo, "altura": int(altura)}), b"POST", False)
    def PQ_Sign(self, mensaje: str, private_key: str, public_key: str, modo: str = "xmss", leaf_index: Any = "auto") -> bytearray:
        return self.ejecutar(b"/v1/pq/sign", self._pack({"modo": modo, "mensaje": mensaje, "private_key": private_key, "public_key": public_key, "leaf_index": leaf_index}), b"POST", False)
    def PQ_Verify(self, mensaje: str, firma: str, public_key: str, modo: str = "xmss") -> bytearray:
        return self.ejecutar(b"/v1/pq/verify", self._pack({"modo": modo, "mensaje": mensaje, "firma": firma, "public_key": public_key}), b"POST", False)
    def Blok_Cifrar(self, datos: str, hash_anterior: str = "GENESIS") -> bytearray:
        return self.ejecutar(b"/v1/blok/cifrar", self._pack({"datos": datos, "hash_anterior": hash_anterior}), b"POST", False)
    def Blok_Descifrar_AEAD(self, cifrado_hex: str, sello_bloque: str, hash_anterior: str = "GENESIS") -> bytearray:
        return self.ejecutar(b"/v1/blok/descifrar_aead", self._pack({"cifrado_hex": cifrado_hex, "sello_bloque": sello_bloque, "hash_anterior": hash_anterior}), b"POST", False)

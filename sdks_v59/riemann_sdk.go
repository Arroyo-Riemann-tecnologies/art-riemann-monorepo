package riemann

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/bits"
	"net"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ==============================================================================
//  ARROYO RIEMANN TECHNOLOGIES SpA — SDK B2B GO (V5.9 FINAL)
//  Protocolos: GAP32-V5 (Sponge-1024 Keyed-First 64-Block O(1)) + GAP32-V4
//  Incluye: 13 Motores + XMSS/WOTS-D1024 + Blok AEAD + Sobres ART-AEAD-V59
//  Blindaje: Ratchet AEAD (R58A) + Mlock + Wipe Físico + Deadline + Multi-Pin TLS
// ==============================================================================

const (
	goldenHex        uint64 = 0x9e3779b97f4a7c15
	primeDisp1       uint64 = 0xbf58476d1ce4e5b9
	primeDisp2       uint64 = 0x94d049bb133111eb
	maxResponseBytes int    = 16 * 1024 * 1024
)

var spongeIV16 = [16]uint64{
	0x9e3779b97f4a7c15, 0xb7e151628aed2a6b, 0x243f6a8885a308d3, 0x6a09e667f3bcc908,
	0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0x93c467e37db0c7a4, 0xb17217f7d1cf79ac,
	0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b,
	0x5be0cd19137e2179, 0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17,
}

var (
	postGoOnce    sync.Once
	postGoOK      atomic.Bool
	postGoSacX100 atomic.Uint32
)

func zeroizeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// Codificación hexadecimal branchless en tiempo constante
func hexEncodeCT(b []byte) []byte {
	res := make([]byte, len(b)*2)
	for i, v := range b {
		hi := (v >> 4) & 0x0f
		lo := v & 0x0f
		mHi := byte((int8(9-hi) >> 7) & 1)
		mLo := byte((int8(9-lo) >> 7) & 1)
		res[i*2] = 48 + hi + mHi*39
		res[i*2+1] = 48 + lo + mLo*39
	}
	return res
}

// Decodificación hexadecimal branchless en tiempo constante
func hexNibbleCT(c byte) (byte, byte) {
	isDigit := byte(((int16(c)-'0')>>15)&1) ^ 1
	isDigit &= byte((('9'-int16(c))>>15)&1) ^ 1
	isLower := byte(((int16(c)-'a')>>15)&1) ^ 1
	isLower &= byte((('f'-int16(c))>>15)&1) ^ 1
	isUpper := byte(((int16(c)-'A')>>15)&1) ^ 1
	isUpper &= byte((('F'-int16(c))>>15)&1) ^ 1

	val := isDigit*(c-'0') + isLower*(c-'a'+10) + isUpper*(c-'A'+10)
	ok := isDigit | isLower | isUpper
	return val, ok
}

func hexDecodeCT(s []byte) []byte {
	if len(s)%2 != 0 {
		return nil
	}
	out := make([]byte, len(s)/2)
	var allOK byte = 1
	for i := 0; i < len(s); i += 2 {
		hi, ok1 := hexNibbleCT(s[i])
		lo, ok2 := hexNibbleCT(s[i+1])
		allOK &= ok1 & ok2
		out[i/2] = (hi << 4) | lo
	}
	if allOK == 0 {
		zeroizeBytes(out)
		return nil
	}
	return out
}

func esHexEstricto(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	var allOK byte = 1
	for i := 0; i < len(s); i++ {
		_, ok := hexNibbleCT(s[i])
		allOK &= ok
	}
	return allOK == 1
}

// ==============================================================================
// ESPONJA DIOFÁNTICA-ARX 1024-BIT (BIT-IDÉNTICA A motor_core.so V5.1)
// ==============================================================================
func mix4Biyectivo(a, b, c, d, rc uint64) (uint64, uint64, uint64, uint64) {
	a += b ^ rc
	d = bits.RotateLeft64(d^a, 32)
	c += d
	b = bits.RotateLeft64(b^c, 24)
	a = (a + b) * primeDisp1
	a ^= a >> 31
	d = bits.RotateLeft64(d^a, 16)
	c = (c + d) * primeDisp2
	c ^= c >> 29
	b = bits.RotateLeft64(b^c, 7)
	return a, b, c, d
}

func sponge1024Permute(s *[16]uint64, domainRc uint64) {
	for r := uint64(0); r < 24; r++ {
		rc0 := domainRc ^ (goldenHex * (r*4 + 1))
		rc1 := domainRc ^ (goldenHex * (r*4 + 2))
		rc2 := domainRc ^ (goldenHex * (r*4 + 3))
		rc3 := domainRc ^ (goldenHex * (r*4 + 4))

		s[0], s[4], s[8], s[12] = mix4Biyectivo(s[0], s[4], s[8], s[12], rc0)
		s[1], s[5], s[9], s[13] = mix4Biyectivo(s[1], s[5], s[9], s[13], rc1)
		s[2], s[6], s[10], s[14] = mix4Biyectivo(s[2], s[6], s[10], s[14], rc2)
		s[3], s[7], s[11], s[15] = mix4Biyectivo(s[3], s[7], s[11], s[15], rc3)

		s[0], s[5], s[10], s[15] = mix4Biyectivo(s[0], s[5], s[10], s[15], bits.RotateLeft64(rc0, 19))
		s[1], s[6], s[11], s[12] = mix4Biyectivo(s[1], s[6], s[11], s[12], bits.RotateLeft64(rc1, 29))
		s[2], s[7], s[8], s[13] = mix4Biyectivo(s[2], s[7], s[8], s[13], bits.RotateLeft64(rc2, 37))
		s[3], s[4], s[9], s[14] = mix4Biyectivo(s[3], s[4], s[9], s[14], bits.RotateLeft64(rc3, 47))

		r0, r1, r2, r3 := s[0], s[1], s[2], s[3]
		s[0], s[1], s[2], s[3] = s[4], s[5], s[6], s[7]
		s[4], s[5], s[6], s[7] = s[8], s[9], s[10], s[11]
		s[8], s[9], s[10], s[11] = s[12], s[13], s[14], s[15]
		s[12], s[13], s[14], s[15] = r0, r1, r2, r3
	}
}

func sponge1024Digest(domainSep uint64, campos [][]byte, outBytes int, minBlocksCT uint64) []byte {
	s := spongeIV16
	s[12] ^= domainSep
	s[15] ^= bits.RotateLeft64(domainSep, 31) ^ goldenHex

	totalBytes := 0
	for _, c := range campos {
		totalBytes += 8 + len(c)
	}
	stream := make([]byte, totalBytes)
	var tail [64]byte

	defer func() {
		zeroizeBytes(stream)
		zeroizeBytes(tail[:])
		for i := range s {
			s[i] = 0
		}
	}()

	pos := 0
	for _, c := range campos {
		binary.LittleEndian.PutUint64(stream[pos:pos+8], uint64(len(c)))
		pos += 8
		if len(c) > 0 {
			copy(stream[pos:], c)
			pos += len(c)
		}
	}

	var blocksAbsorbed uint64
	off := 0
	for off+64 <= totalBytes {
		for i := 0; i < 8; i++ {
			s[i] ^= binary.LittleEndian.Uint64(stream[off+i*8 : off+i*8+8])
		}
		sponge1024Permute(&s, domainSep^blocksAbsorbed)
		blocksAbsorbed++
		off += 64
	}

	rem := totalBytes - off
	if rem > 0 {
		copy(tail[:rem], stream[off:])
	}
	tail[rem] = 0x80
	tail[63] ^= 0x01
	s[13] ^= uint64(totalBytes) * goldenHex
	for i := 0; i < 8; i++ {
		s[i] ^= binary.LittleEndian.Uint64(tail[i*8 : i*8+8])
	}
	sponge1024Permute(&s, domainSep^blocksAbsorbed)
	blocksAbsorbed++

	if blocksAbsorbed < minBlocksCT {
		dummy := spongeIV16
		for b := blocksAbsorbed; b < minBlocksCT; b++ {
			sponge1024Permute(&dummy, domainSep^b)
		}
	}

	out := make([]byte, outBytes)
	var blk [64]byte
	written := 0
	var sqCtr uint64
	for written < outBytes {
		for i := 0; i < 8; i++ {
			binary.LittleEndian.PutUint64(blk[i*8:i*8+8], s[i]^bits.RotateLeft64(s[i+8], 29))
		}
		need := outBytes - written
		if need > 64 {
			need = 64
		}
		copy(out[written:written+need], blk[:need])
		written += need
		if written < outBytes {
			sqCtr++
			sponge1024Permute(&s, domainSep^0x53515545455A4500^sqCtr)
		}
	}
	zeroizeBytes(blk[:])
	return out
}

func forjarMacGap32V5(txt, key, nonce []byte) []byte {
	tag := sponge1024Digest(0x47415033325F5635, [][]byte{key, nonce, txt}, 128, 64)
	hexOut := hexEncodeCT(tag)
	zeroizeBytes(tag)
	return hexOut
}

func ForjarMacGap32V5Hex(txt, key, nonce []byte) string {
	h := forjarMacGap32V5(txt, key, nonce)
	s := string(h)
	zeroizeBytes(h)
	return s
}

func extraerJitterPuro() uint64 {
	ent := goldenHex
	for i := 0; i < 512; i++ {
		t1 := time.Now().UnixNano()
		t2 := time.Now().UnixNano()
		ent = bits.RotateLeft64(ent, 7) ^ uint64(t2-t1)
	}
	return ent
}

func extraerEntropiaIgnicion() uint64 {
	ent := extraerJitterPuro()
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	ent ^= binary.BigEndian.Uint64(rnd[:])
	zeroizeBytes(rnd[:])
	ent = (ent ^ (ent >> 30)) * primeDisp1
	ent = (ent ^ (ent >> 27)) * primeDisp2
	return ent ^ (ent >> 31)
}

// ==============================================================================
// AEAD SPONGE-1024 (R58A) — PERSISTENCIA .ram Y SOBRES ART-AEAD-V59
// ==============================================================================
func sellarAeadSponge1024(plano, clave, contexto []byte) []byte {
	var rnd32 [32]byte
	_, _ = rand.Read(rnd32[:])
	var meta [16]byte
	binary.LittleEndian.PutUint64(meta[0:8], uint64(time.Now().UnixNano()))
	binary.LittleEndian.PutUint64(meta[8:16], extraerEntropiaIgnicion())

	nonce16 := sponge1024Digest(0x4E4F4E43455F5635, [][]byte{rnd32[:], meta[:], contexto}, 16, 1)
	zeroizeBytes(rnd32[:])
	zeroizeBytes(meta[:])

	ks := sponge1024Digest(0x5241545F454E4335, [][]byte{clave, contexto, nonce16}, len(plano), 2)
	ct := make([]byte, len(plano))
	for i := range plano {
		ct[i] = plano[i] ^ ks[i]
	}
	mac32 := sponge1024Digest(0x5241545F4D414335, [][]byte{clave, contexto, nonce16, ct}, 32, 2)
	zeroizeBytes(ks)

	out := make([]byte, 0, 4+16+32+len(ct))
	out = append(out, 'R', '5', '8', 'A')
	out = append(out, nonce16...)
	out = append(out, mac32...)
	out = append(out, ct...)
	zeroizeBytes(ct)
	return out
}

func abrirAeadSponge1024(paquete, clave, contexto []byte) []byte {
	if len(paquete) < 52 || !bytes.Equal(paquete[:4], []byte("R58A")) {
		return nil
	}
	nonce16 := paquete[4:20]
	mac32 := paquete[20:52]
	ct := paquete[52:]
	macCalc := sponge1024Digest(0x5241545F4D414335, [][]byte{clave, contexto, nonce16, ct}, 32, 2)
	if subtle.ConstantTimeCompare(macCalc, mac32) != 1 {
		zeroizeBytes(macCalc)
		return nil
	}
	zeroizeBytes(macCalc)

	ks := sponge1024Digest(0x5241545F454E4335, [][]byte{clave, contexto, nonce16}, len(ct), 2)
	plano := make([]byte, len(ct))
	for i := range ct {
		plano[i] = ct[i] ^ ks[i]
	}
	zeroizeBytes(ks)
	return plano
}

// AbrirSobreCredencialAEAD abre un sobre ART-AEAD-V59:<HEX> recibido por SMTP.
func AbrirSobreCredencialAEAD(sobreTexto, codigoApertura, corporacion string) ([]byte, error) {
	limpio := strings.TrimSpace(sobreTexto)
	if idx := strings.IndexByte(limpio, ':'); idx >= 0 {
		limpio = strings.TrimSpace(limpio[idx+1:])
	}
	paquete := hexDecodeCT([]byte(limpio))
	if paquete == nil {
		return nil, fmt.Errorf("DISONANCIA AEAD: formato hexadecimal invalido")
	}
	pin := []byte(strings.TrimSpace(codigoApertura))
	defer zeroizeBytes(pin)
	plano := abrirAeadSponge1024(paquete, pin, []byte(strings.TrimSpace(corporacion)))
	if plano == nil {
		return nil, fmt.Errorf("DISONANCIA AEAD: codigo de apertura, corporacion o sobre invalido")
	}
	return plano, nil
}

func postCriptoGo() {
	postGoOnce.Do(func() {
		m1 := make([]byte, 4200)
		for i := range m1 {
			m1[i] = byte((i*37 + 11) & 0xFF)
		}
		m2 := make([]byte, 4200)
		copy(m2, m1)
		m2[0] ^= 0x5A
		m2[4095] ^= 0x5A

		t1 := sponge1024Digest(0x47415033325F5635, [][]byte{[]byte("K_POST"), []byte("N_POST"), m1}, 32, 1)
		t2 := sponge1024Digest(0x47415033325F5635, [][]byte{[]byte("K_POST"), []byte("N_POST"), m2}, 32, 1)
		diff := 0
		for i := 0; i < 32; i++ {
			diff += bits.OnesCount8(t1[i] ^ t2[i])
		}
		sacX100 := uint32((diff * 10000) / 256)

		kT := []byte("CLAVE_POST_B2B_V59")
		pT := []byte("ESTADO_RATCHET_0123456789ABCDEF")
		pkt := sellarAeadSponge1024(pT, kT, []byte("CTX_B2B"))
		decOK := abrirAeadSponge1024(pkt, kT, []byte("CTX_B2B"))
		pkt[len(pkt)-1] ^= 0x01
		decBad := abrirAeadSponge1024(pkt, kT, []byte("CTX_B2B"))
		aeadOK := decOK != nil && bytes.Equal(decOK, pT) && decBad == nil
		zeroizeBytes(kT)
		zeroizeBytes(pT)
		zeroizeBytes(decOK)

		if bytes.Equal(t1, t2) || sacX100 < 3400 || sacX100 > 6600 || !aeadOK {
			panic(fmt.Sprintf("FALLO_POST_SDK_GO_V59: SAC=%.2f%% AEAD=%v", float64(sacX100)/100.0, aeadOK))
		}
		postGoSacX100.Store(sacX100)
		postGoOK.Store(true)
	})
}

// Generador de entropía física para sesiones TLS 1.3
type HardwareEntropyReader struct {
	tpmActivo bool
}

func (h *HardwareEntropyReader) Read(p []byte) (int, error) {
	if h.tpmActivo {
		if f, err := os.Open("/dev/hwrng"); err == nil {
			n, _ := io.ReadFull(f, p)
			f.Close()
			if n == len(p) {
				for i := range p {
					p[i] ^= byte(extraerJitterPuro())
				}
				return len(p), nil
			}
		}
	}
	if _, err := rand.Read(p); err != nil {
		return 0, err
	}
	for i := range p {
		p[i] ^= byte(extraerJitterPuro())
	}
	return len(p), nil
}

type RiemannSDK struct {
	mu                     sync.Mutex
	apiKey                 []byte
	ratchetState           []byte
	archivoEstado          string
	deltaMsChronos         int64
	baseHost               []byte
	basePort               string
	hw                     []byte
	P_HEX                  *big.Int
	E_HEX                  *big.Int
	MOD                    *big.Int
	tpmActivo              bool
	protocol               string
	certPinsHex            []string
	strictShm              bool
	RatchetTamperDetectado bool
}

func verificarEnclaveTPM() bool {
	if _, err := os.Stat("/dev/tpmrm0"); err == nil {
		return true
	}
	if _, err := os.Stat("/dev/tpm0"); err == nil {
		return true
	}
	return false
}

func derivarSustrato10Hex(p, e, mod *big.Int) string {
	var seed string
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(path); err == nil {
			s := strings.TrimSpace(string(b))
			if s != "" {
				seed = s
				break
			}
		}
	}
	host, _ := os.Hostname()
	seed += "|" + host + "|" + runtime.GOARCH
	raw := []byte(seed)
	acc := new(big.Int).Xor(p, e)
	two := big.NewInt(2)
	bInt := new(big.Int)
	lim := len(raw)
	if lim > 128 {
		lim = 128
	}
	for i := 0; i < lim; i++ {
		bInt.SetInt64(int64(raw[i]))
		acc.Add(acc, bInt).Exp(acc, two, mod)
	}
	full := fmt.Sprintf("%064x", acc)
	h10 := full[len(full)-10:]
	if h10 == "0000000000" {
		return "1618033988"
	}
	return h10
}

func extraerSilicio(tpmPresente bool, p, e, mod *big.Int) []byte {
	macClean := ""
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 && len(i.HardwareAddr) > 0 {
			mac := strings.ToLower(strings.ReplaceAll(i.HardwareAddr.String(), ":", ""))
			if len(mac) >= 10 && mac[:10] != "0000000000" {
				macClean = mac[:10]
				break
			}
		}
	}
	if macClean == "" {
		macClean = derivarSustrato10Hex(p, e, mod)
	}
	sufijo := "-" + runtime.GOARCH
	if tpmPresente {
		if b, err := os.ReadFile("/sys/class/tpm/tpm0/pcr-sha256/0"); err == nil && len(bytes.TrimSpace(b)) >= 8 {
			sufijo = "-TPM2-" + string(bytes.TrimSpace(b)[:8])
		} else {
			sufijo = "-TPM2"
		}
	}
	return []byte("0x" + macClean + sufijo)
}

func NewRiemannSDK(key []byte, gatewayURL string) *RiemannSDK {
	return NewRiemannSDKConOpciones(key, gatewayURL, "GAP32-V5", "", false)
}

func NewRiemannSDKConOpciones(key []byte, gatewayURL string, protocol string, certPinHex string, strictShm bool) *RiemannSDK {
	postCriptoGo()

	if len(key) == 0 {
		panic("VIOLACION ESTRUCTURAL: Credencial vacia.")
	}
	if !strings.HasPrefix(gatewayURL, "https://") || strings.ContainsAny(gatewayURL, "\r\n \x00") {
		panic("DOCTRINA ZERO-TRUST: Solo esquema HTTPS limpio permitido.")
	}
	parsed, err := url.Parse(strings.TrimSpace(gatewayURL))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
		panic("DOCTRINA ZERO-TRUST: URL de Gateway invalida.")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}

	protoNorm := strings.ToUpper(strings.TrimSpace(protocol))
	if protoNorm != "GAP32-V4" && protoNorm != "GAP32-V5" {
		protoNorm = "GAP32-V5"
	}
	var pins []string
	for _, part := range strings.Split(certPinHex, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p != "" {
			pins = append(pins, p)
		}
	}

	p, _ := new(big.Int).SetString("F618033988749894848204586834365638117720309179805762862135448622705260462818902449707207204189391137484754088075386891752126633862223536931793180060766726354433389086", 16)
	e, _ := new(big.Int).SetString("F718281828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132328", 16)
	mod, _ := new(big.Int).SetString("F"+strings.Repeat("0", 254)+"1", 16)

	apiKeyCopy := make([]byte, len(key))
	copy(apiKeyCopy, key)
	ratchetState := make([]byte, len(key))
	copy(ratchetState, apiKeyCopy)
	zeroizeBytes(key)

	accTag := new(big.Int).Set(p)
	two := big.NewInt(2)
	bInt := new(big.Int)
	limTag := len(apiKeyCopy)
	if limTag > 64 {
		limTag = 64
	}
	for i := 0; i < limTag; i++ {
		bInt.SetInt64(int64(apiKeyCopy[i]))
		accTag.Add(accTag, bInt).Exp(accTag, two, mod)
	}
	tagHexFull := fmt.Sprintf("%064x", accTag)
	keyTag := tagHexFull[len(tagHexFull)-16:]

	archivoEstado := "/dev/shm/art_cliente_" + keyTag + ".ram"
	if runtime.GOOS == "windows" {
		archivoEstado = os.TempDir() + "\\art_cliente_" + keyTag + ".ram"
	}

	_ = syscall.Mlock(apiKeyCopy)
	_ = syscall.Mlock(ratchetState)

	hasTpm := verificarEnclaveTPM()
	sdk := &RiemannSDK{
		apiKey:         apiKeyCopy,
		ratchetState:   ratchetState,
		archivoEstado:  archivoEstado,
		deltaMsChronos: 0,
		baseHost:       []byte(parsed.Hostname()),
		basePort:       port,
		hw:             extraerSilicio(hasTpm, p, e, mod),
		tpmActivo:      hasTpm,
		P_HEX:          p,
		E_HEX:          e,
		MOD:            mod,
		protocol:       protoNorm,
		certPinsHex:    pins,
		strictShm:      strictShm,
	}
	sdk.cargarRatchetSeguro()
	return sdk
}

func (sdk *RiemannSDK) cargarRatchetSeguro() {
	copy(sdk.ratchetState, sdk.apiKey)
	st, err := os.Lstat(sdk.archivoEstado)
	if err != nil {
		return
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || (st.Mode().Perm()&0077) != 0 {
		sdk.RatchetTamperDetectado = true
		if sdk.strictShm {
			panic("KILL_SWITCH_RATCHET_SHM_PERMISOS")
		}
		return
	}
	f, err := os.OpenFile(sdk.archivoEstado, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(len(sdk.apiKey)+64)))
	f.Close()
	if err != nil {
		return
	}
	defer zeroizeBytes(raw)

	if len(raw) >= 52 && bytes.Equal(raw[:4], []byte("R58A")) {
		plano := abrirAeadSponge1024(raw, sdk.apiKey, sdk.hw)
		if plano != nil && len(plano) == len(sdk.apiKey) {
			copy(sdk.ratchetState, plano)
			zeroizeBytes(plano)
			return
		}
		sdk.RatchetTamperDetectado = true
		if sdk.strictShm {
			panic("KILL_SWITCH_RATCHET_SHM_MAC")
		}
		return
	}
	if len(raw) == len(sdk.apiKey) {
		copy(sdk.ratchetState, raw)
	}
}

func (sdk *RiemannSDK) guardarRatchetAtomico() {
	tmpPath := fmt.Sprintf("%s.%d.tmp", sdk.archivoEstado, os.Getpid())
	paquete := sellarAeadSponge1024(sdk.ratchetState, sdk.apiKey, sdk.hw)
	defer zeroizeBytes(paquete)

	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return
	}
	_ = f.Chmod(0600)
	_, wErr := f.Write(paquete)
	_ = f.Sync()
	_ = f.Close()
	if wErr == nil {
		_ = os.Rename(tmpPath, sdk.archivoEstado)
	} else {
		_ = os.Remove(tmpPath)
	}
}

func (sdk *RiemannSDK) crearTLSConfig() *tls.Config {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         string(sdk.baseHost),
		Rand:               &HardwareEntropyReader{tpmActivo: sdk.tpmActivo},
		InsecureSkipVerify: false,
	}
	if len(sdk.certPinsHex) > 0 {
		pins := sdk.certPinsHex
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("PINNING_CERTIFICADO: sin certificado")
			}
			pinCalc := string(hexEncodeCT(sponge1024Digest(0x434552545F50494E, [][]byte{cs.PeerCertificates[0].Raw}, 32, 1)))
			for _, p := range pins {
				if subtle.ConstantTimeCompare([]byte(pinCalc), []byte(p)) == 1 {
					return nil
				}
			}
			return fmt.Errorf("PINNING_CERTIFICADO: discrepancia MITM detectada")
		}
	}
	return cfg
}

func (sdk *RiemannSDK) PostDiagnosticoLocal() map[string]any {
	return map[string]any{
		"sdk":                      "go",
		"version":                  "V5.9-SPONGE1024-AEAD-SHM",
		"protocolo_defecto":        sdk.protocol,
		"post_ok":                  postGoOK.Load(),
		"sac_256_pct":              float64(postGoSacX100.Load()) / 100.0,
		"aead_ram_sellado":         true,
		"ratchet_tamper_detectado": sdk.RatchetTamperDetectado,
		"huella_hardware":          string(sdk.hw),
		"chronos_delta_ms":         sdk.deltaMsChronos,
	}
}

func (sdk *RiemannSDK) CalibrarRelojChronos() {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	conn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort(string(sdk.baseHost), sdk.basePort))
	if err != nil {
		return
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}
	tlsConn := tls.Client(conn, sdk.crearTLSConfig())
	_ = tlsConn.SetDeadline(time.Now().Add(6 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		conn.Close()
		return
	}
	defer tlsConn.Close()

	idx := bytes.IndexByte(sdk.apiKey, 0)
	if idx == -1 {
		idx = len(sdk.apiKey)
	}
	keyClean := bytes.TrimSpace(sdk.apiKey[:idx])

	req := make([]byte, 0, 256)
	req = append(req, []byte("GET /v1/audit HTTP/1.1\r\nHost: ")...)
	req = append(req, sdk.baseHost...)
	req = append(req, []byte("\r\nX-Riemann-API-Key: ")...)
	req = append(req, keyClean...)
	req = append(req, []byte("\r\nConnection: close\r\n\r\n")...)

	tStart := time.Now().UnixMilli()
	_, _ = tlsConn.Write(req)
	respBytes := make([]byte, 4096)
	n, _ := tlsConn.Read(respBytes)
	tEnd := time.Now().UnixMilli()
	zeroizeBytes(req)

	if n > 0 {
		lines := strings.Split(string(respBytes[:n]), "\r\n")
		if len(lines) == 0 || !strings.Contains(lines[0], " 200 ") {
			return
		}
		for _, line := range lines[1:] {
			if strings.HasPrefix(strings.ToLower(line), "x-riemann-chronos:") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					if tsSrv, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64); err == nil {
						deltaCand := tsSrv - (tStart + ((tEnd - tStart) / 2))
						if deltaCand > -86400000 && deltaCand < 86400000 {
							sdk.deltaMsChronos = deltaCand
						}
					}
				}
				break
			}
		}
	}
}

func desencapsularChunked(body []byte) []byte {
	ensamblado := make([]byte, 0, len(body))
	cursor := 0
	lBody := len(body)
	for cursor < lBody {
		rnRel := bytes.Index(body[cursor:], []byte("\r\n"))
		if rnRel == -1 {
			break
		}
		rnIdx := cursor + rnRel
		tamHex := bytes.TrimSpace(bytes.Split(body[cursor:rnIdx], []byte(";"))[0])
		if len(tamHex) == 0 {
			break
		}
		tamChunk, err := strconv.ParseInt(string(tamHex), 16, 64)
		if err != nil || tamChunk <= 0 {
			break
		}
		inicioDatos := rnIdx + 2
		if inicioDatos+int(tamChunk) > lBody {
			break
		}
		ensamblado = append(ensamblado, body[inicioDatos:inicioDatos+int(tamChunk)]...)
		cursor = inicioDatos + int(tamChunk) + 2
	}
	if len(ensamblado) > 0 {
		return ensamblado
	}
	return body
}

func leerRespuestaHTTPDelimitada(tlsConn *tls.Conn, deadline time.Time) ([]byte, error) {
	resp := make([]byte, 0, 8192)
	buf := make([]byte, 8192)
	sepIdx := -1
	expectedLen := -1
	isChunked := false

	for {
		if time.Now().After(deadline) {
			zeroizeBytes(resp)
			return nil, fmt.Errorf("TIMEOUT_TOTAL_TRANSPORTE")
		}
		_ = tlsConn.SetReadDeadline(deadline)
		n, err := tlsConn.Read(buf)
		if n > 0 {
			if len(resp)+n > maxResponseBytes {
				zeroizeBytes(resp)
				return nil, fmt.Errorf("RESPUESTA_EXCEDE_COTA_16MB")
			}
			resp = append(resp, buf[:n]...)
			if sepIdx < 0 {
				sepIdx = bytes.Index(resp, []byte("\r\n\r\n"))
				if sepIdx >= 0 {
					for _, ln := range strings.Split(string(resp[:sepIdx]), "\r\n")[1:] {
						if k, v, ok := strings.Cut(ln, ":"); ok {
							kl := strings.ToLower(strings.TrimSpace(k))
							vh := strings.TrimSpace(v)
							if kl == "content-length" {
								if cl, e := strconv.Atoi(vh); e == nil && cl >= 0 {
									expectedLen = cl
								}
							} else if kl == "transfer-encoding" && strings.Contains(strings.ToLower(vh), "chunked") {
								isChunked = true
							}
						}
					}
				}
			}
			if sepIdx >= 0 {
				bodyLen := len(resp) - (sepIdx + 4)
				if expectedLen >= 0 && bodyLen >= expectedLen {
					break
				}
				if isChunked && bytes.HasSuffix(resp, []byte("0\r\n\r\n")) {
					break
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			if len(resp) > 0 && sepIdx >= 0 {
				break
			}
			zeroizeBytes(resp)
			return nil, err
		}
	}
	zeroizeBytes(buf)
	return resp, nil
}

func (sdk *RiemannSDK) precomputarMasaYClave(endpoint []byte, payload []byte) (*big.Int, *big.Int) {
	two := big.NewInt(2)
	cInt := new(big.Int)

	txtPadded := make([]byte, 4096)
	limiteTxt := len(payload)
	if limiteTxt >= 4096 {
		limiteTxt = 4095
	}
	copy(txtPadded[:limiteTxt], payload[:limiteTxt])
	if len(payload) > 4095 {
		for i := 4095; i < len(payload); i++ {
			posF := i % 4095
			v := (txtPadded[posF] ^ payload[i] ^ byte((i>>8)&0x7F)) & 0x7F
			if v == 0 {
				v = 0x01
			}
			txtPadded[posF] = v
		}
	}

	estTxt := new(big.Int).Set(sdk.P_HEX)
	for i := 0; i < 4096; i++ {
		cInt.SetInt64(int64(txtPadded[i]))
		estTxt.Add(estTxt, cInt).Exp(estTxt, two, sdk.MOD)
	}

	idx := bytes.IndexByte(sdk.apiKey, 0)
	if idx == -1 {
		idx = len(sdk.apiKey)
	}
	llaveOriginal := bytes.TrimSpace(sdk.apiKey[:idx])

	epStr := string(endpoint)
	usarEstatica := epStr == "/v1/audit" || strings.HasPrefix(epStr, "/v1/admin/") || strings.HasPrefix(epStr, "/v1/bastion/") || strings.HasPrefix(epStr, "/v1/almacen_frio/")
	keyRaw := sdk.ratchetState
	if usarEstatica {
		keyRaw = llaveOriginal
	}

	keyPadded := make([]byte, 256)
	limitK := len(keyRaw)
	if limitK > 256 {
		limitK = 256
	}
	copy(keyPadded[:limitK], keyRaw[:limitK])

	estKeyBase := new(big.Int).Set(sdk.E_HEX)
	for i := 0; i < 256; i++ {
		cInt.SetInt64(int64(keyPadded[i]))
		estKeyBase.Add(estKeyBase, cInt).Exp(estKeyBase, two, sdk.MOD)
	}

	zeroizeBytes(txtPadded)
	zeroizeBytes(keyPadded)
	return estTxt, estKeyBase
}

func (sdk *RiemannSDK) sellarNonceYFirmaV4(estTxt *big.Int, estKeyBase *big.Int, nonce []byte, hwAlterado bool) []byte {
	two := big.NewInt(2)
	cInt := new(big.Int)

	noncePadded := make([]byte, 64)
	limitN := len(nonce)
	if limitN > 64 {
		limitN = 64
	}
	copy(noncePadded[:limitN], nonce[:limitN])

	estKey := new(big.Int).Set(estKeyBase)
	for i := 0; i < 64; i++ {
		cInt.SetInt64(int64(noncePadded[i]))
		estKey.Add(estKey, cInt).Exp(estKey, two, sdk.MOD)
	}
	if hwAlterado {
		estKey.Add(estKey, sdk.P_HEX).Mod(estKey, sdk.MOD)
	}

	colapso := new(big.Int).Add(estTxt, estKey)
	colapso.Exp(colapso, two, sdk.MOD)

	resBytes := colapso.Bytes()
	padding := 128 - len(resBytes)
	if padding < 0 {
		padding = 0
	}
	finalHex := make([]byte, 0, 256)
	for i := 0; i < padding; i++ {
		finalHex = append(finalHex, '0', '0')
	}
	finalHex = append(finalHex, hexEncodeCT(resBytes)...)
	if len(finalHex) > 256 {
		finalHex = finalHex[len(finalHex)-256:]
	}

	zeroizeBytes(noncePadded)
	for i := range estTxt.Bits() {
		estTxt.Bits()[i] = 0
	}
	for i := range estKeyBase.Bits() {
		estKeyBase.Bits()[i] = 0
	}
	for i := range estKey.Bits() {
		estKey.Bits()[i] = 0
	}
	for i := range colapso.Bits() {
		colapso.Bits()[i] = 0
	}
	return finalHex
}

func (sdk *RiemannSDK) Ejecutar(endpoint []byte, payloadBytes []byte, method []byte, airGap bool) []byte {
	return sdk.EjecutarConProtocolo(endpoint, payloadBytes, method, airGap, "")
}

func (sdk *RiemannSDK) EjecutarConProtocolo(endpoint []byte, payloadBytes []byte, method []byte, airGap bool, protocolOverride string) []byte {
	if !bytes.Equal(method, []byte("GET")) && !bytes.Equal(method, []byte("POST")) {
		return []byte(`{"error": "METODO_NO_PERMITIDO"}`)
	}
	if len(endpoint) == 0 || endpoint[0] != '/' || len(endpoint) > 256 || bytes.Contains(endpoint, []byte("..")) || bytes.ContainsAny(endpoint, "\r\n \x00") {
		return []byte(`{"error": "ENDPOINT_INVALIDO"}`)
	}

	sdk.mu.Lock()
	defer sdk.mu.Unlock()
	defer runtime.KeepAlive(sdk.apiKey)
	defer runtime.KeepAlive(sdk.ratchetState)

	if lockFile, err := os.OpenFile(sdk.archivoEstado+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600); err == nil {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX)
		defer func() {
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			lockFile.Close()
		}()
	}

	sdk.cargarRatchetSeguro()

	rawPayload := payloadBytes
	if len(rawPayload) == 0 {
		rawPayload = []byte("vacio_absoluto")
	} else {
		tieneNoAscii := false
		for _, b := range rawPayload {
			if b >= 128 {
				tieneNoAscii = true
				break
			}
		}
		if tieneNoAscii {
			var bufAscii bytes.Buffer
			for _, r := range string(rawPayload) {
				if r < 128 {
					bufAscii.WriteByte(byte(r))
				} else if r <= 0xFFFF {
					bufAscii.WriteString(fmt.Sprintf("\\u%04x", r))
				} else {
					cp := r - 0x10000
					bufAscii.WriteString(fmt.Sprintf("\\u%04x\\u%04x", 0xD800|(cp>>10), 0xDC00|(cp&0x3FF)))
				}
			}
			rawPayload = bufAscii.Bytes()
		}
	}

	var braidHex []byte
	var data []byte
	if !bytes.Equal(method, []byte("GET")) && len(rawPayload) > 0 && !bytes.Equal(rawPayload, []byte("vacio_absoluto")) {
		rndB := make([]byte, 8)
		_, _ = (&HardwareEntropyReader{tpmActivo: sdk.tpmActivo}).Read(rndB)
		braidHex = hexEncodeCT(rndB)
		zeroizeBytes(rndB)

		data = make([]byte, 0, 31+len(braidHex)+len(rawPayload))
		data = append(data, []byte(`{"X-Braid": "`)...)
		data = append(data, braidHex...)
		data = append(data, []byte(`", "payload": `)...)
		data = append(data, rawPayload...)
		data = append(data, '}')
	} else {
		data = make([]byte, len(rawPayload))
		copy(data, rawPayload)
	}
	defer zeroizeBytes(data)

	payloadLen := len(data)
	epStr := string(endpoint)
	usarEstatica := epStr == "/v1/audit" || strings.HasPrefix(epStr, "/v1/admin/") || strings.HasPrefix(epStr, "/v1/bastion/") || strings.HasPrefix(epStr, "/v1/almacen_frio/")

	protoEf := strings.ToUpper(strings.TrimSpace(protocolOverride))
	if protoEf == "" {
		protoEf = sdk.protocol
	}
	if usarEstatica {
		protoEf = "GAP32-V4"
	}

	var estTxt, estKeyBase *big.Int
	if protoEf != "GAP32-V5" {
		estTxt, estKeyBase = sdk.precomputarMasaYClave(endpoint, data)
	}

	deadline := time.Now().Add(60 * time.Second)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort(string(sdk.baseHost), sdk.basePort))
	if err != nil {
		errJSON, _ := json.Marshal(map[string]string{"error": "FALLO_RUTEO", "detalle": err.Error()})
		return errJSON
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}

	tlsConn := tls.Client(conn, sdk.crearTLSConfig())
	_ = tlsConn.SetDeadline(deadline)
	if err := tlsConn.Handshake(); err != nil {
		conn.Close()
		errJSON, _ := json.Marshal(map[string]string{"error": "FALLO_TLS", "detalle": err.Error()})
		return errJSON
	}

	ts := time.Now().UnixMilli() + sdk.deltaMsChronos
	nonce := []byte(fmt.Sprintf("%d-%016x", ts, extraerEntropiaIgnicion()))

	hwReal := extraerSilicio(sdk.tpmActivo, sdk.P_HEX, sdk.E_HEX, sdk.MOD)
	hwAlterado := subtle.ConstantTimeCompare(sdk.hw, hwReal) != 1

	idx := bytes.IndexByte(sdk.apiKey, 0)
	if idx == -1 {
		idx = len(sdk.apiKey)
	}
	llaveOriginal := bytes.TrimSpace(sdk.apiKey[:idx])

	var firma []byte
	if protoEf == "GAP32-V5" {
		keyCopy := make([]byte, len(sdk.ratchetState))
		copy(keyCopy, sdk.ratchetState)
		if hwAlterado && len(keyCopy) > 0 {
			keyCopy[0] ^= 0xFF
		}
		masaV5 := data
		if bytes.Equal(method, []byte("GET")) || payloadLen == 0 {
			masaV5 = []byte("vacio_absoluto")
		}
		firma = forjarMacGap32V5(masaV5, keyCopy, nonce)
		zeroizeBytes(keyCopy)
	} else {
		firma = sdk.sellarNonceYFirmaV4(estTxt, estKeyBase, nonce, hwAlterado)
	}

	ratchetHex := hexEncodeCT(sdk.ratchetState)

	reqBuffer := make([]byte, 0, 8192)
	reqBuffer = append(reqBuffer, method...)
	reqBuffer = append(reqBuffer, ' ')
	reqBuffer = append(reqBuffer, endpoint...)
	reqBuffer = append(reqBuffer, []byte(" HTTP/1.1\r\nHost: ")...)
	reqBuffer = append(reqBuffer, sdk.baseHost...)
	reqBuffer = append(reqBuffer, []byte("\r\n")...)

	if !bytes.Equal(method, []byte("GET")) {
		reqBuffer = append(reqBuffer, []byte(fmt.Sprintf("Content-Type: application/json\r\nContent-Length: %d\r\n", payloadLen))...)
		if len(braidHex) > 0 {
			reqBuffer = append(reqBuffer, []byte("X-Braid: ")...)
			reqBuffer = append(reqBuffer, braidHex...)
			reqBuffer = append(reqBuffer, []byte("\r\n")...)
		}
	}

	reqBuffer = append(reqBuffer, []byte("X-Riemann-API-Key: ")...)
	reqBuffer = append(reqBuffer, llaveOriginal...)
	reqBuffer = append(reqBuffer, []byte("\r\nX-Riemann-Ratchet-State: ")...)
	reqBuffer = append(reqBuffer, ratchetHex...)
	reqBuffer = append(reqBuffer, []byte("\r\nX-GAP32-Signature: ")...)
	reqBuffer = append(reqBuffer, firma...)
	reqBuffer = append(reqBuffer, []byte("\r\nX-Riemann-Nonce: ")...)
	reqBuffer = append(reqBuffer, nonce...)
	reqBuffer = append(reqBuffer, []byte("\r\nX-GAP32-Hardware: ")...)
	reqBuffer = append(reqBuffer, sdk.hw...)
	reqBuffer = append(reqBuffer, []byte("\r\n")...)

	if protoEf == "GAP32-V5" {
		reqBuffer = append(reqBuffer, []byte("X-Riemann-Protocol: GAP32-V5\r\n")...)
	}
	if sdk.tpmActivo {
		reqBuffer = append(reqBuffer, []byte("X-Riemann-TPM-Enclave: Verified\r\n")...)
	}
	if airGap {
		reqBuffer = append(reqBuffer, []byte("X-Riemann-Air-Gap: True\r\n")...)
	}
	reqBuffer = append(reqBuffer, []byte("Connection: close\r\n\r\n")...)

	_, _ = tlsConn.Write(reqBuffer)
	if !bytes.Equal(method, []byte("GET")) {
		_, _ = tlsConn.Write(data)
	}

	zeroizeBytes(reqBuffer)
	zeroizeBytes(firma)
	zeroizeBytes(nonce)
	zeroizeBytes(ratchetHex)

	responseBytes, readErr := leerRespuestaHTTPDelimitada(tlsConn, deadline)
	tlsConn.Close()
	if readErr != nil {
		errJSON, _ := json.Marshal(map[string]string{"error": "FALLO_TRANSPORTE", "detalle": readErr.Error()})
		return errJSON
	}

	bodyIdx := bytes.Index(responseBytes, []byte("\r\n\r\n"))
	if bodyIdx < 0 {
		zeroizeBytes(responseBytes)
		return []byte(`{"error": "RESPUESTA_HTTP_INCOMPLETA"}`)
	}
	hdrRaw := responseBytes[:bodyIdx]
	body := append([]byte(nil), responseBytes[bodyIdx+4:]...)

	hdrLines := strings.Split(string(hdrRaw), "\r\n")
	statusCode := 0
	if len(hdrLines) > 0 {
		parts := strings.Fields(hdrLines[0])
		if len(parts) >= 2 {
			statusCode, _ = strconv.Atoi(parts[1])
		}
	}

	hdrMap := make(map[string]string, len(hdrLines))
	for i := 1; i < len(hdrLines); i++ {
		if k, v, ok := strings.Cut(hdrLines[i], ":"); ok {
			hdrMap[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}

	if chrStr, ok := hdrMap["x-riemann-chronos"]; ok {
		if tsSrv, err := strconv.ParseInt(chrStr, 10, 64); err == nil {
			deltaCand := tsSrv - time.Now().UnixMilli()
			if deltaCand > -86400000 && deltaCand < 86400000 {
				sdk.deltaMsChronos = deltaCand
			}
		}
	}

	if strings.Contains(strings.ToLower(hdrMap["transfer-encoding"]), "chunked") {
		body = desencapsularChunked(body)
	}
	zeroizeBytes(responseBytes)

	if statusCode != 200 {
		det := bytes.TrimSpace(body)
		if len(det) == 0 {
			det = []byte(`"KILL_SWITCH_OPACO"`)
		}
		if json.Valid(det) {
			return []byte(fmt.Sprintf(`{"error": "RECHAZO_CAPA_CERO", "status": %d, "detalle": %s}`, statusCode, string(det)))
		}
		errJSON, _ := json.Marshal(map[string]any{"error": "KILL_SWITCH_OPACO", "status": statusCode, "raw": string(det)})
		return errJSON
	}

	if !usarEstatica {
		sigSrv := hdrMap["x-gap32-signature"]
		kreinSrv := hdrMap["x-riemann-krein-metric"]
		if !esHexEstricto(sigSrv, 64, 256) || kreinSrv != "0.50000000" {
			return []byte(`{"error": "DISONANCIA_ATESTACION_SERVIDOR", "detalle": "Falta sello de atestacion mutua L2."}`)
		}
	}

	if rHexResp, ok := hdrMap["x-riemann-ratchet"]; ok && len(rHexResp) == 64 {
		ratchetBytes := hexDecodeCT([]byte(rHexResp))
		if len(ratchetBytes) == 32 {
			for i := 0; i < len(sdk.ratchetState); i++ {
				sdk.ratchetState[i] ^= ratchetBytes[i%len(ratchetBytes)]
			}
			zeroizeBytes(ratchetBytes)
			sdk.guardarRatchetAtomico()
		}
	}

	return body
}

func (sdk *RiemannSDK) packJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("vacio_absoluto")
	}
	return b
}

// --- 13 MOTORES SOBERANOS ---
func (sdk *RiemannSDK) Riemann_Mat(matriz []string, airGap bool) ([]byte, error) {
	if len(matriz) == 0 {
		return nil, fmt.Errorf("DISONANCIA IEEE-754: vector vacio")
	}
	items := make([]string, len(matriz))
	for i, d := range matriz {
		s := strings.TrimSpace(d)
		if len(s) == 0 || len(s) > 64 {
			return nil, fmt.Errorf("DISONANCIA IEEE-754: longitud invalida (%s)", d)
		}
		val, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
			return nil, fmt.Errorf("DISONANCIA IEEE-754: valor no finito o invalido (%s)", d)
		}
		items[i] = s
	}
	return sdk.Ejecutar([]byte("/v1/oraculo"), sdk.packJSON(map[string]any{"datos": items}), []byte("POST"), airGap), nil
}
func (sdk *RiemannSDK) Riemann_Cripto(msg string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/cripto"), sdk.packJSON(map[string]string{"msg": msg}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Vault(b64 string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/vault"), sdk.packJSON(map[string]string{"archivo_base64": b64}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Blok(tx []string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/por"), sdk.packJSON(map[string]any{"tx": tx}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Vortice(b64 string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/vortice"), sdk.packJSON(map[string]string{"archivo_base64": b64}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Firm(b64 string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/firm"), sdk.packJSON(map[string]string{"documento_base64": b64}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Fin(airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/rng"), []byte("vacio_absoluto"), []byte("GET"), airGap)
}
func (sdk *RiemannSDK) Riemann_Signature(semilla string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/diofantica"), sdk.packJSON(map[string]string{"semilla": semilla}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Spectra(trama string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/spectra"), sdk.packJSON(map[string]string{"trama": trama}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Chronos(nodo string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/chronos"), sdk.packJSON(map[string]string{"nodo": nodo}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_ZK(cipher string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/zk_audit"), sdk.packJSON(map[string]string{"cipher": cipher}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Nexus(telemetriaBio string, airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/nexus"), sdk.packJSON(map[string]string{"telemetria_bio": telemetriaBio}), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Riemann_Supra(airGap bool) []byte {
	return sdk.Ejecutar([]byte("/v1/supra"), []byte("vacio_absoluto"), []byte("POST"), airGap)
}
func (sdk *RiemannSDK) Auditoria() []byte {
	return sdk.Ejecutar([]byte("/v1/audit"), []byte("vacio_absoluto"), []byte("GET"), false)
}

// --- PRIMITIVAS POST-CUÁNTICAS Y AEAD V5.9 ---
func (sdk *RiemannSDK) PQ_Keygen(modo string, altura int) []byte {
	if modo == "" {
		modo = "xmss"
	}
	return sdk.Ejecutar([]byte("/v1/pq/keygen"), sdk.packJSON(map[string]any{"modo": modo, "altura": altura}), []byte("POST"), false)
}
func (sdk *RiemannSDK) PQ_Sign(mensaje, privateKey, publicKey, modo string, leafIndex any) []byte {
	if modo == "" {
		modo = "xmss"
	}
	if leafIndex == nil {
		leafIndex = "auto"
	}
	return sdk.Ejecutar([]byte("/v1/pq/sign"), sdk.packJSON(map[string]any{
		"modo": modo, "mensaje": mensaje, "private_key": privateKey, "public_key": publicKey, "leaf_index": leafIndex,
	}), []byte("POST"), false)
}
func (sdk *RiemannSDK) PQ_Verify(mensaje, firma, publicKey, modo string) []byte {
	if modo == "" {
		modo = "xmss"
	}
	return sdk.Ejecutar([]byte("/v1/pq/verify"), sdk.packJSON(map[string]string{
		"modo": modo, "mensaje": mensaje, "firma": firma, "public_key": publicKey,
	}), []byte("POST"), false)
}
func (sdk *RiemannSDK) Blok_Cifrar(datos, hashAnterior string) []byte {
	if hashAnterior == "" {
		hashAnterior = "GENESIS"
	}
	return sdk.Ejecutar([]byte("/v1/blok/cifrar"), sdk.packJSON(map[string]string{"datos": datos, "hash_anterior": hashAnterior}), []byte("POST"), false)
}
func (sdk *RiemannSDK) Blok_Descifrar_AEAD(cifradoHex, selloBloque, hashAnterior string) []byte {
	if hashAnterior == "" {
		hashAnterior = "GENESIS"
	}
	return sdk.Ejecutar([]byte("/v1/blok/descifrar_aead"), sdk.packJSON(map[string]string{
		"cifrado_hex": cifradoHex, "sello_bloque": selloBloque, "hash_anterior": hashAnterior,
	}), []byte("POST"), false)
}

func (sdk *RiemannSDK) DestruirLlave() {
	kLen := len(sdk.apiKey)
	zeroizeBytes(sdk.apiKey)
	zeroizeBytes(sdk.ratchetState)
	_ = syscall.Munlock(sdk.apiKey)
	_ = syscall.Munlock(sdk.ratchetState)
	if f, err := os.OpenFile(sdk.archivoEstado, os.O_WRONLY|syscall.O_NOFOLLOW, 0); err == nil {
		if st, err2 := f.Stat(); err2 == nil && st.Mode().IsRegular() {
			sz := int(st.Size())
			if sz < kLen+64 {
				sz = kLen + 64
			}
			_, _ = f.Write(make([]byte, sz))
			_ = f.Sync()
		}
		_ = f.Close()
	}
	_ = os.Remove(sdk.archivoEstado)
	_ = os.Remove(sdk.archivoEstado + ".lock")
}

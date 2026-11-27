'use strict';

const tls = require('tls');
const os = require('os');
const fs = require('fs');
const crypto = require('crypto');

// ==============================================================================
//  ARROYO RIEMANN TECHNOLOGIES SpA — SDK B2B NODE.JS (V5.9 FINAL)
//  Protocolos: GAP32-V5 (Sponge-1024 Keyed-First 64-Block O(1)) + GAP32-V4
//  Incluye: 13 Motores + XMSS/WOTS-D1024 + Blok AEAD + Sobres ART-AEAD-V59
//  Blindaje: Ratchet AEAD (R58A) + Wipe Físico + Deadline Total + Multi-Pin TLS
// ==============================================================================

const M64 = 0xFFFFFFFFFFFFFFFFn;
const GOLDEN_HEX = 0x9e3779b97f4a7c15n;
const PRIME_DISP_1 = 0xbf58476d1ce4e5b9n;
const PRIME_DISP_2 = 0x94d049bb133111ebn;
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

const SPONGE_IV_16 = [
    0x9e3779b97f4a7c15n, 0xb7e151628aed2a6bn, 0x243f6a8885a308d3n, 0x6a09e667f3bcc908n,
    0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0x93c467e37db0c7a4n, 0xb17217f7d1cf79acn,
    0xa54ff53a5f1d36f1n, 0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn,
    0x5be0cd19137e2179n, 0xcbbb9d5dc1059ed8n, 0x629a292a367cd507n, 0x9159015a3070dd17n
];

const _POST_JS = { ok: false, sac256Pct: 0.0, aeadOk: false };

function rotl64(x, k) {
    return ((x << k) | (x >> (64n - k))) & M64;
}

function mix4Biyectivo(a, b, c, d, rc) {
    a = (a + (b ^ rc)) & M64;
    d = rotl64(d ^ a, 32n);
    c = (c + d) & M64;
    b = rotl64(b ^ c, 24n);
    a = ((a + b) * PRIME_DISP_1) & M64;
    a ^= (a >> 31n);
    d = rotl64(d ^ a, 16n);
    c = ((c + d) * PRIME_DISP_2) & M64;
    c ^= (c >> 29n);
    b = rotl64(b ^ c, 7n);
    return [a, b, c, d];
}

function sponge1024Permute(s, domainRc) {
    for (let r = 0n; r < 24n; r++) {
        const rc0 = domainRc ^ ((GOLDEN_HEX * (r * 4n + 1n)) & M64);
        const rc1 = domainRc ^ ((GOLDEN_HEX * (r * 4n + 2n)) & M64);
        const rc2 = domainRc ^ ((GOLDEN_HEX * (r * 4n + 3n)) & M64);
        const rc3 = domainRc ^ ((GOLDEN_HEX * (r * 4n + 4n)) & M64);

        [s[0], s[4], s[8],  s[12]] = mix4Biyectivo(s[0], s[4], s[8],  s[12], rc0);
        [s[1], s[5], s[9],  s[13]] = mix4Biyectivo(s[1], s[5], s[9],  s[13], rc1);
        [s[2], s[6], s[10], s[14]] = mix4Biyectivo(s[2], s[6], s[10], s[14], rc2);
        [s[3], s[7], s[11], s[15]] = mix4Biyectivo(s[3], s[7], s[11], s[15], rc3);

        [s[0], s[5], s[10], s[15]] = mix4Biyectivo(s[0], s[5], s[10], s[15], rotl64(rc0, 19n));
        [s[1], s[6], s[11], s[12]] = mix4Biyectivo(s[1], s[6], s[11], s[12], rotl64(rc1, 29n));
        [s[2], s[7], s[8],  s[13]] = mix4Biyectivo(s[2], s[7], s[8],  s[13], rotl64(rc2, 37n));
        [s[3], s[4], s[9],  s[14]] = mix4Biyectivo(s[3], s[4], s[9],  s[14], rotl64(rc3, 47n));

        const r0 = s[0], r1 = s[1], r2 = s[2], r3 = s[3];
        s[0] = s[4];  s[1] = s[5];  s[2] = s[6];  s[3] = s[7];
        s[4] = s[8];  s[5] = s[9];  s[6] = s[10]; s[7] = s[11];
        s[8] = s[12]; s[9] = s[13]; s[10] = s[14]; s[11] = s[15];
        s[12] = r0;   s[13] = r1;   s[14] = r2;   s[15] = r3;
    }
}

function sponge1024Digest(domainSep, campos, outBytes = 32, minBlocksCt = 1) {
    const s = SPONGE_IV_16.slice();
    s[12] ^= domainSep;
    s[15] ^= rotl64(domainSep, 31n) ^ GOLDEN_HEX;

    let totalLen = 0;
    for (const c of campos) totalLen += 8 + c.length;
    const stream = Buffer.allocUnsafe(totalLen);
    const tail = Buffer.alloc(64, 0);

    try {
        let pos = 0;
        for (const c of campos) {
            stream.writeBigUInt64LE(BigInt(c.length), pos);
            pos += 8;
            if (c.length > 0) {
                c.copy(stream, pos);
                pos += c.length;
            }
        }

        let blocksAbsorbed = 0;
        let off = 0;
        while (off + 64 <= totalLen) {
            for (let i = 0; i < 8; i++) s[i] ^= stream.readBigUInt64LE(off + i * 8);
            sponge1024Permute(s, domainSep ^ BigInt(blocksAbsorbed));
            blocksAbsorbed++;
            off += 64;
        }

        const rem = totalLen - off;
        if (rem > 0) stream.copy(tail, 0, off, totalLen);
        tail[rem] = 0x80;
        tail[63] ^= 0x01;
        s[13] ^= (BigInt(totalLen) * GOLDEN_HEX) & M64;
        for (let i = 0; i < 8; i++) s[i] ^= tail.readBigUInt64LE(i * 8);
        sponge1024Permute(s, domainSep ^ BigInt(blocksAbsorbed));
        blocksAbsorbed++;

        if (blocksAbsorbed < minBlocksCt) {
            const dummy = SPONGE_IV_16.slice();
            for (let b = blocksAbsorbed; b < minBlocksCt; b++) {
                sponge1024Permute(dummy, domainSep ^ BigInt(b));
            }
        }

        const out = Buffer.allocUnsafe(outBytes);
        const blk = Buffer.allocUnsafe(64);
        let written = 0;
        let sqCtr = 0n;
        while (written < outBytes) {
            for (let i = 0; i < 8; i++) {
                blk.writeBigUInt64LE((s[i] ^ rotl64(s[i + 8], 29n)) & M64, i * 8);
            }
            const need = Math.min(64, outBytes - written);
            blk.copy(out, written, 0, need);
            written += need;
            if (written < outBytes) {
                sqCtr++;
                sponge1024Permute(s, domainSep ^ 0x53515545455A4500n ^ sqCtr);
            }
        }
        blk.fill(0);
        return out;
    } finally {
        stream.fill(0);
        tail.fill(0);
        s.fill(0n);
    }
}

function hexEncodeCT(buffer) {
    const res = Buffer.allocUnsafe(buffer.length * 2);
    for (let i = 0; i < buffer.length; i++) {
        const val = buffer[i];
        const hi = (val >> 4) & 0x0f;
        const lo = val & 0x0f;
        res[i * 2]     = (48 + hi) + (((9 - hi) >> 31) & 1) * 39;
        res[i * 2 + 1] = (48 + lo) + (((9 - lo) >> 31) & 1) * 39;
    }
    return res;
}

function forjarMacGap32V5(txtBuf, keyBuf, nonceBuf) {
    const tag = sponge1024Digest(0x47415033325F5635n, [keyBuf, nonceBuf, txtBuf], 128, 64);
    const hex = hexEncodeCT(tag);
    tag.fill(0);
    return hex;
}

function extraerEntropiaMix64() {
    let ent = GOLDEN_HEX;
    for (let i = 0; i < 512; i++) {
        const t1 = process.hrtime.bigint();
        const t2 = process.hrtime.bigint();
        ent = rotl64(ent, 7n) ^ ((t2 - t1) & M64);
    }
    const rnd = crypto.randomBytes(8);
    ent ^= rnd.readBigUInt64BE(0);
    rnd.fill(0);
    ent = ((ent ^ (ent >> 30n)) * PRIME_DISP_1) & M64;
    ent = ((ent ^ (ent >> 27n)) * PRIME_DISP_2) & M64;
    return (ent ^ (ent >> 31n)) & M64;
}

function sellarAeadSponge1024(planoBuf, claveBuf, ctxBuf) {
    const meta = Buffer.allocUnsafe(16);
    meta.writeBigUInt64LE(process.hrtime.bigint() & M64, 0);
    meta.writeBigUInt64LE(extraerEntropiaMix64(), 8);
    const rnd32 = crypto.randomBytes(32);
    const nonce16 = sponge1024Digest(0x4E4F4E43455F5635n, [rnd32, meta, ctxBuf], 16, 1);
    rnd32.fill(0);
    meta.fill(0);

    const ks = sponge1024Digest(0x5241545F454E4335n, [claveBuf, ctxBuf, nonce16], planoBuf.length, 2);
    const ct = Buffer.allocUnsafe(planoBuf.length);
    for (let i = 0; i < planoBuf.length; i++) ct[i] = planoBuf[i] ^ ks[i];
    const mac32 = sponge1024Digest(0x5241545F4D414335n, [claveBuf, ctxBuf, nonce16, ct], 32, 2);
    ks.fill(0);

    const out = Buffer.concat([Buffer.from('R58A', 'ascii'), nonce16, mac32, ct]);
    ct.fill(0);
    return out;
}

function abrirAeadSponge1024(paqueteBuf, claveBuf, ctxBuf) {
    if (!Buffer.isBuffer(paqueteBuf) || paqueteBuf.length < 52 || !paqueteBuf.subarray(0, 4).equals(Buffer.from('R58A', 'ascii'))) {
        return null;
    }
    const nonce16 = paqueteBuf.subarray(4, 20);
    const mac32 = paqueteBuf.subarray(20, 52);
    const ct = paqueteBuf.subarray(52);
    const macCalc = sponge1024Digest(0x5241545F4D414335n, [claveBuf, ctxBuf, nonce16, ct], 32, 2);
    if (!crypto.timingSafeEqual(macCalc, mac32)) return null;

    const ks = sponge1024Digest(0x5241545F454E4335n, [claveBuf, ctxBuf, nonce16], ct.length, 2);
    const plano = Buffer.allocUnsafe(ct.length);
    for (let i = 0; i < ct.length; i++) plano[i] = ct[i] ^ ks[i];
    ks.fill(0);
    return plano;
}

function postCriptoNode() {
    if (_POST_JS.ok) return;
    const m1 = Buffer.allocUnsafe(4200);
    for (let i = 0; i < 4200; i++) m1[i] = (i * 37 + 11) & 0xFF;
    const m2 = Buffer.from(m1);
    m2[0] ^= 0x5A;
    m2[4095] ^= 0x5A;

    const t1 = sponge1024Digest(0x47415033325F5635n, [Buffer.from('K_POST'), Buffer.from('N_POST'), m1], 32, 1);
    const t2 = sponge1024Digest(0x47415033325F5635n, [Buffer.from('K_POST'), Buffer.from('N_POST'), m2], 32, 1);
    let diff = 0;
    for (let i = 0; i < 32; i++) {
        let x = t1[i] ^ t2[i];
        while (x) { x &= (x - 1); diff++; }
    }
    const sacPct = Number(((diff * 100) / 256).toFixed(2));

    const kT = Buffer.from('CLAVE_POST_B2B_V59');
    const pT = Buffer.from('ESTADO_RATCHET_0123456789ABCDEF');
    const pkt = sellarAeadSponge1024(pT, kT, Buffer.from('CTX_B2B'));
    const decOk = abrirAeadSponge1024(pkt, kT, Buffer.from('CTX_B2B'));
    pkt[pkt.length - 1] ^= 0x01;
    const decBad = abrirAeadSponge1024(pkt, kT, Buffer.from('CTX_B2B'));
    const aeadOk = Boolean(decOk && decOk.equals(pT) && decBad === null);

    kT.fill(0); pT.fill(0); if (decOk) decOk.fill(0);
    if (t1.equals(t2) || sacPct < 34 || sacPct > 66 || !aeadOk) {
        throw new Error(`FALLO_POST_SDK_JS_V59: SAC=${sacPct}% AEAD=${aeadOk}`);
    }
    _POST_JS.ok = true;
    _POST_JS.sac256Pct = sacPct;
    _POST_JS.aeadOk = aeadOk;
}

class RiemannSDK {
    constructor(keyBuffer, gatewayUrl = "https://artriemann.com", opciones = {}) {
        postCriptoNode();

        if (!Buffer.isBuffer(keyBuffer) && !(keyBuffer instanceof Uint8Array)) {
            throw new Error("VIOLACION ESTRUCTURAL: La credencial debe ser Buffer o Uint8Array.");
        }
        if (keyBuffer.length === 0) {
            throw new Error("VIOLACION ESTRUCTURAL: Credencial vacia.");
        }
        if (typeof gatewayUrl !== 'string' || !gatewayUrl.startsWith("https://") || /[\r\n\s\0]/.test(gatewayUrl)) {
            throw new Error("DOCTRINA ZERO-TRUST: Solo esquema HTTPS limpio permitido.");
        }
        const parsedUrl = new URL(gatewayUrl.trim());
        if (parsedUrl.protocol !== 'https:' || !parsedUrl.hostname || parsedUrl.username || parsedUrl.password) {
            throw new Error("DOCTRINA ZERO-TRUST: URL de Gateway invalida.");
        }

        this.P_HEX = BigInt("0xF618033988749894848204586834365638117720309179805762862135448622705260462818902449707207204189391137484754088075386891752126633862223536931793180060766726354433389086");
        this.E_HEX = BigInt("0xF718281828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132328");
        this.MOD_HEX = BigInt("0xF" + "0".repeat(254) + "1");

        const protoIn = String(opciones.protocol || "GAP32-V5").trim().toUpperCase();
        this.protocol = (protoIn === "GAP32-V4" || protoIn === "GAP32-V5") ? protoIn : "GAP32-V5";
        this.certPinsHex = String(opciones.certPinHex || "").split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
        this.strictShm = Boolean(opciones.strictShm);
        this.ratchetTamperDetectado = false;

        this.apiKeyLen = keyBuffer.length;
        this.apiKeyBuf = Buffer.allocUnsafe(this.apiKeyLen);
        this.ratchetStateBuf = Buffer.allocUnsafe(this.apiKeyLen);
        Buffer.from(keyBuffer).copy(this.apiKeyBuf);

        this.tpmActivo = this._verificarEnclaveTPM();
        this.huellaHardware = this._extraerSilicio(this.tpmActivo);
        this.huellaHardwareBuf = Buffer.from(this.huellaHardware, 'utf8');

        let accTag = this.P_HEX;
        const limTag = Math.min(this.apiKeyBuf.length, 64);
        for (let i = 0; i < limTag; i++) {
            const b = BigInt(this.apiKeyBuf[i] & 0xFF);
            accTag = ((accTag + b) * (accTag + b)) % this.MOD_HEX;
        }
        const keyTag = accTag.toString(16).padStart(64, '0').slice(-16).toLowerCase();
        this.archivoEstado = os.platform() === 'linux'
            ? `/dev/shm/art_cliente_${keyTag}.ram`
            : `${os.tmpdir()}/art_cliente_${keyTag}.ram`;

        this._cargarRatchetSeguro();
        crypto.randomFillSync(keyBuffer);
        keyBuffer.fill(0);

        this.baseHost = parsedUrl.hostname;
        this.basePort = parsedUrl.port ? parseInt(parsedUrl.port, 10) : 443;
        this.deltaMsChronos = 0n;
        this._cola = Promise.resolve();
    }

    static abrirSobreCredencialAEAD(sobreTexto, codigoApertura, corporacion) {
        let limpio = String(sobreTexto || "").trim();
        if (limpio.includes(':')) limpio = limpio.split(':', 2)[1].trim();
        const paquete = Buffer.from(limpio, 'hex');
        const pinBuf = Buffer.from(String(codigoApertura || "").trim(), 'ascii');
        try {
            const plano = abrirAeadSponge1024(paquete, pinBuf, Buffer.from(String(corporacion || "").trim(), 'utf8'));
            if (!plano) throw new Error("DISONANCIA AEAD: Codigo de apertura, corporacion o sobre invalido.");
            return plano;
        } finally {
            pinBuf.fill(0);
        }
    }

    static forjarMacGap32V5Hex(txtBuf, keyBuf, nonceBuf) {
        const h = forjarMacGap32V5(txtBuf, keyBuf, nonceBuf);
        const s = h.toString('ascii');
        h.fill(0);
        return s;
    }

    postDiagnosticoLocal() {
        return {
            sdk: "nodejs",
            version: "V5.9-SPONGE1024-AEAD-SHM",
            protocolo_defecto: this.protocol,
            post_ok: _POST_JS.ok,
            sac_256_pct: _POST_JS.sac256Pct,
            aead_ram_sellado: _POST_JS.aeadOk,
            ratchet_tamper_detectado: this.ratchetTamperDetectado,
            huella_hardware: this.huellaHardware,
            chronos_delta_ms: Number(this.deltaMsChronos)
        };
    }

    _cargarRatchetSeguro() {
        this.apiKeyBuf.copy(this.ratchetStateBuf);
        try {
            if (!fs.existsSync(this.archivoEstado)) return;
            const st = fs.lstatSync(this.archivoEstado);
            if (!st.isFile() || st.isSymbolicLink()) {
                this.ratchetTamperDetectado = true;
                if (this.strictShm) throw new Error("KILL_SWITCH_RATCHET_SHM_SYMLINK");
                return;
            }
            const raw = fs.readFileSync(this.archivoEstado);
            if (raw.length >= 52 && raw.subarray(0, 4).equals(Buffer.from('R58A', 'ascii'))) {
                const plano = abrirAeadSponge1024(raw, this.apiKeyBuf, this.huellaHardwareBuf);
                raw.fill(0);
                if (plano && plano.length === this.apiKeyLen) {
                    plano.copy(this.ratchetStateBuf);
                    plano.fill(0);
                    return;
                }
                this.ratchetTamperDetectado = true;
                if (this.strictShm) throw new Error("KILL_SWITCH_RATCHET_SHM_MAC");
                return;
            }
            if (raw.length === this.apiKeyLen) {
                raw.copy(this.ratchetStateBuf);
            }
            raw.fill(0);
        } catch (e) {
            if (this.strictShm && String(e.message || "").startsWith("KILL_SWITCH_")) throw e;
        }
    }

    _guardarRatchetAtomico() {
        const tmpPath = `${this.archivoEstado}.${process.pid}.tmp`;
        const paquete = sellarAeadSponge1024(this.ratchetStateBuf, this.apiKeyBuf, this.huellaHardwareBuf);
        try {
            const fd = fs.openSync(tmpPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW || 0), 0o600);
            try {
                fs.writeSync(fd, paquete, 0, paquete.length);
                fs.fsyncSync(fd);
            } finally {
                fs.closeSync(fd);
            }
            fs.renameSync(tmpPath, this.archivoEstado);
        } catch (e) {
            try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch (_) {}
        } finally {
            paquete.fill(0);
        }
    }

    _verificarEnclaveTPM() {
        try { return fs.existsSync('/dev/tpmrm0') || fs.existsSync('/dev/tpm0'); }
        catch (e) { return false; }
    }

    _derivarSustrato10Hex() {
        let seed = "";
        for (const p of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
            try {
                if (fs.existsSync(p)) {
                    seed = fs.readFileSync(p, 'utf8').trim();
                    if (seed) break;
                }
            } catch (e) {}
        }
        seed += `|${os.hostname()}|${os.arch()}`;
        const raw = Buffer.from(seed, 'utf8');
        let acc = this.P_HEX ^ this.E_HEX;
        for (let i = 0; i < Math.min(raw.length, 128); i++) {
            acc = this._modPow2(acc + BigInt(raw[i]));
        }
        const h10 = acc.toString(16).padStart(64, '0').slice(-10).toLowerCase();
        return /^0+$/.test(h10) ? "1618033988" : h10;
    }

    _extraerSilicio(tpmPresente) {
        let macStr = "";
        try {
            const interfaces = os.networkInterfaces();
            for (const name of Object.keys(interfaces)) {
                for (const iface of interfaces[name]) {
                    if (!iface.internal && iface.mac && iface.mac !== '00:00:00:00:00:00') {
                        const cand = iface.mac.replace(/:/g, '').substring(0, 10).toLowerCase();
                        if (/^[0-9a-f]{10}$/.test(cand) && !/^0+$/.test(cand)) {
                            macStr = cand;
                            break;
                        }
                    }
                }
                if (macStr) break;
            }
        } catch (e) {}
        if (!macStr) macStr = this._derivarSustrato10Hex();

        let pcrHash = "";
        if (tpmPresente) {
            try {
                const pcr = fs.readFileSync('/sys/class/tpm/tpm0/pcr-sha256/0', 'utf8');
                if (pcr.trim().length >= 8) pcrHash = "-" + pcr.trim().substring(0, 8);
            } catch (e) {}
        }
        return `0x${macStr}${tpmPresente ? `-TPM2${pcrHash}` : `-${os.arch()}`}`;
    }

    _modPow2(base) { return (base * base) % this.MOD_HEX; }

    _stringifyDeterminista(obj) {
        if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
        if (Array.isArray(obj)) return '[' + obj.map(x => this._stringifyDeterminista(x)).join(',') + ']';
        const keys = Object.keys(obj).sort();
        const props = keys.map(k => JSON.stringify(k) + ':' + this._stringifyDeterminista(obj[k]));
        return '{' + props.join(',') + '}';
    }

    _verificarPinCert(socket) {
        if (this.certPinsHex.length === 0) return true;
        const peer = socket.getPeerCertificate(false);
        if (!peer || !Buffer.isBuffer(peer.raw)) return false;
        const pinCalc = sponge1024Digest(0x434552545F50494En, [peer.raw], 32, 1).toString('hex');
        const pinBuf = Buffer.from(pinCalc, 'ascii');
        return this.certPinsHex.some(p => {
            const pb = Buffer.from(p, 'ascii');
            return pb.length === pinBuf.length && crypto.timingSafeEqual(pinBuf, pb);
        });
    }

    async calibrarRelojChronos() {
        return new Promise((resolve) => {
            const nullIdx = this.apiKeyBuf.indexOf(0);
            const keyClean = this.apiKeyBuf.subarray(0, nullIdx !== -1 ? nullIdx : this.apiKeyBuf.length);
            const options = {
                host: this.baseHost,
                servername: this.baseHost,
                port: this.basePort,
                minVersion: 'TLSv1.3',
                maxVersion: 'TLSv1.3',
                rejectUnauthorized: true,
                timeout: 6000
            };
            let tStart = 0n;
            let settled = false;
            const done = () => { if (!settled) { settled = true; resolve(); } };

            const sock = tls.connect(options, () => {
                if (!this._verificarPinCert(sock)) { sock.destroy(); return done(); }
                sock.setNoDelay(true);
                const req = Buffer.concat([
                    Buffer.from(`GET /v1/audit HTTP/1.1\r\nHost: ${this.baseHost}\r\nX-Riemann-API-Key: `),
                    keyClean,
                    Buffer.from("\r\nConnection: close\r\n\r\n")
                ]);
                tStart = BigInt(Date.now());
                sock.write(req);
                req.fill(0);
            });
            const chunks = [];
            sock.on('data', (c) => {
                chunks.push(c);
                const full = Buffer.concat(chunks);
                if (full.includes(Buffer.from('\r\n\r\n'))) sock.end();
            });
            sock.on('end', () => {
                const tEnd = BigInt(Date.now());
                const respStr = Buffer.concat(chunks).toString('utf8');
                const firstLine = respStr.split('\r\n')[0] || '';
                if (firstLine.includes(' 200 ')) {
                    const match = respStr.match(/x-riemann-chronos:\s*(\d+)/i);
                    if (match && match[1]) {
                        const tLocalComp = tStart > 0n ? tStart + ((tEnd - tStart) / 2n) : tEnd;
                        const deltaCand = BigInt(match[1]) - tLocalComp;
                        if (deltaCand > -86400000n && deltaCand < 86400000n) this.deltaMsChronos = deltaCand;
                    }
                }
                done();
            });
            sock.on('timeout', () => { sock.destroy(); done(); });
            sock.on('error', () => done());
        });
    }

    _desencapsularChunked(bodyBuf) {
        const parts = [];
        let cursor = 0;
        const lBody = bodyBuf.length;
        while (cursor < lBody) {
            const rnIdx = bodyBuf.indexOf(Buffer.from('\r\n'), cursor);
            if (rnIdx === -1) break;
            const tamHex = bodyBuf.subarray(cursor, rnIdx).toString('ascii').split(';')[0].trim();
            if (!tamHex) break;
            const tamChunk = parseInt(tamHex, 16);
            if (Number.isNaN(tamChunk) || tamChunk <= 0) break;
            const inicioDatos = rnIdx + 2;
            if (inicioDatos + tamChunk > lBody) break;
            parts.push(bodyBuf.subarray(inicioDatos, inicioDatos + tamChunk));
            cursor = inicioDatos + tamChunk + 2;
        }
        return parts.length > 0 ? Buffer.concat(parts) : bodyBuf;
    }

    ejecutar(endpoint, payloadDict = null, method = 'POST', airGap = false, protocolOverride = '') {
        if (method !== 'GET' && method !== 'POST') {
            return Promise.reject(new Error("DOCTRINA ZERO-TRUST: Solo metodos GET/POST permitidos."));
        }
        if (typeof endpoint !== 'string' || !endpoint.startsWith('/') || endpoint.length > 256 || /(\.\.|[\r\n\0 ])/.test(endpoint)) {
            return Promise.reject(new Error("DOCTRINA ZERO-TRUST: Endpoint invalido."));
        }
        const tarea = () => this._ejecutarSincronizado(endpoint, payloadDict, method, airGap, protocolOverride);
        const promesa = this._cola.then(tarea, tarea);
        this._cola = promesa.catch(() => {});
        return promesa;
    }

    _ejecutarSincronizado(endpoint, payloadDict = null, method = 'POST', airGap = false, protocolOverride = '') {
        return new Promise((resolve) => {
            this._cargarRatchetSeguro();

            const baseStr = payloadDict
                ? this._stringifyDeterminista(payloadDict).replace(/[\u007f-\uffff]/g, c => '\\u' + ('0000' + c.charCodeAt(0).toString(16)).slice(-4))
                : "vacio_absoluto";
            const rawData = Buffer.from(baseStr, 'utf8');

            let braidBuf = Buffer.alloc(0);
            let dataBufPay;
            if (method !== 'GET' && rawData.length > 0 && baseStr !== "vacio_absoluto") {
                const rnd8 = Buffer.allocUnsafe(8);
                try {
                    if (this.tpmActivo && fs.existsSync('/dev/hwrng')) {
                        const fd = fs.openSync('/dev/hwrng', 'r');
                        fs.readSync(fd, rnd8, 0, 8, null);
                        fs.closeSync(fd);
                    } else {
                        crypto.randomFillSync(rnd8);
                    }
                } catch (e) {
                    crypto.randomFillSync(rnd8);
                }
                braidBuf = hexEncodeCT(rnd8);
                rnd8.fill(0);

                dataBufPay = Buffer.concat([
                    Buffer.from('{"X-Braid": "'),
                    braidBuf,
                    Buffer.from('", "payload": '),
                    rawData,
                    Buffer.from('}')
                ]);
            } else {
                dataBufPay = rawData;
            }

            const payloadLen = dataBufPay.length;
            const nullIdx = this.apiKeyBuf.indexOf(0);
            const llaveOriginal = this.apiKeyBuf.subarray(0, nullIdx !== -1 ? nullIdx : this.apiKeyBuf.length);
            const ratchetHex = hexEncodeCT(this.ratchetStateBuf);

            const usarEstatica = (endpoint === "/v1/audit" || endpoint.startsWith("/v1/admin/") || endpoint.startsWith("/v1/bastion/") || endpoint.startsWith("/v1/almacen_frio/"));
            let protoEf = String(protocolOverride || this.protocol).trim().toUpperCase();
            if (usarEstatica) protoEf = "GAP32-V4";

            const keyRaw = Buffer.from(usarEstatica ? llaveOriginal : this.ratchetStateBuf);

            let est_txt = 0n;
            let est_key_base = 0n;
            if (protoEf !== "GAP32-V5") {
                const txtPadded = Buffer.alloc(4096, 0);
                const limiteTxt = payloadLen < 4096 ? payloadLen : 4095;
                dataBufPay.copy(txtPadded, 0, 0, limiteTxt);
                if (payloadLen > 4095) {
                    for (let i = 4095; i < payloadLen; i++) {
                        const posF = i % 4095;
                        txtPadded[posF] = ((txtPadded[posF] ^ dataBufPay[i] ^ ((i >> 8) & 0x7F)) & 0x7F) || 0x01;
                    }
                }
                est_txt = this.P_HEX;
                for (let i = 0; i < 4096; i++) est_txt = this._modPow2(est_txt + BigInt(txtPadded[i] & 0xFF));

                const keyPadded = Buffer.alloc(256, 0);
                keyRaw.copy(keyPadded, 0, 0, Math.min(keyRaw.length, 256));
                est_key_base = this.E_HEX;
                for (let i = 0; i < 256; i++) est_key_base = this._modPow2(est_key_base + BigInt(keyPadded[i] & 0xFF));
                txtPadded.fill(0);
                keyPadded.fill(0);
            }

            const options = {
                host: this.baseHost,
                servername: this.baseHost,
                port: this.basePort,
                minVersion: 'TLSv1.3',
                maxVersion: 'TLSv1.3',
                ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
                rejectUnauthorized: true,
                timeout: 60000
            };

            let settled = false;
            const limpiarBuffers = () => {
                keyRaw.fill(0);
                ratchetHex.fill(0);
                dataBufPay.fill(0);
                rawData.fill(0);
                braidBuf.fill(0);
            };
            const finish = (obj) => {
                if (settled) return;
                settled = true;
                clearTimeout(hardTimer);
                limpiarBuffers();
                resolve(obj);
            };

            const socket = tls.connect(options, () => {
                if (!this._verificarPinCert(socket)) {
                    socket.destroy();
                    return finish({ error: "PINNING_CERTIFICADO", detalle: "Discrepancia MITM detectada." });
                }
                socket.setNoDelay(true);

                const tsAbs = BigInt(Date.now()) + this.deltaMsChronos;
                const entropia = extraerEntropiaMix64();
                const nonceBuf = Buffer.from(`${tsAbs.toString()}-${entropia.toString(16).padStart(16, '0')}`, 'ascii');

                const hwRealBuf = Buffer.from(this._extraerSilicio(this.tpmActivo), 'utf8');
                const hwAlterado = (hwRealBuf.length !== this.huellaHardwareBuf.length || !crypto.timingSafeEqual(hwRealBuf, this.huellaHardwareBuf));

                let firma;
                if (protoEf === "GAP32-V5") {
                    if (hwAlterado && keyRaw.length > 0) keyRaw[0] ^= 0xFF;
                    const masaV5 = (method === 'GET' || payloadLen === 0) ? Buffer.from('vacio_absoluto', 'ascii') : dataBufPay;
                    firma = forjarMacGap32V5(masaV5, keyRaw, nonceBuf);
                } else {
                    let est_key = est_key_base;
                    const noncePadded = Buffer.alloc(64, 0);
                    nonceBuf.copy(noncePadded, 0, 0, Math.min(nonceBuf.length, 64));
                    for (let i = 0; i < 64; i++) est_key = this._modPow2(est_key + BigInt(noncePadded[i] & 0xFF));
                    noncePadded.fill(0);
                    if (hwAlterado) est_key = (est_key + this.P_HEX) % this.MOD_HEX;
                    const colapso = this._modPow2(est_txt + est_key);
                    firma = Buffer.from(colapso.toString(16).padStart(256, '0').slice(-256).toLowerCase(), 'ascii');
                }

                const partsReq = [Buffer.from(`${method} ${endpoint} HTTP/1.1\r\nHost: ${this.baseHost}\r\n`)];
                if (method !== 'GET') {
                    partsReq.push(Buffer.from(`Content-Type: application/json\r\nContent-Length: ${payloadLen}\r\n`));
                    if (braidBuf.length > 0) partsReq.push(Buffer.from("X-Braid: "), braidBuf, Buffer.from("\r\n"));
                }
                partsReq.push(
                    Buffer.from("X-Riemann-API-Key: "), llaveOriginal,
                    Buffer.from("\r\nX-Riemann-Ratchet-State: "), ratchetHex,
                    Buffer.from("\r\nX-GAP32-Signature: "), firma,
                    Buffer.from("\r\nX-Riemann-Nonce: "), nonceBuf,
                    Buffer.from(`\r\nX-GAP32-Hardware: ${this.huellaHardware}\r\n`)
                );
                if (protoEf === "GAP32-V5") partsReq.push(Buffer.from("X-Riemann-Protocol: GAP32-V5\r\n"));
                if (this.tpmActivo) partsReq.push(Buffer.from("X-Riemann-TPM-Enclave: Verified\r\n"));
                if (airGap) partsReq.push(Buffer.from("X-Riemann-Air-Gap: True\r\n"));
                partsReq.push(Buffer.from("Connection: close\r\n\r\n"));

                const reqBuffer = Buffer.concat(partsReq);
                socket.write(reqBuffer);
                if (method !== 'GET') socket.write(dataBufPay);

                reqBuffer.fill(0);
                firma.fill(0);
                nonceBuf.fill(0);
            });

            const hardTimer = setTimeout(() => {
                socket.destroy();
                finish({ error: "TIMEOUT_TOTAL_TRANSPORTE" });
            }, 60000);

            const chunks = [];
            let totalRecv = 0;
            let sepIdxLive = -1;
            let expectedLen = null;
            let isChunkedLive = false;

            const procesarRespuesta = () => {
                if (settled) return;
                const responseBytes = Buffer.concat(chunks);
                const sepIdx = responseBytes.indexOf(Buffer.from('\r\n\r\n'));
                if (sepIdx < 0) {
                    responseBytes.fill(0);
                    return finish({ error: "RESPUESTA_HTTP_INCOMPLETA" });
                }
                const headersStr = responseBytes.subarray(0, sepIdx).toString('utf8');
                let bodyBuf = responseBytes.subarray(sepIdx + 4);

                const headerLines = headersStr.split('\r\n');
                const statusMatch = (headerLines[0] || '').match(/^HTTP\/\d\.\d\s+(\d{3})/);
                const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : 0;

                const hdrMap = {};
                for (let i = 1; i < headerLines.length; i++) {
                    const idxColon = headerLines[i].indexOf(':');
                    if (idxColon > 0) {
                        hdrMap[headerLines[i].slice(0, idxColon).trim().toLowerCase()] = headerLines[i].slice(idxColon + 1).trim();
                    }
                }

                if (hdrMap['x-riemann-chronos'] && /^\d+$/.test(hdrMap['x-riemann-chronos'])) {
                    const deltaCand = BigInt(hdrMap['x-riemann-chronos']) - BigInt(Date.now());
                    if (deltaCand > -86400000n && deltaCand < 86400000n) this.deltaMsChronos = deltaCand;
                }

                if ((hdrMap['transfer-encoding'] || '').toLowerCase().includes('chunked')) {
                    bodyBuf = this._desencapsularChunked(bodyBuf);
                }

                const bodyStr = bodyBuf.toString('utf8');
                responseBytes.fill(0);

                if (statusCode !== 200) {
                    let det = bodyStr.trim() || "KILL_SWITCH_OPACO";
                    try { det = JSON.parse(det); } catch (e) {}
                    return finish({ error: "RECHAZO_CAPA_CERO", status: statusCode, detalle: det });
                }

                if (!usarEstatica) {
                    const sigSrv = hdrMap['x-gap32-signature'] || '';
                    const kreinSrv = hdrMap['x-riemann-krein-metric'] || '';
                    if (!/^[a-fA-F0-9]{64,256}$/.test(sigSrv) || kreinSrv !== '0.50000000') {
                        return finish({ error: "DISONANCIA_ATESTACION_SERVIDOR", detalle: "Falta sello de atestacion mutua L2." });
                    }
                }

                const rHexResp = hdrMap['x-riemann-ratchet'];
                if (rHexResp && /^[a-fA-F0-9]{64}$/.test(rHexResp)) {
                    const ratchetBuf = Buffer.from(rHexResp, 'hex');
                    for (let i = 0; i < this.ratchetStateBuf.length; i++) {
                        this.ratchetStateBuf[i] ^= ratchetBuf[i % ratchetBuf.length];
                    }
                    ratchetBuf.fill(0);
                    this._guardarRatchetAtomico();
                }

                try { finish(JSON.parse(bodyStr || '{}')); }
                catch (e) { finish({ raw: bodyStr }); }
            };

            socket.on('data', (chunk) => {
                totalRecv += chunk.length;
                if (totalRecv > MAX_RESPONSE_BYTES) {
                    socket.destroy();
                    return finish({ error: "RESPUESTA_EXCEDE_COTA_16MB" });
                }
                chunks.push(chunk);
                const full = Buffer.concat(chunks);
                if (sepIdxLive < 0) {
                    sepIdxLive = full.indexOf(Buffer.from('\r\n\r\n'));
                    if (sepIdxLive >= 0) {
                        const hdrLines = full.subarray(0, sepIdxLive).toString('utf8').split('\r\n');
                        for (let i = 1; i < hdrLines.length; i++) {
                            const idx = hdrLines[i].indexOf(':');
                            if (idx > 0) {
                                const kl = hdrLines[i].slice(0, idx).trim().toLowerCase();
                                const vh = hdrLines[i].slice(idx + 1).trim();
                                if (kl === 'content-length' && /^\d+$/.test(vh)) expectedLen = parseInt(vh, 10);
                                else if (kl === 'transfer-encoding' && vh.toLowerCase().includes('chunked')) isChunkedLive = true;
                            }
                        }
                    }
                }
                if (sepIdxLive >= 0) {
                    const bodyLen = full.length - (sepIdxLive + 4);
                    if ((expectedLen !== null && bodyLen >= expectedLen) || (isChunkedLive && full.subarray(-5).equals(Buffer.from('0\r\n\r\n')))) {
                        socket.destroy();
                        procesarRespuesta();
                    }
                }
            });

            socket.on('end', procesarRespuesta);
            socket.on('error', (e) => finish({ error: "FALLO_FISICO", detalle: e.message }));
        });
    }

    // --- 13 MOTORES SOBERANOS ---
    Riemann_Mat(matriz, airGap = false) {
        if (!Array.isArray(matriz) || matriz.length === 0) throw new RangeError("DISONANCIA IEEE-754: Vector vacio.");
        const datos = matriz.map(d => {
            if (typeof d === 'boolean') throw new RangeError("DISONANCIA IEEE-754: Booleano rechazado.");
            const s = String(d).trim();
            if (s.length > 64 || !/^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/.test(s)) throw new RangeError(`DISONANCIA IEEE-754: Valor invalido (${d}).`);
            const v = Number(s);
            if (!Number.isFinite(v)) throw new RangeError(`DISONANCIA IEEE-754: Valor no finito (${d}) bloqueado.`);
            return s;
        });
        return this.ejecutar("/v1/oraculo", { datos }, "POST", airGap);
    }
    Riemann_Cripto(msg, airGap = false) { return this.ejecutar("/v1/cripto", { msg }, "POST", airGap); }
    Riemann_Vault(b64, airGap = false) { return this.ejecutar("/v1/vault", { archivo_base64: b64 }, "POST", airGap); }
    Riemann_Blok(tx, airGap = false) { return this.ejecutar("/v1/por", { tx }, "POST", airGap); }
    Riemann_Vortice(b64, airGap = false) { return this.ejecutar("/v1/vortice", { archivo_base64: b64 }, "POST", airGap); }
    Riemann_Firm(b64, airGap = false) { return this.ejecutar("/v1/firm", { documento_base64: b64 }, "POST", airGap); }
    Riemann_Fin(airGap = false) { return this.ejecutar("/v1/rng", null, "GET", airGap); }
    Riemann_Signature(semilla, airGap = false) { return this.ejecutar("/v1/diofantica", { semilla }, "POST", airGap); }
    Riemann_Spectra(trama, airGap = false) { return this.ejecutar("/v1/spectra", { trama }, "POST", airGap); }
    Riemann_Chronos(nodo, airGap = false) { return this.ejecutar("/v1/chronos", { nodo }, "POST", airGap); }
    Riemann_ZK(cipher, airGap = false) { return this.ejecutar("/v1/zk_audit", { cipher }, "POST", airGap); }
    Riemann_Nexus(telemetria_bio, airGap = false) { return this.ejecutar("/v1/nexus", { telemetria_bio }, "POST", airGap); }
    Riemann_Supra(airGap = false) { return this.ejecutar("/v1/supra", null, "POST", airGap); }
    Auditoria() { return this.ejecutar("/v1/audit", null, "GET", false); }

    // --- PRIMITIVAS POST-CUÁNTICAS Y AEAD V5.9 ---
    PQ_Keygen(modo = "xmss", altura = 4) { return this.ejecutar("/v1/pq/keygen", { modo, altura: Number(altura) }, "POST", false); }
    PQ_Sign(mensaje, privateKey, publicKey, modo = "xmss", leafIndex = "auto") {
        return this.ejecutar("/v1/pq/sign", { modo, mensaje, private_key: privateKey, public_key: publicKey, leaf_index: leafIndex }, "POST", false);
    }
    PQ_Verify(mensaje, firma, publicKey, modo = "xmss") {
        return this.ejecutar("/v1/pq/verify", { modo, mensaje, firma, public_key: publicKey }, "POST", false);
    }
    Blok_Cifrar(datos, hashAnterior = "GENESIS") { return this.ejecutar("/v1/blok/cifrar", { datos, hash_anterior: hashAnterior }, "POST", false); }
    Blok_Descifrar_AEAD(cifradoHex, selloBloque, hashAnterior = "GENESIS") {
        return this.ejecutar("/v1/blok/descifrar_aead", { cifrado_hex: cifradoHex, sello_bloque: selloBloque, hash_anterior: hashAnterior }, "POST", false);
    }

    destruirLlave() {
        this.apiKeyBuf.fill(0);
        this.ratchetStateBuf.fill(0);
        try {
            if (fs.existsSync(this.archivoEstado)) {
                const st = fs.lstatSync(this.archivoEstado);
                if (st.isFile() && !st.isSymbolicLink()) {
                    const zeros = Buffer.alloc(Math.max(st.size, this.apiKeyLen + 64), 0);
                    const fd = fs.openSync(this.archivoEstado, fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0));
                    try { fs.writeSync(fd, zeros, 0, zeros.length); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
                }
                fs.unlinkSync(this.archivoEstado);
            }
        } catch (e) {}
    }
}

module.exports = RiemannSDK;

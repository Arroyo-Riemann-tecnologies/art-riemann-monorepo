import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

// ==============================================================================
//  ARROYO RIEMANN TECHNOLOGIES SpA — SDK B2B JAVA 22+ (V5.9 FINAL)
//  Protocolos: GAP32-V5 (Sponge-1024 Keyed-First 64-Block O(1)) + GAP32-V4
//  Incluye: 13 Motores + XMSS/WOTS-D1024 + Blok AEAD + Sobres ART-AEAD-V59
//  Blindaje: Off-Heap Arena (JEP 454) + Ratchet AEAD (R58A) + Multi-Pin TLS 1.3
// ==============================================================================

class RiemannSecureRandom extends SecureRandom {
    private final boolean tpmActivo;
    public RiemannSecureRandom(boolean tpmActivo) { this.tpmActivo = tpmActivo; }

    @Override
    public void nextBytes(byte[] bytes) {
        boolean leido = false;
        if (tpmActivo && new File("/dev/hwrng").exists()) {
            try (FileInputStream fis = new FileInputStream("/dev/hwrng")) {
                if (fis.readNBytes(bytes, 0, bytes.length) == bytes.length) leido = true;
            } catch (Exception ignored) {}
        }
        if (!leido && new File("/dev/urandom").exists()) {
            try (FileInputStream fis = new FileInputStream("/dev/urandom")) {
                if (fis.readNBytes(bytes, 0, bytes.length) == bytes.length) leido = true;
            } catch (Exception ignored) {}
        }
        if (!leido) super.nextBytes(bytes);
        for (int i = 0; i < bytes.length; i++) {
            long t1 = System.nanoTime();
            long t2 = System.nanoTime();
            bytes[i] ^= (byte) (t2 - t1);
        }
    }
}

public class RiemannSDK implements AutoCloseable {
    private static final long GOLDEN_HEX   = 0x9e3779b97f4a7c15L;
    private static final long PRIME_DISP_1 = 0xbf58476d1ce4e5b9L;
    private static final long PRIME_DISP_2 = 0x94d049bb133111ebL;
    private static final int MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

    private static final long[] SPONGE_IV_16 = {
        0x9e3779b97f4a7c15L, 0xb7e151628aed2a6bL, 0x243f6a8885a308d3L, 0x6a09e667f3bcc908L,
        0xbb67ae8584caa73bL, 0x3c6ef372fe94f82bL, 0x93c467e37db0c7a4L, 0xb17217f7d1cf79acL,
        0xa54ff53a5f1d36f1L, 0x510e527fade682d1L, 0x9b05688c2b3e6c1fL, 0x1f83d9abfb41bd6bL,
        0x5be0cd19137e2179L, 0xcbbb9d5dc1059ed8L, 0x629a292a367cd507L, 0x9159015a3070dd17L
    };

    private static final Object POST_LOCK = new Object();
    private static volatile boolean postOk = false;
    private static volatile double postSacPct = 0.0;

    private Arena arena;
    private MemorySegment apiKeySegment;
    private MemorySegment ratchetStateSegment;
    private int apiKeyLen;
    private String baseHost;
    private int basePort;
    private byte[] huellaHardwareBytes;
    private boolean tpmActivo;
    private long deltaMsChronos = 0;
    private String archivoEstado;
    private SSLSocketFactory sslSocketFactory;
    private String protocolDefecto;
    private List<String> certPinsHex;
    private boolean strictShm;
    private boolean ratchetTamperDetectado = false;

    private final BigInteger P_HEX = new BigInteger("F618033988749894848204586834365638117720309179805762862135448622705260462818902449707207204189391137484754088075386891752126633862223536931793180060766726354433389086", 16);
    private final BigInteger E_HEX = new BigInteger("F718281828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132328", 16);
    private final BigInteger MOD_HEX = new BigInteger("F" + "0".repeat(254) + "1", 16);
    private final BigInteger TWO = BigInteger.valueOf(2);

    // ==========================================================================
    // PRIMITIVAS CT + ESPONJA DIOFÁNTICA-ARX 1024-BIT (BIT-IDÉNTICA A V5.1/V5.9)
    // ==========================================================================
    private static long loadLe64(byte[] buf, int off) {
        return ((long) buf[off] & 0xFFL)
            | (((long) buf[off + 1] & 0xFFL) << 8)
            | (((long) buf[off + 2] & 0xFFL) << 16)
            | (((long) buf[off + 3] & 0xFFL) << 24)
            | (((long) buf[off + 4] & 0xFFL) << 32)
            | (((long) buf[off + 5] & 0xFFL) << 40)
            | (((long) buf[off + 6] & 0xFFL) << 48)
            | (((long) buf[off + 7] & 0xFFL) << 56);
    }

    private static void storeLe64(byte[] buf, int off, long v) {
        for (int i = 0; i < 8; i++) buf[off + i] = (byte) ((v >>> (i * 8)) & 0xFFL);
    }

    private static void hexEncodeCT(byte[] in, byte[] out) {
        for (int i = 0; i < in.length; i++) {
            int hi = (in[i] >>> 4) & 0x0F;
            int lo = in[i] & 0x0F;
            out[i * 2]     = (byte) ((48 + hi) + (((9 - hi) >> 31) & 1) * 39);
            out[i * 2 + 1] = (byte) ((48 + lo) + (((9 - lo) >> 31) & 1) * 39);
        }
    }

    private static int hexNibbleValCT(int ci, int[] okOut) {
        int isD = ((((ci - '0') >> 31) & 1) ^ 1) & (((('9' - ci) >> 31) & 1) ^ 1);
        int isL = ((((ci - 'a') >> 31) & 1) ^ 1) & (((('f' - ci) >> 31) & 1) ^ 1);
        int isU = ((((ci - 'A') >> 31) & 1) ^ 1) & (((('F' - ci) >> 31) & 1) ^ 1);
        okOut[0] = isD | isL | isU;
        return isD * (ci - '0') + isL * (ci - 'a' + 10) + isU * (ci - 'A' + 10);
    }

    private static byte[] hexDecodeCT(String s) {
        if (s == null || (s.length() & 1) != 0) return new byte[0];
        int len = s.length();
        byte[] out = new byte[len / 2];
        int allOk = 1;
        int[] ok1 = new int[1], ok2 = new int[1];
        for (int i = 0; i < len; i += 2) {
            int hi = hexNibbleValCT(s.charAt(i), ok1);
            int lo = hexNibbleValCT(s.charAt(i + 1), ok2);
            allOk &= ok1[0] & ok2[0];
            out[i / 2] = (byte) ((hi << 4) | lo);
        }
        if (allOk == 0) { Arrays.fill(out, (byte) 0); return new byte[0]; }
        return out;
    }

    private static boolean esHexEstricto(String s, int minLen, int maxLen) {
        if (s == null || s.length() < minLen || s.length() > maxLen) return false;
        int allOk = 1;
        int[] ok = new int[1];
        for (int i = 0; i < s.length(); i++) {
            hexNibbleValCT(s.charAt(i), ok);
            allOk &= ok[0];
        }
        return allOk == 1;
    }

    private static void mix4Biyectivo(long[] s, int ia, int ib, int ic, int id, long rc) {
        long a = s[ia], b = s[ib], c = s[ic], d = s[id];
        a += (b ^ rc);
        d = Long.rotateLeft(d ^ a, 32);
        c += d;
        b = Long.rotateLeft(b ^ c, 24);
        a = (a + b) * PRIME_DISP_1;
        a ^= (a >>> 31);
        d = Long.rotateLeft(d ^ a, 16);
        c = (c + d) * PRIME_DISP_2;
        c ^= (c >>> 29);
        b = Long.rotateLeft(b ^ c, 7);
        s[ia] = a; s[ib] = b; s[ic] = c; s[id] = d;
    }

    private static void sponge1024Permute(long[] s, long domainRc) {
        for (long r = 0; r < 24; r++) {
            long rc0 = domainRc ^ (GOLDEN_HEX * (r * 4 + 1));
            long rc1 = domainRc ^ (GOLDEN_HEX * (r * 4 + 2));
            long rc2 = domainRc ^ (GOLDEN_HEX * (r * 4 + 3));
            long rc3 = domainRc ^ (GOLDEN_HEX * (r * 4 + 4));

            mix4Biyectivo(s, 0, 4, 8,  12, rc0);
            mix4Biyectivo(s, 1, 5, 9,  13, rc1);
            mix4Biyectivo(s, 2, 6, 10, 14, rc2);
            mix4Biyectivo(s, 3, 7, 11, 15, rc3);

            mix4Biyectivo(s, 0, 5, 10, 15, Long.rotateLeft(rc0, 19));
            mix4Biyectivo(s, 1, 6, 11, 12, Long.rotateLeft(rc1, 29));
            mix4Biyectivo(s, 2, 7, 8,  13, Long.rotateLeft(rc2, 37));
            mix4Biyectivo(s, 3, 4, 9,  14, Long.rotateLeft(rc3, 47));

            long r0 = s[0], r1 = s[1], r2 = s[2], r3 = s[3];
            s[0] = s[4];  s[1] = s[5];  s[2] = s[6];  s[3] = s[7];
            s[4] = s[8];  s[5] = s[9];  s[6] = s[10]; s[7] = s[11];
            s[8] = s[12]; s[9] = s[13]; s[10] = s[14]; s[11] = s[15];
            s[12] = r0;   s[13] = r1;   s[14] = r2;   s[15] = r3;
        }
    }

    private static byte[] sponge1024Digest(long domainSep, byte[][] campos, int outBytes, long minBlocksCt) {
        long[] s = Arrays.copyOf(SPONGE_IV_16, 16);
        s[12] ^= domainSep;
        s[15] ^= Long.rotateLeft(domainSep, 31) ^ GOLDEN_HEX;

        int totalBytes = 0;
        for (byte[] c : campos) totalBytes += 8 + c.length;
        byte[] stream = new byte[totalBytes];
        byte[] tail = new byte[64];
        byte[] blk = new byte[64];

        try {
            int pos = 0;
            for (byte[] c : campos) {
                storeLe64(stream, pos, c.length);
                pos += 8;
                if (c.length > 0) {
                    System.arraycopy(c, 0, stream, pos, c.length);
                    pos += c.length;
                }
            }

            long blocksAbsorbed = 0;
            int off = 0;
            while (off + 64 <= totalBytes) {
                for (int i = 0; i < 8; i++) s[i] ^= loadLe64(stream, off + i * 8);
                sponge1024Permute(s, domainSep ^ blocksAbsorbed);
                blocksAbsorbed++;
                off += 64;
            }

            int rem = totalBytes - off;
            if (rem > 0) System.arraycopy(stream, off, tail, 0, rem);
            tail[rem] = (byte) 0x80;
            tail[63] ^= 0x01;
            s[13] ^= ((long) totalBytes) * GOLDEN_HEX;
            for (int i = 0; i < 8; i++) s[i] ^= loadLe64(tail, i * 8);
            sponge1024Permute(s, domainSep ^ blocksAbsorbed);
            blocksAbsorbed++;

            if (blocksAbsorbed < minBlocksCt) {
                long[] dummy = Arrays.copyOf(SPONGE_IV_16, 16);
                for (long b = blocksAbsorbed; b < minBlocksCt; b++) sponge1024Permute(dummy, domainSep ^ b);
                Arrays.fill(dummy, 0L);
            }

            byte[] out = new byte[outBytes];
            int written = 0;
            long sqCtr = 0;
            while (written < outBytes) {
                for (int i = 0; i < 8; i++) storeLe64(blk, i * 8, s[i] ^ Long.rotateLeft(s[i + 8], 29));
                int need = Math.min(64, outBytes - written);
                System.arraycopy(blk, 0, out, written, need);
                written += need;
                if (written < outBytes) {
                    sqCtr++;
                    sponge1024Permute(s, domainSep ^ 0x53515545455A4500L ^ sqCtr);
                }
            }
            return out;
        } finally {
            Arrays.fill(stream, (byte) 0);
            Arrays.fill(tail, (byte) 0);
            Arrays.fill(blk, (byte) 0);
            Arrays.fill(s, 0L);
        }
    }

    private static byte[] forjarMacGap32V5Bytes(byte[] txt, byte[] key, byte[] nonce) {
        byte[] tag = sponge1024Digest(0x47415033325F5635L, new byte[][]{ key, nonce, txt }, 128, 64);
        byte[] hexOut = new byte[256];
        hexEncodeCT(tag, hexOut);
        Arrays.fill(tag, (byte) 0);
        return hexOut;
    }

    public static String forjarMacGap32V5Hex(byte[] txt, byte[] key, byte[] nonce) {
        byte[] h = forjarMacGap32V5Bytes(txt, key, nonce);
        String s = new String(h, StandardCharsets.US_ASCII);
        Arrays.fill(h, (byte) 0);
        return s;
    }

    private static long extraerEntropiaIgnicionStatic(boolean tpm) {
        long ent = GOLDEN_HEX;
        for (int i = 0; i < 512; i++) {
            long t1 = System.nanoTime();
            long t2 = System.nanoTime();
            ent = Long.rotateLeft(ent, 7) ^ (t2 - t1);
        }
        byte[] rnd = new byte[8];
        new RiemannSecureRandom(tpm).nextBytes(rnd);
        ent ^= ByteBuffer.wrap(rnd).getLong();
        Arrays.fill(rnd, (byte) 0);
        ent = (ent ^ (ent >>> 30)) * PRIME_DISP_1;
        ent = (ent ^ (ent >>> 27)) * PRIME_DISP_2;
        return ent ^ (ent >>> 31);
    }

    private static byte[] sellarAeadSponge1024(byte[] plano, byte[] clave, byte[] ctx, boolean tpm) {
        byte[] rnd32 = new byte[32];
        new RiemannSecureRandom(tpm).nextBytes(rnd32);
        byte[] meta = new byte[16];
        storeLe64(meta, 0, System.nanoTime());
        storeLe64(meta, 8, extraerEntropiaIgnicionStatic(tpm));

        byte[] nonce16 = sponge1024Digest(0x4E4F4E43455F5635L, new byte[][]{ rnd32, meta, ctx }, 16, 1);
        Arrays.fill(rnd32, (byte) 0);
        Arrays.fill(meta, (byte) 0);

        byte[] ks = sponge1024Digest(0x5241545F454E4335L, new byte[][]{ clave, ctx, nonce16 }, plano.length, 2);
        byte[] ct = new byte[plano.length];
        for (int i = 0; i < plano.length; i++) ct[i] = (byte) (plano[i] ^ ks[i]);
        byte[] mac32 = sponge1024Digest(0x5241545F4D414335L, new byte[][]{ clave, ctx, nonce16, ct }, 32, 2);
        Arrays.fill(ks, (byte) 0);

        byte[] out = new byte[4 + 16 + 32 + ct.length];
        out[0] = 'R'; out[1] = '5'; out[2] = '8'; out[3] = 'A';
        System.arraycopy(nonce16, 0, out, 4, 16);
        System.arraycopy(mac32, 0, out, 20, 32);
        System.arraycopy(ct, 0, out, 52, ct.length);
        Arrays.fill(ct, (byte) 0);
        return out;
    }

    private static byte[] abrirAeadSponge1024(byte[] pkt, byte[] clave, byte[] ctx) {
        if (pkt == null || pkt.length < 52 || pkt[0] != 'R' || pkt[1] != '5' || pkt[2] != '8' || pkt[3] != 'A') return null;
        byte[] nonce16 = Arrays.copyOfRange(pkt, 4, 20);
        byte[] mac32 = Arrays.copyOfRange(pkt, 20, 52);
        byte[] ct = Arrays.copyOfRange(pkt, 52, pkt.length);

        byte[] macCalc = sponge1024Digest(0x5241545F4D414335L, new byte[][]{ clave, ctx, nonce16, ct }, 32, 2);
        boolean ok = MessageDigest.isEqual(macCalc, mac32);
        Arrays.fill(macCalc, (byte) 0);
        if (!ok) return null;

        byte[] ks = sponge1024Digest(0x5241545F454E4335L, new byte[][]{ clave, ctx, nonce16 }, ct.length, 2);
        byte[] plano = new byte[ct.length];
        for (int i = 0; i < ct.length; i++) plano[i] = (byte) (ct[i] ^ ks[i]);
        Arrays.fill(ks, (byte) 0);
        return plano;
    }

    public static byte[] abrirSobreCredencialAEAD(String sobreTexto, String codigoApertura, String corporacion) {
        String limpio = (sobreTexto != null ? sobreTexto : "").trim();
        int idx = limpio.indexOf(':');
        if (idx >= 0) limpio = limpio.substring(idx + 1).trim();
        byte[] pkt = hexDecodeCT(limpio);
        if (pkt.length == 0) throw new IllegalArgumentException("DISONANCIA AEAD: sobre hexadecimal invalido.");
        byte[] pinBytes = (codigoApertura != null ? codigoApertura : "").trim().getBytes(StandardCharsets.US_ASCII);
        try {
            byte[] plano = abrirAeadSponge1024(pkt, pinBytes, (corporacion != null ? corporacion : "").trim().getBytes(StandardCharsets.UTF_8));
            if (plano == null) throw new SecurityException("DISONANCIA AEAD: codigo de apertura, corporacion o sobre invalido.");
            return plano;
        } finally {
            Arrays.fill(pinBytes, (byte) 0);
        }
    }

    private static void postCriptoJava() {
        synchronized (POST_LOCK) {
            if (postOk) return;
            byte[] m1 = new byte[4200];
            for (int i = 0; i < 4200; i++) m1[i] = (byte) ((i * 37 + 11) & 0xFF);
            byte[] m2 = Arrays.copyOf(m1, m1.length);
            m2[0] ^= 0x5A; m2[4095] ^= 0x5A;

            byte[] t1 = sponge1024Digest(0x47415033325F5635L, new byte[][]{ "K_POST".getBytes(StandardCharsets.US_ASCII), "N_POST".getBytes(StandardCharsets.US_ASCII), m1 }, 32, 1);
            byte[] t2 = sponge1024Digest(0x47415033325F5635L, new byte[][]{ "K_POST".getBytes(StandardCharsets.US_ASCII), "N_POST".getBytes(StandardCharsets.US_ASCII), m2 }, 32, 1);
            int diff = 0;
            for (int i = 0; i < 32; i++) diff += Integer.bitCount((t1[i] ^ t2[i]) & 0xFF);
            double sac = Math.round((diff * 10000.0) / 256.0) / 100.0;

            byte[] kT = "CLAVE_POST_B2B_V59".getBytes(StandardCharsets.US_ASCII);
            byte[] pT = "ESTADO_RATCHET_0123456789ABCDEF".getBytes(StandardCharsets.US_ASCII);
            byte[] ctxB = "CTX_B2B".getBytes(StandardCharsets.US_ASCII);
            byte[] pkt = sellarAeadSponge1024(pT, kT, ctxB, false);
            byte[] decOk = abrirAeadSponge1024(pkt, kT, ctxB);
            pkt[pkt.length - 1] ^= 0x01;
            byte[] decBad = abrirAeadSponge1024(pkt, kT, ctxB);
            boolean aeadOk = decOk != null && MessageDigest.isEqual(decOk, pT) && decBad == null;
            Arrays.fill(kT, (byte) 0);
            Arrays.fill(pT, (byte) 0);
            if (decOk != null) Arrays.fill(decOk, (byte) 0);

            if (MessageDigest.isEqual(t1, t2) || sac < 34.0 || sac > 66.0 || !aeadOk) {
                throw new IllegalStateException("FALLO_POST_SDK_JAVA_V59: SAC=" + sac + "% AEAD=" + aeadOk);
            }
            postSacPct = sac;
            postOk = true;
        }
    }

    public RiemannSDK(byte[] keyBytes, String host) {
        this(keyBytes, host, "GAP32-V5", "", false);
    }

    public RiemannSDK(byte[] keyBytes, String host, String protocol, String certPinHex, boolean strictShmIn) {
        postCriptoJava();

        if (keyBytes == null || keyBytes.length == 0) {
            throw new IllegalArgumentException("VIOLACION ESTRUCTURAL: Credencial vacia.");
        }
        if (host == null || !host.startsWith("https://") || host.matches(".*[\\r\\n\\s\\u0000].*")) {
            throw new IllegalArgumentException("DOCTRINA ZERO-TRUST: Solo esquema HTTPS limpio permitido.");
        }
        URI uri;
        try { uri = URI.create(host.trim()); } catch (Exception e) {
            throw new IllegalArgumentException("DOCTRINA ZERO-TRUST: URL de Gateway invalida.");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getHost().isEmpty() || uri.getUserInfo() != null) {
            throw new IllegalArgumentException("DOCTRINA ZERO-TRUST: URL de Gateway invalida.");
        }

        this.baseHost = uri.getHost();
        this.basePort = uri.getPort() > 0 ? uri.getPort() : 443;
        String pUp = (protocol != null ? protocol : "GAP32-V5").trim().toUpperCase(Locale.ROOT);
        this.protocolDefecto = "GAP32-V4".equals(pUp) ? "GAP32-V4" : "GAP32-V5";
        this.certPinsHex = new ArrayList<>();
        if (certPinHex != null && !certPinHex.trim().isEmpty()) {
            for (String p : certPinHex.split(",")) {
                String t = p.trim().toLowerCase(Locale.ROOT);
                if (!t.isEmpty()) this.certPinsHex.add(t);
            }
        }
        this.strictShm = strictShmIn;

        this.apiKeyLen = keyBytes.length;
        this.arena = Arena.ofShared();
        this.apiKeySegment = arena.allocate(this.apiKeyLen, 64);
        this.ratchetStateSegment = arena.allocate(this.apiKeyLen, 64);

        MemorySegment.copy(MemorySegment.ofArray(keyBytes), 0, this.apiKeySegment, 0, this.apiKeyLen);
        MemorySegment.copy(MemorySegment.ofArray(keyBytes), 0, this.ratchetStateSegment, 0, this.apiKeyLen);

        BigInteger accTag = P_HEX;
        int limTag = Math.min(keyBytes.length, 64);
        for (int i = 0; i < limTag; i++) accTag = accTag.add(BigInteger.valueOf(keyBytes[i] & 0xFF)).modPow(TWO, MOD_HEX);
        String tagHexFull = String.format("%064x", accTag);
        String keyTag = tagHexFull.substring(tagHexFull.length() - 16);

        String osName = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        this.archivoEstado = osName.contains("linux")
            ? "/dev/shm/art_cliente_" + keyTag + ".ram"
            : System.getProperty("java.io.tmpdir") + File.separator + "art_cliente_" + keyTag + ".ram";

        Arrays.fill(keyBytes, (byte) 0);

        this.tpmActivo = verificarEnclaveTPM();
        this.huellaHardwareBytes = extraerIdentificadorHardware(this.tpmActivo).getBytes(StandardCharsets.UTF_8);
        cargarRatchetSeguro();
        inicializarFabricaTLS();
    }

    public boolean isRatchetTamperDetectado() { return ratchetTamperDetectado; }

    public String postDiagnosticoLocal() {
        return "{\"sdk\":\"java22\",\"version\":\"V5.9-SPONGE1024-AEAD-SHM\",\"protocolo_defecto\":\""
            + protocolDefecto + "\",\"post_ok\":" + postOk + ",\"sac_256_pct\":" + postSacPct
            + ",\"aead_ram_sellado\":true,\"ratchet_tamper_detectado\":" + ratchetTamperDetectado
            + ",\"huella_hardware\":\"" + jsonEscapeAscii(new String(huellaHardwareBytes, StandardCharsets.UTF_8))
            + "\",\"chronos_delta_ms\":" + deltaMsChronos + "}";
    }

    private void cargarRatchetSeguro() {
        byte[] apiCopy = apiKeySegment.toArray(ValueLayout.JAVA_BYTE);
        try {
            MemorySegment.copy(MemorySegment.ofArray(apiCopy), 0, this.ratchetStateSegment, 0, this.apiKeyLen);
            Path pEstado = Paths.get(this.archivoEstado);
            if (!Files.exists(pEstado, LinkOption.NOFOLLOW_LINKS)) return;
            if (Files.isSymbolicLink(pEstado) || !Files.isRegularFile(pEstado, LinkOption.NOFOLLOW_LINKS)) {
                ratchetTamperDetectado = true;
                if (strictShm) throw new SecurityException("KILL_SWITCH_RATCHET_SHM_SYMLINK");
                return;
            }
            try {
                Set<PosixFilePermission> perms = Files.getPosixFilePermissions(pEstado, LinkOption.NOFOLLOW_LINKS);
                if (perms.contains(PosixFilePermission.GROUP_READ) || perms.contains(PosixFilePermission.GROUP_WRITE)
                    || perms.contains(PosixFilePermission.OTHERS_READ) || perms.contains(PosixFilePermission.OTHERS_WRITE)) {
                    ratchetTamperDetectado = true;
                    if (strictShm) throw new SecurityException("KILL_SWITCH_RATCHET_SHM_PERMISOS");
                    return;
                }
            } catch (UnsupportedOperationException ignored) {}

            byte[] raw = Files.readAllBytes(pEstado);
            try {
                if (raw.length >= 52 && raw[0] == 'R' && raw[1] == '5' && raw[2] == '8' && raw[3] == 'A') {
                    byte[] plano = abrirAeadSponge1024(raw, apiCopy, this.huellaHardwareBytes);
                    if (plano != null && plano.length == this.apiKeyLen) {
                        MemorySegment.copy(MemorySegment.ofArray(plano), 0, this.ratchetStateSegment, 0, this.apiKeyLen);
                        Arrays.fill(plano, (byte) 0);
                        return;
                    }
                    if (plano != null) Arrays.fill(plano, (byte) 0);
                    ratchetTamperDetectado = true;
                    if (strictShm) throw new SecurityException("KILL_SWITCH_RATCHET_SHM_MAC");
                    return;
                }
                if (raw.length == this.apiKeyLen) {
                    MemorySegment.copy(MemorySegment.ofArray(raw), 0, this.ratchetStateSegment, 0, this.apiKeyLen);
                }
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Exception ignored) {
        } finally {
            Arrays.fill(apiCopy, (byte) 0);
        }
    }

    private void guardarRatchetAtomico(byte[] datos) {
        byte[] apiCopy = apiKeySegment.toArray(ValueLayout.JAVA_BYTE);
        byte[] paquete = sellarAeadSponge1024(datos, apiCopy, this.huellaHardwareBytes, this.tpmActivo);
        Path tmp = Paths.get(this.archivoEstado + "." + ProcessHandle.current().pid() + ".tmp");
        Path dest = Paths.get(this.archivoEstado);
        try {
            try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ch.write(ByteBuffer.wrap(paquete));
                ch.force(true);
            }
            try { Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------")); } catch (Exception ignored) {}
            try { Files.move(tmp, dest, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
            catch (Exception e) { Files.move(tmp, dest, StandardCopyOption.REPLACE_EXISTING); }
        } catch (Exception ignored) {
            try { Files.deleteIfExists(tmp); } catch (Exception ignored2) {}
        } finally {
            Arrays.fill(apiCopy, (byte) 0);
            Arrays.fill(paquete, (byte) 0);
        }
    }

    private boolean verificarPinCertTLS(SSLSocket socket) {
        if (certPinsHex.isEmpty()) return true;
        try {
            Certificate[] certs = socket.getSession().getPeerCertificates();
            if (certs == null || certs.length == 0) return false;
            byte[] der = certs[0].getEncoded();
            byte[] dig = sponge1024Digest(0x434552545F50494EL, new byte[][]{ der }, 32, 1);
            byte[] pinHex = new byte[64];
            hexEncodeCT(dig, pinHex);
            for (String p : certPinsHex) {
                byte[] pb = p.getBytes(StandardCharsets.US_ASCII);
                if (pb.length == 64 && MessageDigest.isEqual(pinHex, pb)) return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    private static String jsonEscapeAscii(String input) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder(input.length() + 16);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20 || c >= 0x80) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.toString();
    }

    private void inicializarFabricaTLS() {
        try {
            SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
            sslContext.init(null, null, new RiemannSecureRandom(this.tpmActivo));
            this.sslSocketFactory = sslContext.getSocketFactory();
        } catch (Exception e) {
            throw new RuntimeException("ERROR INICIALIZACION TLS", e);
        }
    }

    private boolean verificarEnclaveTPM() {
        try {
            String osName = System.getProperty("os.name").toLowerCase(Locale.ROOT);
            if (osName.contains("win")) {
                String sysRoot = System.getenv("SystemRoot");
                if (sysRoot == null) sysRoot = "C:\\Windows";
                return new File(sysRoot + "\\System32\\tbs.dll").exists();
            }
            return new File("/dev/tpmrm0").exists() || new File("/dev/tpm0").exists();
        } catch (Exception e) { return false; }
    }

    private String derivarSustrato10Hex() {
        StringBuilder seed = new StringBuilder();
        for (String p : new String[]{"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
            try {
                Path path = Paths.get(p);
                if (Files.exists(path)) {
                    String s = Files.readString(path, StandardCharsets.UTF_8).trim();
                    if (!s.isEmpty()) { seed.append(s); break; }
                }
            } catch (Exception ignored) {}
        }
        try { seed.append('|').append(InetAddress.getLocalHost().getHostName()); } catch (Exception ignored) {}
        seed.append('|').append(System.getProperty("os.arch", "x86_64"));
        byte[] raw = seed.toString().getBytes(StandardCharsets.UTF_8);
        BigInteger acc = P_HEX.xor(E_HEX);
        for (int i = 0; i < Math.min(raw.length, 128); i++) acc = acc.add(BigInteger.valueOf(raw[i] & 0xFF)).modPow(TWO, MOD_HEX);
        String full = String.format("%064x", acc);
        String h10 = full.substring(full.length() - 10);
        return "0000000000".equals(h10) ? "1618033988" : h10;
    }

    private String extraerIdentificadorHardware(boolean tpmPresente) {
        String pcrHash = "";
        if (tpmPresente && new File("/sys/class/tpm/tpm0/pcr-sha256/0").exists()) {
            try {
                String s = Files.readString(Paths.get("/sys/class/tpm/tpm0/pcr-sha256/0"), StandardCharsets.UTF_8).trim();
                if (s.length() >= 8) pcrHash = "-" + s.substring(0, 8);
            } catch (Exception ignored) {}
        }
        String macHex = "";
        try {
            Enumeration<NetworkInterface> networkInterfaces = NetworkInterface.getNetworkInterfaces();
            while (networkInterfaces != null && networkInterfaces.hasMoreElements()) {
                NetworkInterface ni = networkInterfaces.nextElement();
                byte[] mac = ni.getHardwareAddress();
                if (mac != null && !ni.isLoopback() && mac.length >= 5) {
                    byte[] hex = new byte[mac.length * 2];
                    hexEncodeCT(mac, hex);
                    String cand = new String(hex, StandardCharsets.US_ASCII).substring(0, 10);
                    if (!"0000000000".equals(cand)) { macHex = cand; break; }
                }
            }
        } catch (Exception ignored) {}
        if (macHex.isEmpty()) macHex = derivarSustrato10Hex();
        return "0x" + macHex + (tpmPresente ? ("-TPM2" + pcrHash) : ("-" + System.getProperty("os.arch", "x86_64")));
    }

    public void calibrarRelojChronos() {
        try (Socket rawSocket = new Socket(baseHost, basePort)) {
            rawSocket.setTcpNoDelay(true);
            rawSocket.setSoTimeout(6000);
            try (SSLSocket tlsSock = (SSLSocket) sslSocketFactory.createSocket(rawSocket, baseHost, basePort, true)) {
                tlsSock.setEnabledProtocols(new String[]{"TLSv1.3"});
                SSLParameters sslParams = tlsSock.getSSLParameters();
                sslParams.setEndpointIdentificationAlgorithm("HTTPS");
                tlsSock.setSSLParameters(sslParams);
                tlsSock.startHandshake();
                if (!verificarPinCertTLS(tlsSock)) return;

                byte[] keyTemp = apiKeySegment.toArray(ValueLayout.JAVA_BYTE);
                int keyCleanLen = apiKeyLen;
                for (int i = 0; i < apiKeyLen; i++) { if (keyTemp[i] == 0) { keyCleanLen = i; break; } }

                ByteBuffer req = ByteBuffer.allocate(512);
                req.put(("GET /v1/audit HTTP/1.1\r\nHost: " + baseHost + "\r\nX-Riemann-API-Key: ").getBytes(StandardCharsets.US_ASCII));
                req.put(keyTemp, 0, keyCleanLen);
                req.put("\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));

                long tStart = System.currentTimeMillis();
                OutputStream os = tlsSock.getOutputStream();
                os.write(req.array(), 0, req.position());
                os.flush();

                byte[] respBytes = new byte[4096];
                int n = tlsSock.getInputStream().read(respBytes);
                long tEnd = System.currentTimeMillis();

                Arrays.fill(keyTemp, (byte) 0);
                Arrays.fill(req.array(), (byte) 0);

                if (n > 0) {
                    String[] lines = new String(respBytes, 0, n, StandardCharsets.UTF_8).split("\r\n");
                    if (lines.length > 0 && lines[0].contains(" 200 ")) {
                        for (int i = 1; i < lines.length; i++) {
                            if (lines[i].toLowerCase(Locale.ROOT).startsWith("x-riemann-chronos:")) {
                                long tsSrv = Long.parseLong(lines[i].split(":", 2)[1].trim());
                                long deltaCand = tsSrv - (tStart + ((tEnd - tStart) / 2));
                                if (Math.abs(deltaCand) < 86_400_000L) this.deltaMsChronos = deltaCand;
                                break;
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
    }

    private byte[] desencapsularChunked(byte[] raw) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length);
            int cursor = 0;
            while (cursor < raw.length) {
                int rnIdx = -1;
                for (int i = cursor; i < raw.length - 1; i++) {
                    if (raw[i] == '\r' && raw[i + 1] == '\n') { rnIdx = i; break; }
                }
                if (rnIdx == -1) break;
                String tamHex = new String(raw, cursor, rnIdx - cursor, StandardCharsets.US_ASCII).split(";")[0].trim();
                if (tamHex.isEmpty()) break;
                int tamChunk = Integer.parseInt(tamHex, 16);
                if (tamChunk <= 0) break;
                int inicio = rnIdx + 2;
                if (inicio + tamChunk > raw.length) break;
                out.write(raw, inicio, tamChunk);
                cursor = inicio + tamChunk + 2;
            }
            return out.size() > 0 ? out.toByteArray() : raw;
        } catch (Exception ignored) { return raw; }
    }

    private static byte[] leerRespuestaDelimitada(SSLSocket socket, long deadlineMs) throws Exception {
        InputStream is = socket.getInputStream();
        ByteArrayOutputStream respOut = new ByteArrayOutputStream(16384);
        byte[] buf = new byte[8192];
        int sepIdx = -1;
        int expectedLen = -1;
        boolean isChunked = false;

        try {
            while (true) {
                long rem = deadlineMs - System.currentTimeMillis();
                if (rem <= 0) throw new IllegalStateException("TIMEOUT_TOTAL_TRANSPORTE");
                socket.setSoTimeout((int) Math.max(50L, Math.min(rem, 60000L)));
                int bytesRead = is.read(buf);
                if (bytesRead == -1) break;
                if (respOut.size() + bytesRead > MAX_RESPONSE_BYTES) {
                    throw new IllegalStateException("RESPUESTA_EXCEDE_COTA_16MB");
                }
                respOut.write(buf, 0, bytesRead);
                byte[] cur = respOut.toByteArray();
                if (sepIdx < 0) {
                    for (int i = 0; i < cur.length - 3; i++) {
                        if (cur[i] == '\r' && cur[i + 1] == '\n' && cur[i + 2] == '\r' && cur[i + 3] == '\n') {
                            sepIdx = i;
                            String hdrS = new String(cur, 0, sepIdx, StandardCharsets.US_ASCII);
                            String[] lines = hdrS.split("\r\n");
                            for (int j = 1; j < lines.length; j++) {
                                int c = lines[j].indexOf(':');
                                if (c > 0) {
                                    String kl = lines[j].substring(0, c).trim().toLowerCase(Locale.ROOT);
                                    String vh = lines[j].substring(c + 1).trim();
                                    if ("content-length".equals(kl) && vh.matches("\\d+")) expectedLen = Integer.parseInt(vh);
                                    else if ("transfer-encoding".equals(kl) && vh.toLowerCase(Locale.ROOT).contains("chunked")) isChunked = true;
                                }
                            }
                            break;
                        }
                    }
                }
                if (sepIdx >= 0) {
                    int bodyLen = cur.length - (sepIdx + 4);
                    if (expectedLen >= 0 && bodyLen >= expectedLen) break;
                    if (isChunked && cur.length >= 5
                        && cur[cur.length - 5] == '0' && cur[cur.length - 4] == '\r' && cur[cur.length - 3] == '\n'
                        && cur[cur.length - 2] == '\r' && cur[cur.length - 1] == '\n') break;
                }
            }
            return respOut.toByteArray();
        } finally {
            Arrays.fill(buf, (byte) 0);
        }
    }

    public synchronized String ejecutar(String endpoint, String jsonStr, String method, boolean airGap) {
        return ejecutarConProtocolo(endpoint, jsonStr, method, airGap, "");
    }

    public synchronized String ejecutarConProtocolo(String endpoint, String jsonStr, String method, boolean airGap, String protocolOverride) {
        if (!"GET".equals(method) && !"POST".equals(method)) return "{\"error\":\"METODO_NO_PERMITIDO\"}";
        if (endpoint == null || !endpoint.startsWith("/") || endpoint.length() > 256
            || endpoint.contains("..") || endpoint.matches(".*[\\r\\n\\s\\u0000].*")) {
            return "{\"error\":\"ENDPOINT_INVALIDO\"}";
        }

        try {
            cargarRatchetSeguro();

            String cleanJson = "vacio_absoluto";
            if (jsonStr != null && !jsonStr.isEmpty()) {
                StringBuilder sbAscii = new StringBuilder(jsonStr.length());
                for (int i = 0; i < jsonStr.length(); i++) {
                    char c = jsonStr.charAt(i);
                    if (c < 128) sbAscii.append(c);
                    else sbAscii.append(String.format("\\u%04x", (int) c));
                }
                cleanJson = sbAscii.toString();
            }
            byte[] rawData = cleanJson.getBytes(StandardCharsets.US_ASCII);

            byte[] braidHex = new byte[0];
            byte[] data;
            if (!"GET".equals(method) && rawData.length > 0 && !"vacio_absoluto".equals(cleanJson)) {
                byte[] braidRnd = new byte[8];
                new RiemannSecureRandom(this.tpmActivo).nextBytes(braidRnd);
                braidHex = new byte[16];
                hexEncodeCT(braidRnd, braidHex);
                Arrays.fill(braidRnd, (byte) 0);

                ByteBuffer bWrap = ByteBuffer.allocate(13 + 16 + 14 + rawData.length + 1);
                bWrap.put("{\"X-Braid\": \"".getBytes(StandardCharsets.US_ASCII));
                bWrap.put(braidHex);
                bWrap.put("\", \"payload\": ".getBytes(StandardCharsets.US_ASCII));
                bWrap.put(rawData);
                bWrap.put((byte) '}');
                data = bWrap.array();
            } else {
                data = rawData;
            }

            int payloadLen = data.length;
            byte[] keyTemp = apiKeySegment.toArray(ValueLayout.JAVA_BYTE);
            int keyCleanLen = apiKeyLen;
            for (int i = 0; i < apiKeyLen; i++) { if (keyTemp[i] == 0) { keyCleanLen = i; break; } }
            byte[] llaveOriginal = Arrays.copyOf(keyTemp, keyCleanLen);

            byte[] ratchetTemp = ratchetStateSegment.toArray(ValueLayout.JAVA_BYTE);
            byte[] ratchetHex = new byte[ratchetTemp.length * 2];
            hexEncodeCT(ratchetTemp, ratchetHex);

            boolean usarEstatica = "/v1/audit".equals(endpoint) || endpoint.startsWith("/v1/admin/")
                || endpoint.startsWith("/v1/bastion/") || endpoint.startsWith("/v1/almacen_frio/");
            String protoEf = (protocolOverride != null && !protocolOverride.trim().isEmpty())
                ? protocolOverride.trim().toUpperCase(Locale.ROOT)
                : this.protocolDefecto;
            if (usarEstatica) protoEf = "GAP32-V4";

            BigInteger estTxt = BigInteger.ZERO;
            BigInteger estKeyBase = BigInteger.ZERO;
            if (!"GAP32-V5".equals(protoEf)) {
                byte[] txtPadded = new byte[4096];
                System.arraycopy(data, 0, txtPadded, 0, Math.min(payloadLen, 4095));
                if (payloadLen > 4095) {
                    for (int i = 4095; i < payloadLen; i++) {
                        int posF = i % 4095;
                        int v = (txtPadded[posF] ^ data[i] ^ ((i >> 8) & 0x7F)) & 0x7F;
                        txtPadded[posF] = (byte) (v != 0 ? v : 0x01);
                    }
                }
                estTxt = P_HEX;
                for (int i = 0; i < 4096; i++) estTxt = estTxt.add(BigInteger.valueOf(txtPadded[i] & 0xFF)).modPow(TWO, MOD_HEX);

                byte[] keyRaw = usarEstatica ? llaveOriginal : ratchetTemp;
                byte[] keyPadded = new byte[256];
                System.arraycopy(keyRaw, 0, keyPadded, 0, Math.min(keyRaw.length, 256));
                estKeyBase = E_HEX;
                for (int i = 0; i < 256; i++) estKeyBase = estKeyBase.add(BigInteger.valueOf(keyPadded[i] & 0xFF)).modPow(TWO, MOD_HEX);
                Arrays.fill(txtPadded, (byte) 0);
                Arrays.fill(keyPadded, (byte) 0);
            }

            long deadlineMs = System.currentTimeMillis() + 60_000L;
            byte[] responseBytes;
            try (Socket rawSocket = new Socket(baseHost, basePort)) {
                rawSocket.setTcpNoDelay(true);
                rawSocket.setSoTimeout(60000);
                try (SSLSocket socket = (SSLSocket) sslSocketFactory.createSocket(rawSocket, baseHost, basePort, true)) {
                    socket.setEnabledProtocols(new String[]{"TLSv1.3"});
                    socket.setEnabledCipherSuites(new String[]{"TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"});
                    SSLParameters sslParams = socket.getSSLParameters();
                    sslParams.setEndpointIdentificationAlgorithm("HTTPS");
                    socket.setSSLParameters(sslParams);
                    socket.startHandshake();
                    if (!verificarPinCertTLS(socket)) {
                        return "{\"error\":\"PINNING_CERTIFICADO\",\"detalle\":\"Discrepancia MITM detectada.\"}";
                    }

                    long tsAbsoluto = System.currentTimeMillis() + this.deltaMsChronos;
                    long entropia = extraerEntropiaIgnicionStatic(this.tpmActivo);
                    byte[] nonceFinal = String.format("%d-%016x", tsAbsoluto, entropia).getBytes(StandardCharsets.US_ASCII);

                    byte[] hwRealBytes = extraerIdentificadorHardware(this.tpmActivo).getBytes(StandardCharsets.UTF_8);
                    boolean hwAlterado = !MessageDigest.isEqual(this.huellaHardwareBytes, hwRealBytes);

                    byte[] firmaBytes;
                    if ("GAP32-V5".equals(protoEf)) {
                        if (hwAlterado && ratchetTemp.length > 0) ratchetTemp[0] ^= (byte) 0xFF;
                        byte[] masaV5 = ("GET".equals(method) || payloadLen == 0) ? "vacio_absoluto".getBytes(StandardCharsets.US_ASCII) : data;
                        firmaBytes = forjarMacGap32V5Bytes(masaV5, ratchetTemp, nonceFinal);
                    } else {
                        BigInteger estKey = estKeyBase;
                        byte[] noncePadded = new byte[64];
                        System.arraycopy(nonceFinal, 0, noncePadded, 0, Math.min(nonceFinal.length, 64));
                        for (int i = 0; i < 64; i++) estKey = estKey.add(BigInteger.valueOf(noncePadded[i] & 0xFF)).modPow(TWO, MOD_HEX);
                        Arrays.fill(noncePadded, (byte) 0);
                        if (hwAlterado) estKey = estKey.add(P_HEX).mod(MOD_HEX);
                        BigInteger colapso = estTxt.add(estKey).modPow(TWO, MOD_HEX);
                        String hex = colapso.toString(16).toLowerCase(Locale.ROOT);
                        if (hex.length() > 256) hex = hex.substring(hex.length() - 256);
                        firmaBytes = ("0".repeat(Math.max(0, 256 - hex.length())) + hex).getBytes(StandardCharsets.US_ASCII);
                    }

                    ByteBuffer reqBuffer = ByteBuffer.allocate(8192);
                    reqBuffer.put((method + " " + endpoint + " HTTP/1.1\r\nHost: " + baseHost + "\r\n").getBytes(StandardCharsets.US_ASCII));
                    if (!"GET".equals(method)) {
                        reqBuffer.put(("Content-Type: application/json\r\nContent-Length: " + payloadLen + "\r\n").getBytes(StandardCharsets.US_ASCII));
                        if (braidHex.length > 0) {
                            reqBuffer.put("X-Braid: ".getBytes(StandardCharsets.US_ASCII)).put(braidHex).put("\r\n".getBytes(StandardCharsets.US_ASCII));
                        }
                    }
                    reqBuffer.put("X-Riemann-API-Key: ".getBytes(StandardCharsets.US_ASCII)).put(llaveOriginal).put("\r\n".getBytes(StandardCharsets.US_ASCII));
                    reqBuffer.put("X-Riemann-Ratchet-State: ".getBytes(StandardCharsets.US_ASCII)).put(ratchetHex).put("\r\n".getBytes(StandardCharsets.US_ASCII));
                    reqBuffer.put("X-GAP32-Signature: ".getBytes(StandardCharsets.US_ASCII)).put(firmaBytes).put("\r\n".getBytes(StandardCharsets.US_ASCII));
                    reqBuffer.put("X-Riemann-Nonce: ".getBytes(StandardCharsets.US_ASCII)).put(nonceFinal).put("\r\n".getBytes(StandardCharsets.US_ASCII));
                    reqBuffer.put("X-GAP32-Hardware: ".getBytes(StandardCharsets.US_ASCII)).put(huellaHardwareBytes).put("\r\n".getBytes(StandardCharsets.US_ASCII));
                    if ("GAP32-V5".equals(protoEf)) reqBuffer.put("X-Riemann-Protocol: GAP32-V5\r\n".getBytes(StandardCharsets.US_ASCII));
                    if (tpmActivo) reqBuffer.put("X-Riemann-TPM-Enclave: Verified\r\n".getBytes(StandardCharsets.US_ASCII));
                    if (airGap) reqBuffer.put("X-Riemann-Air-Gap: True\r\n".getBytes(StandardCharsets.US_ASCII));
                    reqBuffer.put("Connection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));

                    OutputStream os = socket.getOutputStream();
                    os.write(reqBuffer.array(), 0, reqBuffer.position());
                    if (!"GET".equals(method)) os.write(data, 0, payloadLen);
                    os.flush();

                    Arrays.fill(reqBuffer.array(), (byte) 0);
                    Arrays.fill(firmaBytes, (byte) 0);
                    Arrays.fill(nonceFinal, (byte) 0);

                    responseBytes = leerRespuestaDelimitada(socket, deadlineMs);
                }
            } finally {
                Arrays.fill(keyTemp, (byte) 0);
                Arrays.fill(llaveOriginal, (byte) 0);
                Arrays.fill(ratchetTemp, (byte) 0);
                Arrays.fill(ratchetHex, (byte) 0);
                Arrays.fill(data, (byte) 0);
                Arrays.fill(rawData, (byte) 0);
            }

            int sepIdx = -1;
            for (int i = 0; i < responseBytes.length - 3; i++) {
                if (responseBytes[i] == '\r' && responseBytes[i + 1] == '\n' && responseBytes[i + 2] == '\r' && responseBytes[i + 3] == '\n') {
                    sepIdx = i; break;
                }
            }
            if (sepIdx < 0) {
                Arrays.fill(responseBytes, (byte) 0);
                return "{\"error\":\"RESPUESTA_HTTP_INCOMPLETA\"}";
            }

            String hdrStr = new String(responseBytes, 0, sepIdx, StandardCharsets.US_ASCII);
            byte[] bodyBytes = Arrays.copyOfRange(responseBytes, sepIdx + 4, responseBytes.length);
            Arrays.fill(responseBytes, (byte) 0);

            String[] hdrLines = hdrStr.split("\r\n");
            int statusCode = 0;
            if (hdrLines.length > 0) {
                String[] sp = hdrLines[0].split(" ");
                if (sp.length >= 2) { try { statusCode = Integer.parseInt(sp[1].trim()); } catch (Exception ignored) {} }
            }

            Map<String, String> hdrMap = new HashMap<>();
            for (int i = 1; i < hdrLines.length; i++) {
                int idxC = hdrLines[i].indexOf(':');
                if (idxC > 0) hdrMap.put(hdrLines[i].substring(0, idxC).trim().toLowerCase(Locale.ROOT), hdrLines[i].substring(idxC + 1).trim());
            }

            String chrVal = hdrMap.get("x-riemann-chronos");
            if (chrVal != null && chrVal.matches("\\d+")) {
                long deltaCand = Long.parseLong(chrVal) - System.currentTimeMillis();
                if (Math.abs(deltaCand) < 86_400_000L) this.deltaMsChronos = deltaCand;
            }
            if (hdrMap.getOrDefault("transfer-encoding", "").toLowerCase(Locale.ROOT).contains("chunked")) {
                bodyBytes = desencapsularChunked(bodyBytes);
            }
            String body = new String(bodyBytes, StandardCharsets.UTF_8);

            if (statusCode != 200) {
                String detalle = !body.trim().isEmpty() ? body.trim() : "\"KILL_SWITCH_OPACO\"";
                return "{\"error\": \"RECHAZO_CAPA_CERO\", \"status\": " + statusCode + ", \"detalle\": " + detalle + "}";
            }

            if (!usarEstatica) {
                String sigSrv = hdrMap.getOrDefault("x-gap32-signature", "");
                String kreinSrv = hdrMap.getOrDefault("x-riemann-krein-metric", "");
                if (!esHexEstricto(sigSrv, 64, 256) || !"0.50000000".equals(kreinSrv)) {
                    return "{\"error\": \"DISONANCIA_ATESTACION_SERVIDOR\", \"detalle\": \"Falta sello de atestacion mutua L2.\"}";
                }
            }

            String rHex = hdrMap.get("x-riemann-ratchet");
            if (rHex != null && rHex.length() == 64) {
                byte[] rBytes = hexDecodeCT(rHex);
                if (rBytes.length == 32) {
                    byte[] cRatchet = ratchetStateSegment.toArray(ValueLayout.JAVA_BYTE);
                    for (int i = 0; i < apiKeyLen; i++) cRatchet[i] ^= rBytes[i % 32];
                    MemorySegment.copy(MemorySegment.ofArray(cRatchet), 0, ratchetStateSegment, 0, apiKeyLen);
                    guardarRatchetAtomico(cRatchet);
                    Arrays.fill(cRatchet, (byte) 0);
                    Arrays.fill(rBytes, (byte) 0);
                }
            }

            return body;
        } catch (Exception e) {
            return "{\"error\": \"FALLO_FISICO\", \"detalle\": \"" + jsonEscapeAscii(e.getMessage() != null ? e.getMessage() : "ERR") + "\"}";
        }
    }

    // --- 13 MOTORES SOBERANOS ---
    public String Riemann_Mat(String[] matriz, boolean airGap) {
        if (matriz == null || matriz.length == 0) throw new IllegalArgumentException("DISONANCIA IEEE-754: Vector vacio.");
        StringBuilder sb = new StringBuilder("{\"datos\":[");
        for (int i = 0; i < matriz.length; i++) {
            String s = matriz[i] != null ? matriz[i].trim() : "";
            if (s.isEmpty() || s.length() > 64) throw new IllegalArgumentException("DISONANCIA IEEE-754: Longitud invalida (" + s + ").");
            double v = Double.parseDouble(s);
            if (!Double.isFinite(v)) throw new IllegalArgumentException("DISONANCIA IEEE-754: Valor no finito (" + s + ") bloqueado.");
            if (i > 0) sb.append(",");
            sb.append("\"").append(jsonEscapeAscii(s)).append("\"");
        }
        sb.append("]}");
        return ejecutar("/v1/oraculo", sb.toString(), "POST", airGap);
    }
    public String Riemann_Cripto(String msg, boolean airGap) { return ejecutar("/v1/cripto", "{\"msg\":\"" + jsonEscapeAscii(msg) + "\"}", "POST", airGap); }
    public String Riemann_Vault(String b64, boolean airGap) { return ejecutar("/v1/vault", "{\"archivo_base64\":\"" + jsonEscapeAscii(b64) + "\"}", "POST", airGap); }
    public String Riemann_Blok(String[] tx, boolean airGap) {
        StringBuilder sb = new StringBuilder("{\"tx\":[");
        for (int i = 0; i < tx.length; i++) { if (i > 0) sb.append(","); sb.append("\"").append(jsonEscapeAscii(tx[i])).append("\""); }
        sb.append("]}");
        return ejecutar("/v1/por", sb.toString(), "POST", airGap);
    }
    public String Riemann_Vortice(String b64, boolean airGap) { return ejecutar("/v1/vortice", "{\"archivo_base64\":\"" + jsonEscapeAscii(b64) + "\"}", "POST", airGap); }
    public String Riemann_Firm(String b64, boolean airGap) { return ejecutar("/v1/firm", "{\"documento_base64\":\"" + jsonEscapeAscii(b64) + "\"}", "POST", airGap); }
    public String Riemann_Fin(boolean airGap) { return ejecutar("/v1/rng", "vacio_absoluto", "GET", airGap); }
    public String Riemann_Signature(String semilla, boolean airGap) { return ejecutar("/v1/diofantica", "{\"semilla\":\"" + jsonEscapeAscii(semilla) + "\"}", "POST", airGap); }
    public String Riemann_Spectra(String trama, boolean airGap) { return ejecutar("/v1/spectra", "{\"trama\":\"" + jsonEscapeAscii(trama) + "\"}", "POST", airGap); }
    public String Riemann_Chronos(String nodo, boolean airGap) { return ejecutar("/v1/chronos", "{\"nodo\":\"" + jsonEscapeAscii(nodo) + "\"}", "POST", airGap); }
    public String Riemann_ZK(String cipher, boolean airGap) { return ejecutar("/v1/zk_audit", "{\"cipher\":\"" + jsonEscapeAscii(cipher) + "\"}", "POST", airGap); }
    public String Riemann_Nexus(String telemetriaBio, boolean airGap) { return ejecutar("/v1/nexus", "{\"telemetria_bio\":\"" + jsonEscapeAscii(telemetriaBio) + "\"}", "POST", airGap); }
    public String Riemann_Supra(boolean airGap) { return ejecutar("/v1/supra", "vacio_absoluto", "POST", airGap); }
    public String Auditoria() { return ejecutar("/v1/audit", "vacio_absoluto", "GET", false); }

    // --- PRIMITIVAS POST-CUÁNTICAS Y AEAD V5.9 ---
    public String PQ_Keygen(String modo, int altura) {
        String m = (modo == null || modo.isEmpty()) ? "xmss" : modo;
        return ejecutar("/v1/pq/keygen", "{\"altura\":" + altura + ",\"modo\":\"" + jsonEscapeAscii(m) + "\"}", "POST", false);
    }
    public String PQ_Sign(String mensaje, String privateKey, String publicKey, String modo, Integer leafIndex) {
        String m = (modo == null || modo.isEmpty()) ? "xmss" : modo;
        String leaf = (leafIndex == null) ? "\"auto\"" : leafIndex.toString();
        return ejecutar("/v1/pq/sign",
            "{\"leaf_index\":" + leaf + ",\"mensaje\":\"" + jsonEscapeAscii(mensaje) + "\",\"modo\":\"" + jsonEscapeAscii(m)
            + "\",\"private_key\":\"" + jsonEscapeAscii(privateKey) + "\",\"public_key\":\"" + jsonEscapeAscii(publicKey) + "\"}",
            "POST", false);
    }
    public String PQ_Verify(String mensaje, String firma, String publicKey, String modo) {
        String m = (modo == null || modo.isEmpty()) ? "xmss" : modo;
        return ejecutar("/v1/pq/verify",
            "{\"firma\":\"" + jsonEscapeAscii(firma) + "\",\"mensaje\":\"" + jsonEscapeAscii(mensaje)
            + "\",\"modo\":\"" + jsonEscapeAscii(m) + "\",\"public_key\":\"" + jsonEscapeAscii(publicKey) + "\"}",
            "POST", false);
    }
    public String Blok_Cifrar(String datos, String hashAnterior) {
        String ha = (hashAnterior == null || hashAnterior.isEmpty()) ? "GENESIS" : hashAnterior;
        return ejecutar("/v1/blok/cifrar", "{\"datos\":\"" + jsonEscapeAscii(datos) + "\",\"hash_anterior\":\"" + jsonEscapeAscii(ha) + "\"}", "POST", false);
    }
    public String Blok_Descifrar_AEAD(String cifradoHex, String selloBloque, String hashAnterior) {
        String ha = (hashAnterior == null || hashAnterior.isEmpty()) ? "GENESIS" : hashAnterior;
        return ejecutar("/v1/blok/descifrar_aead",
            "{\"cifrado_hex\":\"" + jsonEscapeAscii(cifradoHex) + "\",\"hash_anterior\":\"" + jsonEscapeAscii(ha)
            + "\",\"sello_bloque\":\"" + jsonEscapeAscii(selloBloque) + "\"}",
            "POST", false);
    }

    @Override
    public void close() {
        if (this.apiKeySegment != null) {
            this.apiKeySegment.fill((byte) 0);
            this.ratchetStateSegment.fill((byte) 0);
            this.arena.close();
            this.apiKeySegment = null;
            this.ratchetStateSegment = null;
            try {
                Path p = Paths.get(this.archivoEstado);
                if (Files.exists(p, LinkOption.NOFOLLOW_LINKS) && Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(p)) {
                    int sz = (int) Math.max(Files.size(p), apiKeyLen + 64L);
                    try (FileChannel ch = FileChannel.open(p, StandardOpenOption.WRITE)) {
                        ch.write(ByteBuffer.wrap(new byte[sz]));
                        ch.force(true);
                    }
                    Files.deleteIfExists(p);
                }
            } catch (Exception ignored) {}
        }
    }
}

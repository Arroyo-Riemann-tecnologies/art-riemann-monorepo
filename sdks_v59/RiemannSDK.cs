using System;
using System.IO;
using System.Text;
using System.Numerics;
using System.Buffers.Binary;
using System.Net.Sockets;
using System.Net.Security;
using System.Threading;
using System.Threading.Tasks;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Diagnostics;
using System.Collections.Generic;
using System.Globalization;

// ==============================================================================
//  ARROYO RIEMANN TECHNOLOGIES SpA — SDK B2B C# / .NET 8+ (V5.9 FINAL)
//  Protocolos: GAP32-V5 (Sponge-1024 Keyed-First 64-Block O(1)) + GAP32-V4
//  Incluye: 13 Motores + XMSS/WOTS-D1024 + Blok AEAD + Sobres ART-AEAD-V59
//  Blindaje: Ratchet AEAD (R58A) + NativeMemory/mlock/VirtualLock + Multi-Pin TLS
// ==============================================================================

public class RiemannSDK : IDisposable {
    private const ulong GOLDEN_HEX = 0x9e3779b97f4a7c15UL;
    private const ulong PRIME_DISP_1 = 0xbf58476d1ce4e5b9UL;
    private const ulong PRIME_DISP_2 = 0x94d049bb133111ebUL;
    private const int MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

    private static readonly ulong[] SPONGE_IV_16 = {
        0x9e3779b97f4a7c15UL, 0xb7e151628aed2a6bUL, 0x243f6a8885a308d3UL, 0x6a09e667f3bcc908UL,
        0xbb67ae8584caa73bUL, 0x3c6ef372fe94f82bUL, 0x93c467e37db0c7a4UL, 0xb17217f7d1cf79acUL,
        0xa54ff53a5f1d36f1UL, 0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL, 0x1f83d9abfb41bd6bUL,
        0x5be0cd19137e2179UL, 0xcbbb9d5dc1059ed8UL, 0x629a292a367cd507UL, 0x9159015a3070dd17UL
    };

    private static readonly object _postLock = new();
    private static bool _postOk = false;
    private static double _postSacPct = 0.0;

    private readonly SemaphoreSlim _lock = new SemaphoreSlim(1, 1);
    private unsafe byte* apiKeyPtr;
    private unsafe byte* ratchetStatePtr;
    private int apiKeyLen;
    private string baseHost;
    private int basePort;
    private byte[] huellaHardwareBytes;
    private bool tpmActivo;
    private long deltaMsChronos = 0;
    private string archivoEstado;
    private string protocolDefecto;
    private string[] certPinsHex;
    private bool strictShm;
    public bool RatchetTamperDetectado { get; private set; } = false;

    private readonly BigInteger P_HEX = BigInteger.Parse("0F618033988749894848204586834365638117720309179805762862135448622705260462818902449707207204189391137484754088075386891752126633862223536931793180060766726354433389086", NumberStyles.HexNumber);
    private readonly BigInteger E_HEX = BigInteger.Parse("0F718281828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132328", NumberStyles.HexNumber);
    private readonly BigInteger MOD_HEX = BigInteger.Parse("0F" + new string('0', 254) + "1", NumberStyles.HexNumber);

    [DllImport("kernel32.dll", SetLastError = true)] static extern bool VirtualLock(IntPtr lpAddress, UIntPtr dwSize);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool VirtualUnlock(IntPtr lpAddress, UIntPtr dwSize);
    [DllImport("libc", SetLastError = true)] static extern int mlock(IntPtr addr, UIntPtr len);
    [DllImport("libc", SetLastError = true)] static extern int munlock(IntPtr addr, UIntPtr len);

    // ==========================================================================
    // PRIMITIVAS CT + ESPONJA DIOFÁNTICA-ARX 1024-BIT (BIT-IDÉNTICA A V5.1/V5.9)
    // ==========================================================================
    private static void HexEncodeCT(ReadOnlySpan<byte> data, Span<byte> hexOut) {
        for (int i = 0; i < data.Length; i++) {
            int hi = (data[i] >> 4) & 0x0F;
            int lo = data[i] & 0x0F;
            hexOut[i * 2]     = (byte)((48 + hi) + (((9 - hi) >> 31) & 1) * 39);
            hexOut[i * 2 + 1] = (byte)((48 + lo) + (((9 - lo) >> 31) & 1) * 39);
        }
    }

    private static (byte val, byte ok) HexNibbleCT(byte c) {
        int ci = c;
        int isD = ((((ci - '0') >> 31) & 1) ^ 1) & (((('9' - ci) >> 31) & 1) ^ 1);
        int isL = ((((ci - 'a') >> 31) & 1) ^ 1) & (((('f' - ci) >> 31) & 1) ^ 1);
        int isU = ((((ci - 'A') >> 31) & 1) ^ 1) & (((('F' - ci) >> 31) & 1) ^ 1);
        byte val = (byte)(isD * (ci - '0') + isL * (ci - 'a' + 10) + isU * (ci - 'A' + 10));
        byte ok = (byte)(isD | isL | isU);
        return (val, ok);
    }

    private static byte[]? HexDecodeCT(string s) {
        if (string.IsNullOrEmpty(s) || (s.Length & 1) != 0) return null;
        byte[] outBytes = new byte[s.Length / 2];
        byte allOk = 1;
        for (int i = 0; i < s.Length; i += 2) {
            if (s[i] > 127 || s[i + 1] > 127) { allOk = 0; break; }
            var (hi, ok1) = HexNibbleCT((byte)s[i]);
            var (lo, ok2) = HexNibbleCT((byte)s[i + 1]);
            allOk &= (byte)(ok1 & ok2);
            outBytes[i / 2] = (byte)((hi << 4) | lo);
        }
        if (allOk == 0) { CryptographicOperations.ZeroMemory(outBytes); return null; }
        return outBytes;
    }

    private static bool EsHexEstricto(string? s, int minLen, int maxLen) {
        if (string.IsNullOrEmpty(s) || s.Length < minLen || s.Length > maxLen) return false;
        byte allOk = 1;
        for (int i = 0; i < s.Length; i++) {
            if (s[i] > 127) return false;
            var (_, ok) = HexNibbleCT((byte)s[i]);
            allOk &= ok;
        }
        return allOk == 1;
    }

    private static void Mix4Biyectivo(ref ulong a, ref ulong b, ref ulong c, ref ulong d, ulong rc) {
        a += b ^ rc;
        d = BitOperations.RotateLeft(d ^ a, 32);
        c += d;
        b = BitOperations.RotateLeft(b ^ c, 24);
        a = (a + b) * PRIME_DISP_1;
        a ^= a >> 31;
        d = BitOperations.RotateLeft(d ^ a, 16);
        c = (c + d) * PRIME_DISP_2;
        c ^= c >> 29;
        b = BitOperations.RotateLeft(b ^ c, 7);
    }

    private static void Sponge1024Permute(ulong[] s, ulong domainRc) {
        for (ulong r = 0; r < 24; r++) {
            ulong rc0 = domainRc ^ (GOLDEN_HEX * (r * 4 + 1));
            ulong rc1 = domainRc ^ (GOLDEN_HEX * (r * 4 + 2));
            ulong rc2 = domainRc ^ (GOLDEN_HEX * (r * 4 + 3));
            ulong rc3 = domainRc ^ (GOLDEN_HEX * (r * 4 + 4));

            Mix4Biyectivo(ref s[0], ref s[4], ref s[8],  ref s[12], rc0);
            Mix4Biyectivo(ref s[1], ref s[5], ref s[9],  ref s[13], rc1);
            Mix4Biyectivo(ref s[2], ref s[6], ref s[10], ref s[14], rc2);
            Mix4Biyectivo(ref s[3], ref s[7], ref s[11], ref s[15], rc3);

            Mix4Biyectivo(ref s[0], ref s[5], ref s[10], ref s[15], BitOperations.RotateLeft(rc0, 19));
            Mix4Biyectivo(ref s[1], ref s[6], ref s[11], ref s[12], BitOperations.RotateLeft(rc1, 29));
            Mix4Biyectivo(ref s[2], ref s[7], ref s[8],  ref s[13], BitOperations.RotateLeft(rc2, 37));
            Mix4Biyectivo(ref s[3], ref s[4], ref s[9],  ref s[14], BitOperations.RotateLeft(rc3, 47));

            ulong r0 = s[0], r1 = s[1], r2 = s[2], r3 = s[3];
            s[0] = s[4];  s[1] = s[5];  s[2] = s[6];  s[3] = s[7];
            s[4] = s[8];  s[5] = s[9];  s[6] = s[10]; s[7] = s[11];
            s[8] = s[12]; s[9] = s[13]; s[10] = s[14]; s[11] = s[15];
            s[12] = r0;   s[13] = r1;   s[14] = r2;   s[15] = r3;
        }
    }

    private static byte[] Sponge1024Digest(ulong domainSep, byte[][] campos, int outBytes = 32, ulong minBlocksCt = 1) {
        ulong[] s = new ulong[16];
        Array.Copy(SPONGE_IV_16, s, 16);
        s[12] ^= domainSep;
        s[15] ^= BitOperations.RotateLeft(domainSep, 31) ^ GOLDEN_HEX;

        int totalBytes = 0;
        for (int i = 0; i < campos.Length; i++) totalBytes += 8 + campos[i].Length;
        byte[] stream = new byte[totalBytes];
        byte[] tail = new byte[64];
        byte[] blk = new byte[64];

        try {
            int pos = 0;
            for (int i = 0; i < campos.Length; i++) {
                BinaryPrimitives.WriteUInt64LittleEndian(stream.AsSpan(pos, 8), (ulong)campos[i].Length);
                pos += 8;
                if (campos[i].Length > 0) {
                    Buffer.BlockCopy(campos[i], 0, stream, pos, campos[i].Length);
                    pos += campos[i].Length;
                }
            }

            ulong blocksAbsorbed = 0;
            int off = 0;
            while (off + 64 <= totalBytes) {
                for (int i = 0; i < 8; i++) s[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(stream.AsSpan(off + i * 8, 8));
                Sponge1024Permute(s, domainSep ^ blocksAbsorbed);
                blocksAbsorbed++;
                off += 64;
            }

            int rem = totalBytes - off;
            if (rem > 0) Buffer.BlockCopy(stream, off, tail, 0, rem);
            tail[rem] = 0x80;
            tail[63] ^= 0x01;
            s[13] ^= (ulong)totalBytes * GOLDEN_HEX;
            for (int i = 0; i < 8; i++) s[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(tail.AsSpan(i * 8, 8));
            Sponge1024Permute(s, domainSep ^ blocksAbsorbed);
            blocksAbsorbed++;

            if (blocksAbsorbed < minBlocksCt) {
                ulong[] dummy = new ulong[16];
                Array.Copy(SPONGE_IV_16, dummy, 16);
                for (ulong b = blocksAbsorbed; b < minBlocksCt; b++) Sponge1024Permute(dummy, domainSep ^ b);
                Array.Clear(dummy);
            }

            byte[] outBuf = new byte[outBytes];
            int written = 0;
            ulong sqCtr = 0;
            while (written < outBytes) {
                for (int i = 0; i < 8; i++) {
                    BinaryPrimitives.WriteUInt64LittleEndian(blk.AsSpan(i * 8, 8), s[i] ^ BitOperations.RotateLeft(s[i + 8], 29));
                }
                int need = Math.Min(64, outBytes - written);
                Buffer.BlockCopy(blk, 0, outBuf, written, need);
                written += need;
                if (written < outBytes) {
                    sqCtr++;
                    Sponge1024Permute(s, domainSep ^ 0x53515545455A4500UL ^ sqCtr);
                }
            }
            return outBuf;
        } finally {
            CryptographicOperations.ZeroMemory(stream);
            CryptographicOperations.ZeroMemory(tail);
            CryptographicOperations.ZeroMemory(blk);
            Array.Clear(s);
        }
    }

    private static byte[] ForjarMacGap32V5Bytes(byte[] txt, byte[] key, byte[] nonce) {
        byte[] tag = Sponge1024Digest(0x47415033325F5635UL, new[] { key, nonce, txt }, 128, 64);
        byte[] hexOut = new byte[256];
        HexEncodeCT(tag, hexOut);
        CryptographicOperations.ZeroMemory(tag);
        return hexOut;
    }

    public static string ForjarMacGap32V5Hex(byte[] txt, byte[] key, byte[] nonce) {
        byte[] h = ForjarMacGap32V5Bytes(txt, key, nonce);
        string s = Encoding.ASCII.GetString(h);
        CryptographicOperations.ZeroMemory(h);
        return s;
    }

    private static ulong ExtraerEntropiaIgnicion() {
        ulong ent = GOLDEN_HEX;
        for (int i = 0; i < 512; i++) {
            long t1 = Stopwatch.GetTimestamp();
            long t2 = Stopwatch.GetTimestamp();
            ent = BitOperations.RotateLeft(ent, 7) ^ (ulong)(t2 - t1);
        }
        byte[] rnd = new byte[8];
        RandomNumberGenerator.Fill(rnd);
        ent ^= BinaryPrimitives.ReadUInt64BigEndian(rnd);
        CryptographicOperations.ZeroMemory(rnd);
        ent = (ent ^ (ent >> 30)) * PRIME_DISP_1;
        ent = (ent ^ (ent >> 27)) * PRIME_DISP_2;
        return ent ^ (ent >> 31);
    }

    private static byte[] SellarAeadSponge1024(byte[] plano, byte[] clave, byte[] ctx) {
        byte[] rnd32 = new byte[32];
        RandomNumberGenerator.Fill(rnd32);
        byte[] meta = new byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(meta.AsSpan(0, 8), (ulong)Stopwatch.GetTimestamp());
        BinaryPrimitives.WriteUInt64LittleEndian(meta.AsSpan(8, 8), ExtraerEntropiaIgnicion());

        byte[] nonce16 = Sponge1024Digest(0x4E4F4E43455F5635UL, new[] { rnd32, meta, ctx }, 16, 1);
        CryptographicOperations.ZeroMemory(rnd32);
        CryptographicOperations.ZeroMemory(meta);

        byte[] ks = Sponge1024Digest(0x5241545F454E4335UL, new[] { clave, ctx, nonce16 }, plano.Length, 2);
        byte[] ct = new byte[plano.Length];
        for (int i = 0; i < plano.Length; i++) ct[i] = (byte)(plano[i] ^ ks[i]);
        byte[] mac32 = Sponge1024Digest(0x5241545F4D414335UL, new[] { clave, ctx, nonce16, ct }, 32, 2);
        CryptographicOperations.ZeroMemory(ks);

        byte[] outPkt = new byte[4 + 16 + 32 + ct.Length];
        outPkt[0] = (byte)'R'; outPkt[1] = (byte)'5'; outPkt[2] = (byte)'8'; outPkt[3] = (byte)'A';
        Buffer.BlockCopy(nonce16, 0, outPkt, 4, 16);
        Buffer.BlockCopy(mac32, 0, outPkt, 20, 32);
        Buffer.BlockCopy(ct, 0, outPkt, 52, ct.Length);
        CryptographicOperations.ZeroMemory(ct);
        return outPkt;
    }

    private static byte[]? AbrirAeadSponge1024(byte[] pkt, byte[] clave, byte[] ctx) {
        if (pkt == null || pkt.Length < 52 || pkt[0] != 'R' || pkt[1] != '5' || pkt[2] != '8' || pkt[3] != 'A') return null;
        byte[] nonce16 = pkt[4..20];
        byte[] mac32 = pkt[20..52];
        byte[] ct = pkt[52..];
        byte[] macCalc = Sponge1024Digest(0x5241545F4D414335UL, new[] { clave, ctx, nonce16, ct }, 32, 2);
        bool ok = CryptographicOperations.FixedTimeEquals(macCalc, mac32);
        CryptographicOperations.ZeroMemory(macCalc);
        if (!ok) return null;

        byte[] ks = Sponge1024Digest(0x5241545F454E4335UL, new[] { clave, ctx, nonce16 }, ct.Length, 2);
        byte[] plano = new byte[ct.Length];
        for (int i = 0; i < ct.Length; i++) plano[i] = (byte)(ct[i] ^ ks[i]);
        CryptographicOperations.ZeroMemory(ks);
        return plano;
    }

    public static byte[] AbrirSobreCredencialAEAD(string sobreTexto, string codigoApertura, string corporacion) {
        string limpio = (sobreTexto ?? "").Trim();
        int idx = limpio.IndexOf(':');
        if (idx >= 0) limpio = limpio[(idx + 1)..].Trim();
        byte[]? pkt = HexDecodeCT(limpio);
        if (pkt == null) throw new CryptographicException("DISONANCIA AEAD: sobre hexadecimal invalido.");
        byte[] pinBytes = Encoding.ASCII.GetBytes((codigoApertura ?? "").Trim());
        try {
            byte[]? plano = AbrirAeadSponge1024(pkt, pinBytes, Encoding.UTF8.GetBytes((corporacion ?? "").Trim()));
            if (plano == null) throw new CryptographicException("DISONANCIA AEAD: codigo de apertura, corporacion o sobre invalido.");
            return plano;
        } finally {
            CryptographicOperations.ZeroMemory(pinBytes);
        }
    }

    private static void PostCriptoDotNet() {
        lock (_postLock) {
            if (_postOk) return;
            byte[] m1 = new byte[4200];
            for (int i = 0; i < 4200; i++) m1[i] = (byte)((i * 37 + 11) & 0xFF);
            byte[] m2 = (byte[])m1.Clone();
            m2[0] ^= 0x5A; m2[4095] ^= 0x5A;

            byte[] t1 = Sponge1024Digest(0x47415033325F5635UL, new[] { Encoding.ASCII.GetBytes("K_POST"), Encoding.ASCII.GetBytes("N_POST"), m1 }, 32, 1);
            byte[] t2 = Sponge1024Digest(0x47415033325F5635UL, new[] { Encoding.ASCII.GetBytes("K_POST"), Encoding.ASCII.GetBytes("N_POST"), m2 }, 32, 1);
            int diff = 0;
            for (int i = 0; i < 32; i++) diff += BitOperations.PopCount((uint)(t1[i] ^ t2[i]));
            double sac = Math.Round((diff * 100.0) / 256.0, 2);

            byte[] kT = Encoding.ASCII.GetBytes("CLAVE_POST_B2B_V59");
            byte[] pT = Encoding.ASCII.GetBytes("ESTADO_RATCHET_0123456789ABCDEF");
            byte[] ctxB = Encoding.ASCII.GetBytes("CTX_B2B");
            byte[] pkt = SellarAeadSponge1024(pT, kT, ctxB);
            byte[]? decOk = AbrirAeadSponge1024(pkt, kT, ctxB);
            pkt[^1] ^= 0x01;
            byte[]? decBad = AbrirAeadSponge1024(pkt, kT, ctxB);
            bool aeadOk = decOk != null && CryptographicOperations.FixedTimeEquals(decOk, pT) && decBad == null;
            CryptographicOperations.ZeroMemory(kT);
            CryptographicOperations.ZeroMemory(pT);
            if (decOk != null) CryptographicOperations.ZeroMemory(decOk);

            if (CryptographicOperations.FixedTimeEquals(t1, t2) || sac < 34.0 || sac > 66.0 || !aeadOk) {
                throw new InvalidOperationException($"FALLO_POST_SDK_CS_V59: SAC={sac}% AEAD={aeadOk}");
            }
            _postSacPct = sac;
            _postOk = true;
        }
    }

    public unsafe RiemannSDK(byte[] keyBytes, string host = "https://artriemann.com",
                             string protocol = "GAP32-V5", string certPinHex = "", bool strictShmIn = false) {
        PostCriptoDotNet();

        if (keyBytes == null || keyBytes.Length == 0) throw new ArgumentException("VIOLACION ESTRUCTURAL: Credencial vacia.");
        if (string.IsNullOrWhiteSpace(host) || !host.StartsWith("https://") || host.IndexOfAny(new[] { '\r', '\n', ' ', '\0' }) >= 0) {
            throw new ArgumentException("DOCTRINA ZERO-TRUST: Solo esquema HTTPS limpio permitido.");
        }
        if (!Uri.TryCreate(host.Trim(), UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps || string.IsNullOrEmpty(uri.Host) || !string.IsNullOrEmpty(uri.UserInfo)) {
            throw new ArgumentException("DOCTRINA ZERO-TRUST: URL de Gateway invalida.");
        }

        baseHost = uri.Host;
        basePort = uri.IsDefaultPort ? 443 : uri.Port;
        string pUp = (protocol ?? "GAP32-V5").Trim().ToUpperInvariant();
        protocolDefecto = pUp == "GAP32-V4" ? "GAP32-V4" : "GAP32-V5";
        certPinsHex = (certPinHex ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < certPinsHex.Length; i++) certPinsHex[i] = certPinsHex[i].ToLowerInvariant();
        strictShm = strictShmIn;

        apiKeyLen = keyBytes.Length;
        apiKeyPtr = (byte*)NativeMemory.AlignedAlloc((nuint)apiKeyLen, 64);
        ratchetStatePtr = (byte*)NativeMemory.AlignedAlloc((nuint)apiKeyLen, 64);

        new ReadOnlySpan<byte>(keyBytes).CopyTo(new Span<byte>(apiKeyPtr, apiKeyLen));
        new ReadOnlySpan<byte>(keyBytes).CopyTo(new Span<byte>(ratchetStatePtr, apiKeyLen));

        BigInteger accTag = P_HEX;
        int limTag = Math.Min(keyBytes.Length, 64);
        for (int i = 0; i < limTag; i++) accTag = BigInteger.ModPow(accTag + (keyBytes[i] & 0xFF), 2, MOD_HEX);
        string fullHex = Convert.ToHexString(accTag.ToByteArray(isUnsigned: true, isBigEndian: true)).PadLeft(64, '0').ToLowerInvariant();
        string keyTag = fullHex.Substring(fullHex.Length - 16);

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) {
            archivoEstado = $"/dev/shm/art_cliente_{keyTag}.ram";
        } else {
            string localDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ART_SpA_State");
            Directory.CreateDirectory(localDir);
            archivoEstado = Path.Combine(localDir, $"art_cliente_{keyTag}.ram");
        }

        CryptographicOperations.ZeroMemory(keyBytes);

        try {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
                VirtualLock((IntPtr)apiKeyPtr, (UIntPtr)apiKeyLen);
                VirtualLock((IntPtr)ratchetStatePtr, (UIntPtr)apiKeyLen);
            } else {
                mlock((IntPtr)apiKeyPtr, (UIntPtr)apiKeyLen);
                mlock((IntPtr)ratchetStatePtr, (UIntPtr)apiKeyLen);
            }
        } catch { }

        tpmActivo = VerificarEnclaveTPM();
        huellaHardwareBytes = Encoding.UTF8.GetBytes(ExtraerIdentificadorHardware(tpmActivo));
        CargarRatchetSeguro();
    }

    private byte[] CopiarApiKeyCompleta() {
        byte[] copy = new byte[apiKeyLen];
        unsafe { new ReadOnlySpan<byte>(apiKeyPtr, apiKeyLen).CopyTo(copy); }
        return copy;
    }

    private byte[] CopiarApiKeyLimpia() {
        unsafe {
            int keyCleanLen = apiKeyLen;
            for (int i = 0; i < apiKeyLen; i++) { if (apiKeyPtr[i] == 0) { keyCleanLen = i; break; } }
            byte[] clean = new byte[keyCleanLen];
            new ReadOnlySpan<byte>(apiKeyPtr, keyCleanLen).CopyTo(clean);
            return clean;
        }
    }

    private byte[] CopiarRatchetActual() {
        byte[] copy = new byte[apiKeyLen];
        unsafe { new ReadOnlySpan<byte>(ratchetStatePtr, apiKeyLen).CopyTo(copy); }
        return copy;
    }

    private void EscribirRatchetEnNative(byte[] src) {
        unsafe { new ReadOnlySpan<byte>(src, 0, apiKeyLen).CopyTo(new Span<byte>(ratchetStatePtr, apiKeyLen)); }
    }

    private void CargarRatchetSeguro() {
        byte[] apiCopy = CopiarApiKeyCompleta();
        try {
            EscribirRatchetEnNative(apiCopy);
            if (!File.Exists(archivoEstado)) return;
            var fi = new FileInfo(archivoEstado);
            if (fi.LinkTarget != null || (fi.Attributes & FileAttributes.ReparsePoint) != 0) {
                RatchetTamperDetectado = true;
                if (strictShm) throw new UnauthorizedAccessException("KILL_SWITCH_RATCHET_SHM_SYMLINK");
                return;
            }
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) {
                var mode = File.GetUnixFileMode(archivoEstado);
                if ((mode & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                             UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0) {
                    RatchetTamperDetectado = true;
                    if (strictShm) throw new UnauthorizedAccessException("KILL_SWITCH_RATCHET_SHM_PERMISOS");
                    return;
                }
            }
            byte[] raw = File.ReadAllBytes(archivoEstado);
            try {
                if (raw.Length >= 52 && raw[0] == 'R' && raw[1] == '5' && raw[2] == '8' && raw[3] == 'A') {
                    byte[]? plano = AbrirAeadSponge1024(raw, apiCopy, huellaHardwareBytes);
                    if (plano != null && plano.Length == apiKeyLen) {
                        EscribirRatchetEnNative(plano);
                        CryptographicOperations.ZeroMemory(plano);
                        return;
                    }
                    if (plano != null) CryptographicOperations.ZeroMemory(plano);
                    RatchetTamperDetectado = true;
                    if (strictShm) throw new CryptographicException("KILL_SWITCH_RATCHET_SHM_MAC");
                    return;
                }
                if (raw.Length == apiKeyLen) EscribirRatchetEnNative(raw);
            } finally {
                CryptographicOperations.ZeroMemory(raw);
            }
        } finally {
            CryptographicOperations.ZeroMemory(apiCopy);
        }
    }

    private void GuardarRatchetAtomico(byte[] dataToSave) {
        byte[] apiCopy = CopiarApiKeyCompleta();
        byte[] paquete = SellarAeadSponge1024(dataToSave, apiCopy, huellaHardwareBytes);
        string tmpPath = $"{archivoEstado}.{Environment.ProcessId}.tmp";
        try {
            using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None)) {
                fs.Write(paquete, 0, paquete.Length);
                fs.Flush(true);
            }
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) {
                File.SetUnixFileMode(tmpPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            File.Move(tmpPath, archivoEstado, true);
        } catch {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
        } finally {
            CryptographicOperations.ZeroMemory(apiCopy);
            CryptographicOperations.ZeroMemory(paquete);
        }
    }

    private bool ValidarCertificadoTLS(object sender, X509Certificate? cert, X509Chain? chain, SslPolicyErrors errors) {
        if (errors != SslPolicyErrors.None) return false;
        if (certPinsHex.Length == 0) return true;
        if (cert == null) return false;
        byte[] der = cert.GetRawCertData();
        byte[] dig = Sponge1024Digest(0x434552545F50494EUL, new[] { der }, 32, 1);
        byte[] pinHex = new byte[64];
        HexEncodeCT(dig, pinHex);
        foreach (string p in certPinsHex) {
            byte[] pb = Encoding.ASCII.GetBytes(p);
            if (pb.Length == 64 && CryptographicOperations.FixedTimeEquals(pinHex, pb)) return true;
        }
        return false;
    }

    public string PostDiagnosticoLocal() {
        return JsonSerializer.Serialize(new {
            sdk = "csharp",
            version = "V5.9-SPONGE1024-AEAD-SHM",
            protocolo_defecto = protocolDefecto,
            post_ok = _postOk,
            sac_256_pct = _postSacPct,
            aead_ram_sellado = true,
            ratchet_tamper_detectado = RatchetTamperDetectado,
            huella_hardware = Encoding.UTF8.GetString(huellaHardwareBytes),
            chronos_delta_ms = deltaMsChronos
        });
    }

    private bool VerificarEnclaveTPM() {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) return File.Exists("/dev/tpmrm0") || File.Exists("/dev/tpm0");
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return File.Exists(Path.Combine(Environment.SystemDirectory, "tbs.dll"));
        return false;
    }

    private string DerivarSustrato10Hex() {
        string seed = "";
        foreach (string p in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" }) {
            try { if (File.Exists(p)) { seed = File.ReadAllText(p).Trim(); if (!string.IsNullOrEmpty(seed)) break; } } catch { }
        }
        seed += "|" + Environment.MachineName + "|" + RuntimeInformation.OSArchitecture;
        byte[] raw = Encoding.UTF8.GetBytes(seed);
        BigInteger acc = P_HEX ^ E_HEX;
        for (int i = 0; i < Math.Min(raw.Length, 128); i++) acc = BigInteger.ModPow(acc + (raw[i] & 0xFF), 2, MOD_HEX);
        string h = Convert.ToHexString(acc.ToByteArray(isUnsigned: true, isBigEndian: true)).PadLeft(64, '0').ToLowerInvariant();
        string h10 = h.Substring(h.Length - 10);
        return h10 == "0000000000" ? "1618033988" : h10;
    }

    private string ExtraerIdentificadorHardware(bool tpmPresente) {
        string macHex = "", pcrHash = "";
        if (tpmPresente && RuntimeInformation.IsOSPlatform(OSPlatform.Linux) && File.Exists("/sys/class/tpm/tpm0/pcr-sha256/0")) {
            try { string pcrData = File.ReadAllText("/sys/class/tpm/tpm0/pcr-sha256/0").Trim(); if (pcrData.Length >= 8) pcrHash = "-" + pcrData.Substring(0, 8); } catch { }
        }
        try {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces()) {
                if (nic.OperationalStatus == OperationalStatus.Up && nic.NetworkInterfaceType != NetworkInterfaceType.Loopback) {
                    string mac = nic.GetPhysicalAddress().ToString().ToLowerInvariant();
                    if (mac.Length >= 10 && mac.Substring(0, 10) != "0000000000") { macHex = mac.Substring(0, 10); break; }
                }
            }
        } catch { }
        if (string.IsNullOrEmpty(macHex)) macHex = DerivarSustrato10Hex();
        string arch = RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant();
        return "0x" + macHex + (tpmPresente ? $"-TPM2{pcrHash}" : $"-{arch}");
    }

    public async Task CalibrarRelojChronos() {
        try {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            using TcpClient client = new TcpClient();
            client.NoDelay = true;
            await client.ConnectAsync(baseHost, basePort, cts.Token);

            using SslStream sslStream = new SslStream(client.GetStream(), false, ValidarCertificadoTLS);
            await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                TargetHost = baseHost,
                EnabledSslProtocols = SslProtocols.Tls13
            }, cts.Token);

            byte[] keyClean = CopiarApiKeyLimpia();
            using MemoryStream ms = new MemoryStream(256);
            ms.Write(Encoding.ASCII.GetBytes($"GET /v1/audit HTTP/1.1\r\nHost: {baseHost}\r\nX-Riemann-API-Key: "));
            ms.Write(keyClean);
            ms.Write(Encoding.ASCII.GetBytes("\r\nConnection: close\r\n\r\n"));
            byte[] reqBytes = ms.ToArray();

            long tStart = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            await sslStream.WriteAsync(reqBytes, cts.Token);
            await sslStream.FlushAsync(cts.Token);
            CryptographicOperations.ZeroMemory(keyClean);
            CryptographicOperations.ZeroMemory(reqBytes);

            byte[] respBuf = new byte[4096];
            int n = await sslStream.ReadAsync(respBuf, cts.Token);
            long tEnd = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (n > 0) {
                string[] lines = Encoding.UTF8.GetString(respBuf, 0, n).Split("\r\n");
                if (lines.Length > 0 && lines[0].Contains(" 200 ")) {
                    foreach (string line in lines[1..]) {
                        if (line.StartsWith("x-riemann-chronos:", StringComparison.OrdinalIgnoreCase)) {
                            if (long.TryParse(line.Split(':', 2)[1].Trim(), out long tsSrv)) {
                                long deltaCand = tsSrv - (tStart + ((tEnd - tStart) / 2));
                                if (Math.Abs(deltaCand) < 86_400_000L) deltaMsChronos = deltaCand;
                            }
                            break;
                        }
                    }
                }
            }
        } catch { }
    }

    private static byte[] DesencapsularChunked(byte[] bodyBytes) {
        using MemoryStream ensamblado = new MemoryStream(bodyBytes.Length);
        int cursor = 0, lBody = bodyBytes.Length;
        while (cursor < lBody) {
            int rnIdx = -1;
            for (int i = cursor; i < lBody - 1; i++) {
                if (bodyBytes[i] == '\r' && bodyBytes[i + 1] == '\n') { rnIdx = i; break; }
            }
            if (rnIdx == -1) break;
            string tamHex = Encoding.ASCII.GetString(bodyBytes, cursor, rnIdx - cursor).Split(';')[0].Trim();
            if (string.IsNullOrEmpty(tamHex)) break;
            if (!int.TryParse(tamHex, NumberStyles.HexNumber, null, out int tamChunk) || tamChunk <= 0) break;
            int inicioDatos = rnIdx + 2;
            if (inicioDatos + tamChunk > lBody) break;
            ensamblado.Write(bodyBytes, inicioDatos, tamChunk);
            cursor = inicioDatos + tamChunk + 2;
        }
        return ensamblado.Length > 0 ? ensamblado.ToArray() : bodyBytes;
    }

    private static async Task<byte[]> LeerRespuestaDelimitadaAsync(SslStream sslStream, CancellationToken token) {
        using MemoryStream respMs = new MemoryStream(16384);
        byte[] readBuf = new byte[8192];
        int sepIdx = -1;
        int expectedLen = -1;
        bool isChunked = false;

        try {
            while (true) {
                int bytesRead = await sslStream.ReadAsync(readBuf, token);
                if (bytesRead <= 0) break;
                if (respMs.Length + bytesRead > MAX_RESPONSE_BYTES) {
                    throw new InvalidOperationException("RESPUESTA_EXCEDE_COTA_16MB");
                }
                respMs.Write(readBuf, 0, bytesRead);
                byte[] cur = respMs.GetBuffer();
                int curLen = (int)respMs.Length;
                if (sepIdx < 0) {
                    for (int i = 0; i < curLen - 3; i++) {
                        if (cur[i] == '\r' && cur[i + 1] == '\n' && cur[i + 2] == '\r' && cur[i + 3] == '\n') {
                            sepIdx = i;
                            string hdrS = Encoding.ASCII.GetString(cur, 0, sepIdx);
                            foreach (string ln in hdrS.Split("\r\n")[1..]) {
                                int c = ln.IndexOf(':');
                                if (c > 0) {
                                    string kl = ln[..c].Trim().ToLowerInvariant();
                                    string vh = ln[(c + 1)..].Trim();
                                    if (kl == "content-length" && int.TryParse(vh, out int cl) && cl >= 0) expectedLen = cl;
                                    else if (kl == "transfer-encoding" && vh.Contains("chunked", StringComparison.OrdinalIgnoreCase)) isChunked = true;
                                }
                            }
                            break;
                        }
                    }
                }
                if (sepIdx >= 0) {
                    int bodyLen = curLen - (sepIdx + 4);
                    if (expectedLen >= 0 && bodyLen >= expectedLen) break;
                    if (isChunked && curLen >= 5 &&
                        cur[curLen - 5] == '0' && cur[curLen - 4] == '\r' && cur[curLen - 3] == '\n' &&
                        cur[curLen - 2] == '\r' && cur[curLen - 1] == '\n') break;
                }
            }
            return respMs.ToArray();
        } finally {
            CryptographicOperations.ZeroMemory(readBuf);
        }
    }

    public Task<string> Ejecutar(string endpoint, string jsonStr, string method = "POST", bool airGap = false)
        => EjecutarConProtocolo(endpoint, jsonStr, method, airGap, "");

    public async Task<string> EjecutarConProtocolo(string endpoint, string jsonStr, string method = "POST", bool airGap = false, string protocolOverride = "") {
        if (method != "GET" && method != "POST") return "{\"error\":\"METODO_NO_PERMITIDO\"}";
        if (string.IsNullOrEmpty(endpoint) || !endpoint.StartsWith('/') || endpoint.Length > 256 ||
            endpoint.Contains("..") || endpoint.IndexOfAny(new[] { '\r', '\n', ' ', '\0' }) >= 0) {
            return "{\"error\":\"ENDPOINT_INVALIDO\"}";
        }

        await _lock.WaitAsync();
        bool gcSuspendido = false;
        try {
            CargarRatchetSeguro();
            try { gcSuspendido = GC.TryStartNoGCRegion(4096 * 1024, true); } catch { gcSuspendido = false; }

            string cleanJson = "vacio_absoluto";
            if (!string.IsNullOrEmpty(jsonStr)) {
                StringBuilder sbAscii = new StringBuilder(jsonStr.Length);
                foreach (char c in jsonStr) {
                    if (c < 128) sbAscii.Append(c);
                    else sbAscii.Append($"\\u{(int)c:x4}");
                }
                cleanJson = sbAscii.ToString();
            }
            byte[] rawData = Encoding.ASCII.GetBytes(cleanJson);

            byte[] braidHex = Array.Empty<byte>();
            byte[] data;
            if (method != "GET" && rawData.Length > 0 && cleanJson != "vacio_absoluto") {
                byte[] rnd8 = new byte[8];
                bool hwOk = false;
                if (tpmActivo && RuntimeInformation.IsOSPlatform(OSPlatform.Linux) && File.Exists("/dev/hwrng")) {
                    try { using var fs = File.OpenRead("/dev/hwrng"); if (fs.Read(rnd8, 0, 8) == 8) hwOk = true; } catch { }
                }
                if (!hwOk) RandomNumberGenerator.Fill(rnd8);
                braidHex = new byte[16];
                HexEncodeCT(rnd8, braidHex);
                CryptographicOperations.ZeroMemory(rnd8);

                using MemoryStream msBraid = new MemoryStream(31 + 16 + rawData.Length);
                msBraid.Write(Encoding.ASCII.GetBytes("{\"X-Braid\": \""));
                msBraid.Write(braidHex);
                msBraid.Write(Encoding.ASCII.GetBytes("\", \"payload\": "));
                msBraid.Write(rawData);
                msBraid.WriteByte((byte)'}');
                data = msBraid.ToArray();
            } else {
                data = rawData;
            }

            int payloadLen = data.Length;
            byte[] llaveOriginal = CopiarApiKeyLimpia();
            byte[] ratchetBytes = CopiarRatchetActual();
            byte[] ratchetHexBytes = new byte[ratchetBytes.Length * 2];
            HexEncodeCT(ratchetBytes, ratchetHexBytes);

            bool usarEstatica = endpoint == "/v1/audit" || endpoint.StartsWith("/v1/admin/") || endpoint.StartsWith("/v1/bastion/") || endpoint.StartsWith("/v1/almacen_frio/");
            string protoEf = string.IsNullOrWhiteSpace(protocolOverride) ? protocolDefecto : protocolOverride.Trim().ToUpperInvariant();
            if (usarEstatica) protoEf = "GAP32-V4";

            BigInteger estTxt = BigInteger.Zero;
            BigInteger estKeyBase = BigInteger.Zero;
            if (protoEf != "GAP32-V5") {
                byte[] txtPadded = new byte[4096];
                Buffer.BlockCopy(data, 0, txtPadded, 0, Math.Min(payloadLen, 4095));
                if (payloadLen > 4095) {
                    for (int i = 4095; i < payloadLen; i++) {
                        int posF = i % 4095;
                        byte v = (byte)((txtPadded[posF] ^ data[i] ^ ((i >> 8) & 0x7F)) & 0x7F);
                        txtPadded[posF] = v != 0 ? v : (byte)0x01;
                    }
                }
                estTxt = P_HEX;
                for (int i = 0; i < 4096; i++) estTxt = BigInteger.ModPow(estTxt + (txtPadded[i] & 0xFF), 2, MOD_HEX);

                byte[] keyRaw = usarEstatica ? llaveOriginal : ratchetBytes;
                byte[] keyPadded = new byte[256];
                Buffer.BlockCopy(keyRaw, 0, keyPadded, 0, Math.Min(keyRaw.Length, 256));
                estKeyBase = E_HEX;
                for (int i = 0; i < 256; i++) estKeyBase = BigInteger.ModPow(estKeyBase + (keyPadded[i] & 0xFF), 2, MOD_HEX);
                CryptographicOperations.ZeroMemory(txtPadded);
                CryptographicOperations.ZeroMemory(keyPadded);
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            using TcpClient client = new TcpClient();
            client.NoDelay = true;
            await client.ConnectAsync(baseHost, basePort, cts.Token);

            using SslStream sslStream = new SslStream(client.GetStream(), false, ValidarCertificadoTLS);
            var sslOptions = new SslClientAuthenticationOptions {
                TargetHost = baseHost,
                EnabledSslProtocols = SslProtocols.Tls13,
                CipherSuitesPolicy = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? null : new CipherSuitesPolicy(new[] { TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256 })
            };
            await sslStream.AuthenticateAsClientAsync(sslOptions, cts.Token);

            long tsAbsoluto = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + deltaMsChronos;
            byte[] nonceBytes = Encoding.ASCII.GetBytes($"{tsAbsoluto}-{ExtraerEntropiaIgnicion():x16}");

            byte[] hwRealBytes = Encoding.UTF8.GetBytes(ExtraerIdentificadorHardware(tpmActivo));
            bool hwAlterado = huellaHardwareBytes == null || !CryptographicOperations.FixedTimeEquals(huellaHardwareBytes, hwRealBytes);

            byte[] firmaHexBytes;
            if (protoEf == "GAP32-V5") {
                if (hwAlterado && ratchetBytes.Length > 0) ratchetBytes[0] ^= 0xFF;
                byte[] masaV5 = (method == "GET" || payloadLen == 0) ? Encoding.ASCII.GetBytes("vacio_absoluto") : data;
                firmaHexBytes = ForjarMacGap32V5Bytes(masaV5, ratchetBytes, nonceBytes);
            } else {
                BigInteger estKey = estKeyBase;
                byte[] noncePadded = new byte[64];
                Buffer.BlockCopy(nonceBytes, 0, noncePadded, 0, Math.Min(nonceBytes.Length, 64));
                for (int i = 0; i < 64; i++) estKey = BigInteger.ModPow(estKey + (noncePadded[i] & 0xFF), 2, MOD_HEX);
                CryptographicOperations.ZeroMemory(noncePadded);
                if (hwAlterado) estKey = (estKey + P_HEX) % MOD_HEX;
                BigInteger colapso = BigInteger.ModPow(estTxt + estKey, 2, MOD_HEX);
                string hexColapso = Convert.ToHexString(colapso.ToByteArray(isUnsigned: true, isBigEndian: true)).PadLeft(256, '0').ToLowerInvariant();
                if (hexColapso.Length > 256) hexColapso = hexColapso.Substring(hexColapso.Length - 256);
                firmaHexBytes = Encoding.ASCII.GetBytes(hexColapso);
            }

            using MemoryStream ms = new MemoryStream(8192);
            ms.Write(Encoding.ASCII.GetBytes($"{method} {endpoint} HTTP/1.1\r\nHost: {baseHost}\r\n"));
            if (method != "GET") {
                ms.Write(Encoding.ASCII.GetBytes($"Content-Type: application/json\r\nContent-Length: {payloadLen}\r\n"));
                if (braidHex.Length > 0) {
                    ms.Write(Encoding.ASCII.GetBytes("X-Braid: "));
                    ms.Write(braidHex);
                    ms.Write(Encoding.ASCII.GetBytes("\r\n"));
                }
            }
            ms.Write(Encoding.ASCII.GetBytes("X-Riemann-API-Key: ")); ms.Write(llaveOriginal);
            ms.Write(Encoding.ASCII.GetBytes("\r\nX-Riemann-Ratchet-State: ")); ms.Write(ratchetHexBytes);
            ms.Write(Encoding.ASCII.GetBytes("\r\nX-GAP32-Signature: ")); ms.Write(firmaHexBytes);
            ms.Write(Encoding.ASCII.GetBytes("\r\nX-Riemann-Nonce: ")); ms.Write(nonceBytes);
            ms.Write(Encoding.ASCII.GetBytes("\r\nX-GAP32-Hardware: ")); ms.Write(huellaHardwareBytes!);
            ms.Write(Encoding.ASCII.GetBytes("\r\n"));
            if (protoEf == "GAP32-V5") ms.Write(Encoding.ASCII.GetBytes("X-Riemann-Protocol: GAP32-V5\r\n"));
            if (tpmActivo) ms.Write(Encoding.ASCII.GetBytes("X-Riemann-TPM-Enclave: Verified\r\n"));
            if (airGap) ms.Write(Encoding.ASCII.GetBytes("X-Riemann-Air-Gap: True\r\n"));
            ms.Write(Encoding.ASCII.GetBytes("Connection: close\r\n\r\n"));

            byte[] headerBytes = ms.ToArray();
            await sslStream.WriteAsync(headerBytes, cts.Token);
            if (method != "GET") await sslStream.WriteAsync(data, cts.Token);
            await sslStream.FlushAsync(cts.Token);

            CryptographicOperations.ZeroMemory(headerBytes);
            CryptographicOperations.ZeroMemory(llaveOriginal);
            CryptographicOperations.ZeroMemory(ratchetBytes);
            CryptographicOperations.ZeroMemory(ratchetHexBytes);
            CryptographicOperations.ZeroMemory(firmaHexBytes);
            CryptographicOperations.ZeroMemory(nonceBytes);
            CryptographicOperations.ZeroMemory(data);
            CryptographicOperations.ZeroMemory(rawData);

            byte[] responseBytes = await LeerRespuestaDelimitadaAsync(sslStream, cts.Token);
            int sepIdx = -1;
            for (int i = 0; i < responseBytes.Length - 3; i++) {
                if (responseBytes[i] == '\r' && responseBytes[i + 1] == '\n' && responseBytes[i + 2] == '\r' && responseBytes[i + 3] == '\n') {
                    sepIdx = i; break;
                }
            }
            if (sepIdx < 0) {
                CryptographicOperations.ZeroMemory(responseBytes);
                return "{\"error\":\"RESPUESTA_HTTP_INCOMPLETA\"}";
            }

            string headersStr = Encoding.UTF8.GetString(responseBytes, 0, sepIdx);
            byte[] bodyBytes = responseBytes[(sepIdx + 4)..];
            string[] hdrLines = headersStr.Split("\r\n");
            int statusCode = 0;
            if (hdrLines.Length > 0) {
                string[] partsStatus = hdrLines[0].Split(' ');
                if (partsStatus.Length >= 2) int.TryParse(partsStatus[1], out statusCode);
            }

            var hdrMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 1; i < hdrLines.Length; i++) {
                int idxC = hdrLines[i].IndexOf(':');
                if (idxC > 0) hdrMap[hdrLines[i][..idxC].Trim()] = hdrLines[i][(idxC + 1)..].Trim();
            }

            if (hdrMap.TryGetValue("x-riemann-chronos", out string? chrVal) && long.TryParse(chrVal, out long tsSrv)) {
                long deltaCand = tsSrv - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                if (Math.Abs(deltaCand) < 86_400_000L) deltaMsChronos = deltaCand;
            }
            if (hdrMap.TryGetValue("transfer-encoding", out string? teVal) && teVal.Contains("chunked", StringComparison.OrdinalIgnoreCase)) {
                bodyBytes = DesencapsularChunked(bodyBytes);
            }

            string body = Encoding.UTF8.GetString(bodyBytes);
            CryptographicOperations.ZeroMemory(responseBytes);

            if (statusCode != 200) {
                string det = !string.IsNullOrWhiteSpace(body) ? body.Trim() : "\"KILL_SWITCH_OPACO\"";
                return $"{{\"error\": \"RECHAZO_CAPA_CERO\", \"status\": {statusCode}, \"detalle\": {det}}}";
            }

            if (!usarEstatica) {
                hdrMap.TryGetValue("x-gap32-signature", out string? sigSrv);
                hdrMap.TryGetValue("x-riemann-krein-metric", out string? kreinSrv);
                if (!EsHexEstricto(sigSrv, 64, 256) || kreinSrv != "0.50000000") {
                    return "{\"error\": \"DISONANCIA_ATESTACION_SERVIDOR\", \"detalle\": \"Falta sello de atestacion mutua L2.\"}";
                }
            }

            if (hdrMap.TryGetValue("x-riemann-ratchet", out string? ratchetHex) && ratchetHex.Length == 64) {
                byte[]? ratchetB = HexDecodeCT(ratchetHex);
                if (ratchetB != null && ratchetB.Length == 32) {
                    byte[] toSave = CopiarRatchetActual();
                    for (int i = 0; i < apiKeyLen; i++) toSave[i] ^= ratchetB[i % 32];
                    EscribirRatchetEnNative(toSave);
                    GuardarRatchetAtomico(toSave);
                    CryptographicOperations.ZeroMemory(ratchetB);
                    CryptographicOperations.ZeroMemory(toSave);
                }
            }

            return body;
        } catch (Exception e) {
            return JsonSerializer.Serialize(new { error = "FALLO_FISICO", detalle = e.Message });
        } finally {
            if (gcSuspendido) { try { GC.EndNoGCRegion(); } catch { } }
            _lock.Release();
        }
    }

    // --- 13 MOTORES SOBERANOS ---
    public Task<string> Riemann_Mat(string[] matriz, bool airGap = false) {
        if (matriz == null || matriz.Length == 0) throw new ArgumentException("DISONANCIA IEEE-754: Vector vacio.");
        string[] parsed = new string[matriz.Length];
        for (int i = 0; i < matriz.Length; i++) {
            string s = (matriz[i] ?? "").Trim();
            if (s.Length == 0 || s.Length > 64) throw new ArgumentException($"DISONANCIA IEEE-754: Longitud invalida ({s}).");
            double d = double.Parse(s, CultureInfo.InvariantCulture);
            if (!double.IsFinite(d)) throw new ArgumentException($"DISONANCIA IEEE-754: Valor no finito ({s}) bloqueado.");
            parsed[i] = s;
        }
        return Ejecutar("/v1/oraculo", JsonSerializer.Serialize(new { datos = parsed }), "POST", airGap);
    }
    public Task<string> Riemann_Cripto(string msg, bool airGap = false) => Ejecutar("/v1/cripto", JsonSerializer.Serialize(new { msg }), "POST", airGap);
    public Task<string> Riemann_Vault(string b64, bool airGap = false) => Ejecutar("/v1/vault", JsonSerializer.Serialize(new { archivo_base64 = b64 }), "POST", airGap);
    public Task<string> Riemann_Blok(string[] tx, bool airGap = false) => Ejecutar("/v1/por", JsonSerializer.Serialize(new { tx }), "POST", airGap);
    public Task<string> Riemann_Vortice(string b64, bool airGap = false) => Ejecutar("/v1/vortice", JsonSerializer.Serialize(new { archivo_base64 = b64 }), "POST", airGap);
    public Task<string> Riemann_Firm(string b64, bool airGap = false) => Ejecutar("/v1/firm", JsonSerializer.Serialize(new { documento_base64 = b64 }), "POST", airGap);
    public Task<string> Riemann_Fin(bool airGap = false) => Ejecutar("/v1/rng", "vacio_absoluto", "GET", airGap);
    public Task<string> Riemann_Signature(string semilla, bool airGap = false) => Ejecutar("/v1/diofantica", JsonSerializer.Serialize(new { semilla }), "POST", airGap);
    public Task<string> Riemann_Spectra(string trama, bool airGap = false) => Ejecutar("/v1/spectra", JsonSerializer.Serialize(new { trama }), "POST", airGap);
    public Task<string> Riemann_Chronos(string nodo, bool airGap = false) => Ejecutar("/v1/chronos", JsonSerializer.Serialize(new { nodo }), "POST", airGap);
    public Task<string> Riemann_ZK(string cipher, bool airGap = false) => Ejecutar("/v1/zk_audit", JsonSerializer.Serialize(new { cipher }), "POST", airGap);
    public Task<string> Riemann_Nexus(string telemetriaBio, bool airGap = false) => Ejecutar("/v1/nexus", JsonSerializer.Serialize(new { telemetria_bio = telemetriaBio }), "POST", airGap);
    public Task<string> Riemann_Supra(bool airGap = false) => Ejecutar("/v1/supra", "vacio_absoluto", "POST", airGap);
    public Task<string> Auditoria() => Ejecutar("/v1/audit", "vacio_absoluto", "GET", false);

    // --- PRIMITIVAS POST-CUÁNTICAS Y AEAD V5.9 ---
    public Task<string> PQ_Keygen(string modo = "xmss", int altura = 4)
        => Ejecutar("/v1/pq/keygen", JsonSerializer.Serialize(new { altura, modo = string.IsNullOrEmpty(modo) ? "xmss" : modo }), "POST", false);
    public Task<string> PQ_Sign(string mensaje, string privateKey, string publicKey, string modo = "xmss", object? leafIndex = null)
        => Ejecutar("/v1/pq/sign", JsonSerializer.Serialize(new { leaf_index = leafIndex ?? "auto", mensaje, modo = string.IsNullOrEmpty(modo) ? "xmss" : modo, private_key = privateKey, public_key = publicKey }), "POST", false);
    public Task<string> PQ_Verify(string mensaje, string firma, string publicKey, string modo = "xmss")
        => Ejecutar("/v1/pq/verify", JsonSerializer.Serialize(new { firma, mensaje, modo = string.IsNullOrEmpty(modo) ? "xmss" : modo, public_key = publicKey }), "POST", false);
    public Task<string> Blok_Cifrar(string datos, string hashAnterior = "GENESIS")
        => Ejecutar("/v1/blok/cifrar", JsonSerializer.Serialize(new { datos, hash_anterior = string.IsNullOrEmpty(hashAnterior) ? "GENESIS" : hashAnterior }), "POST", false);
    public Task<string> Blok_Descifrar_AEAD(string cifradoHex, string selloBloque, string hashAnterior = "GENESIS")
        => Ejecutar("/v1/blok/descifrar_aead", JsonSerializer.Serialize(new { cifrado_hex = cifradoHex, hash_anterior = string.IsNullOrEmpty(hashAnterior) ? "GENESIS" : hashAnterior, sello_bloque = selloBloque }), "POST", false);

    public unsafe void Dispose() {
        if (apiKeyPtr != null) {
            new Span<byte>(apiKeyPtr, apiKeyLen).Clear();
            new Span<byte>(ratchetStatePtr, apiKeyLen).Clear();
            try {
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) {
                    VirtualUnlock((IntPtr)apiKeyPtr, (UIntPtr)apiKeyLen);
                    VirtualUnlock((IntPtr)ratchetStatePtr, (UIntPtr)apiKeyLen);
                } else {
                    munlock((IntPtr)apiKeyPtr, (UIntPtr)apiKeyLen);
                    munlock((IntPtr)ratchetStatePtr, (UIntPtr)apiKeyLen);
                }
            } catch { }
            try {
                if (File.Exists(archivoEstado)) {
                    var fi = new FileInfo(archivoEstado);
                    if (fi.LinkTarget == null && (fi.Attributes & FileAttributes.ReparsePoint) == 0) {
                        byte[] zeros = new byte[Math.Max((int)fi.Length, apiKeyLen + 64)];
                        using (var fs = new FileStream(archivoEstado, FileMode.Open, FileAccess.Write, FileShare.None)) {
                            fs.Write(zeros, 0, zeros.Length);
                            fs.Flush(true);
                        }
                    }
                    File.Delete(archivoEstado);
                }
            } catch { }
            NativeMemory.AlignedFree(apiKeyPtr);
            NativeMemory.AlignedFree(ratchetStatePtr);
            apiKeyPtr = null;
            ratchetStatePtr = null;
        }
    }
}

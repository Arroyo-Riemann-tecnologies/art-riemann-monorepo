<?php
declare(strict_types=1);

// ==============================================================================
//  ARROYO RIEMANN TECHNOLOGIES SpA — SDK B2B PHP 8.2+ (V5.9 FINAL)
//  Protocolos: GAP32-V5 (Sponge-1024 Keyed-First 64-Block O(1)) + GAP32-V4
//  Aritmética 64-bit exacta sin promoción float (add64/mul64 16-bit limbs/rotl64)
//  Incluye: 13 Motores + XMSS/WOTS-D1024 + Blok AEAD + Sobres ART-AEAD-V59
// ==============================================================================

final class RiemannSDK {
    private const MAX_RESPONSE_BYTES = 16777216; // 16 MB

    private static bool $postOk = false;
    private static float $postSacPct = 0.0;

    private string $api_key;
    private string $ratchet_state;
    private string $archivo_estado;
    private int $delta_ms_chronos = 0;
    private string $base_host;
    private int $base_port = 443;
    private string $huella_hardware;
    private bool $tpm_activo;
    private string $protocol_defecto;
    /** @var string[] */
    private array $cert_pins_hex = [];
    private bool $strict_shm;
    public bool $ratchet_tamper_detectado = false;
    private GMP $P_HEX;
    private GMP $E_HEX;
    private GMP $MOD_HEX;
    private ?FFI $ffi_libc = null;

    // ==========================================================================
    // ARITMÉTICA UNSIGNED 64-BIT EXACTA EN PHP 64-BIT (ZERO FLOAT OVERFLOW)
    // ==========================================================================
    private static function u64(int $hi, int $lo): int {
        return ($hi << 32) | ($lo & 0xFFFFFFFF);
    }

    private static function add64(int $a, int $b): int {
        $lo = ($a & 0xFFFFFFFF) + ($b & 0xFFFFFFFF);
        $hi = (($a >> 32) & 0xFFFFFFFF) + (($b >> 32) & 0xFFFFFFFF) + (($lo >> 32) & 0xFFFFFFFF);
        return (($hi & 0xFFFFFFFF) << 32) | ($lo & 0xFFFFFFFF);
    }

    private static function mul64(int $a, int $b): int {
        $a0 = $a & 0xFFFF;
        $a1 = ($a >> 16) & 0xFFFF;
        $a2 = ($a >> 32) & 0xFFFF;
        $a3 = ($a >> 48) & 0xFFFF;

        $b0 = $b & 0xFFFF;
        $b1 = ($b >> 16) & 0xFFFF;
        $b2 = ($b >> 32) & 0xFFFF;
        $b3 = ($b >> 48) & 0xFFFF;

        $p0 = $a0 * $b0;
        $c0 = $p0 & 0xFFFF;

        $k1 = ($a0 * $b1) + ($a1 * $b0) + ($p0 >> 16);
        $c1 = $k1 & 0xFFFF;

        $k2 = ($a0 * $b2) + ($a1 * $b1) + ($a2 * $b0) + ($k1 >> 16);
        $c2 = $k2 & 0xFFFF;

        $k3 = ($a0 * $b3) + ($a1 * $b2) + ($a2 * $b1) + ($a3 * $b0) + ($k2 >> 16);
        $c3 = $k3 & 0xFFFF;

        return ($c3 << 48) | ($c2 << 32) | ($c1 << 16) | $c0;
    }

    private static function shr64(int $x, int $k): int {
        return ($x >> $k) & (PHP_INT_MAX >> ($k - 1));
    }

    private static function rotl64(int $x, int $k): int {
        return ($x << $k) | (($x >> (64 - $k)) & (PHP_INT_MAX >> (63 - $k)));
    }

    private static function spongeIV(): array {
        return [
            self::u64(0x9e3779b9, 0x7f4a7c15), self::u64(0xb7e15162, 0x8aed2a6b),
            self::u64(0x243f6a88, 0x85a308d3), self::u64(0x6a09e667, 0xf3bcc908),
            self::u64(0xbb67ae85, 0x84caa73b), self::u64(0x3c6ef372, 0xfe94f82b),
            self::u64(0x93c467e3, 0x7db0c7a4), self::u64(0xb17217f7, 0xd1cf79ac),
            self::u64(0xa54ff53a, 0x5f1d36f1), self::u64(0x510e527f, 0xade682d1),
            self::u64(0x9b05688c, 0x2b3e6c1f), self::u64(0x1f83d9ab, 0xfb41bd6b),
            self::u64(0x5be0cd19, 0x137e2179), self::u64(0xcbbb9d5d, 0xc1059ed8),
            self::u64(0x629a292a, 0x367cd507), self::u64(0x9159015a, 0x3070dd17),
        ];
    }

    // ==========================================================================
    // ESPONJA DIOFÁNTICA-ARX 1024-BIT (BIT-IDÉNTICA A motor_core.so V5.1)
    // ==========================================================================
    private static function mix4Biyectivo(array &$s, int $ia, int $ib, int $ic, int $id, int $rc, int $p1, int $p2): void {
        $a = $s[$ia]; $b = $s[$ib]; $c = $s[$ic]; $d = $s[$id];
        $a = self::add64($a, $b ^ $rc);
        $d = self::rotl64($d ^ $a, 32);
        $c = self::add64($c, $d);
        $b = self::rotl64($b ^ $c, 24);
        $a = self::mul64(self::add64($a, $b), $p1);
        $a ^= self::shr64($a, 31);
        $d = self::rotl64($d ^ $a, 16);
        $c = self::mul64(self::add64($c, $d), $p2);
        $c ^= self::shr64($c, 29);
        $b = self::rotl64($b ^ $c, 7);
        $s[$ia] = $a; $s[$ib] = $b; $s[$ic] = $c; $s[$id] = $d;
    }

    private static function sponge1024Permute(array &$s, int $domainRc): void {
        $golden = self::u64(0x9e3779b9, 0x7f4a7c15);
        $p1 = self::u64(0xbf58476d, 0x1ce4e5b9);
        $p2 = self::u64(0x94d049bb, 0x133111eb);

        for ($r = 0; $r < 24; $r++) {
            $rc0 = $domainRc ^ self::mul64($golden, $r * 4 + 1);
            $rc1 = $domainRc ^ self::mul64($golden, $r * 4 + 2);
            $rc2 = $domainRc ^ self::mul64($golden, $r * 4 + 3);
            $rc3 = $domainRc ^ self::mul64($golden, $r * 4 + 4);

            self::mix4Biyectivo($s, 0, 4, 8,  12, $rc0, $p1, $p2);
            self::mix4Biyectivo($s, 1, 5, 9,  13, $rc1, $p1, $p2);
            self::mix4Biyectivo($s, 2, 6, 10, 14, $rc2, $p1, $p2);
            self::mix4Biyectivo($s, 3, 7, 11, 15, $rc3, $p1, $p2);

            self::mix4Biyectivo($s, 0, 5, 10, 15, self::rotl64($rc0, 19), $p1, $p2);
            self::mix4Biyectivo($s, 1, 6, 11, 12, self::rotl64($rc1, 29), $p1, $p2);
            self::mix4Biyectivo($s, 2, 7, 8,  13, self::rotl64($rc2, 37), $p1, $p2);
            self::mix4Biyectivo($s, 3, 4, 9,  14, self::rotl64($rc3, 47), $p1, $p2);

            $r0 = $s[0]; $r1 = $s[1]; $r2 = $s[2]; $r3 = $s[3];
            $s[0] = $s[4];  $s[1] = $s[5];  $s[2] = $s[6];  $s[3] = $s[7];
            $s[4] = $s[8];  $s[5] = $s[9];  $s[6] = $s[10]; $s[7] = $s[11];
            $s[8] = $s[12]; $s[9] = $s[13]; $s[10] = $s[14]; $s[11] = $s[15];
            $s[12] = $r0;   $s[13] = $r1;   $s[14] = $r2;   $s[15] = $r3;
        }
    }

    private static function sponge1024Digest(int $domainSep, array $campos, int $outBytes = 32, int $minBlocksCt = 1): string {
        $golden = self::u64(0x9e3779b9, 0x7f4a7c15);
        $s = self::spongeIV();
        $s[12] ^= $domainSep;
        $s[15] ^= self::rotl64($domainSep, 31) ^ $golden;

        $stream = '';
        foreach ($campos as $c) {
            $stream .= pack('P', strlen($c)) . $c;
        }
        $totalBytes = strlen($stream);
        $blocksAbsorbed = 0;
        $off = 0;

        while ($off + 64 <= $totalBytes) {
            $words = unpack('P8', substr($stream, $off, 64));
            for ($i = 0; $i < 8; $i++) {
                $s[$i] ^= $words[$i + 1];
            }
            self::sponge1024Permute($s, $domainSep ^ $blocksAbsorbed);
            $blocksAbsorbed++;
            $off += 64;
        }

        $rem = $totalBytes - $off;
        $tail = str_repeat("\0", 64);
        if ($rem > 0) {
            for ($i = 0; $i < $rem; $i++) $tail[$i] = $stream[$off + $i];
        }
        $tail[$rem] = "\x80";
        $tail[63] = chr(ord($tail[63]) ^ 0x01);
        $s[13] ^= self::mul64($totalBytes, $golden);
        $words = unpack('P8', $tail);
        for ($i = 0; $i < 8; $i++) {
            $s[$i] ^= $words[$i + 1];
        }
        self::sponge1024Permute($s, $domainSep ^ $blocksAbsorbed);
        $blocksAbsorbed++;

        if ($blocksAbsorbed < $minBlocksCt) {
            $dummy = self::spongeIV();
            for ($b = $blocksAbsorbed; $b < $minBlocksCt; $b++) {
                self::sponge1024Permute($dummy, $domainSep ^ $b);
            }
        }

        $out = '';
        $sqCtr = 0;
        $sqTag = self::u64(0x53515545, 0x455A4500);
        while (strlen($out) < $outBytes) {
            $blk = '';
            for ($i = 0; $i < 8; $i++) {
                $blk .= pack('P', $s[$i] ^ self::rotl64($s[$i + 8], 29));
            }
            $need = $outBytes - strlen($out);
            $out .= ($need >= 64) ? $blk : substr($blk, 0, $need);
            if (strlen($out) < $outBytes) {
                $sqCtr++;
                self::sponge1024Permute($s, $domainSep ^ $sqTag ^ $sqCtr);
            }
        }

        if (function_exists('sodium_memzero')) {
            sodium_memzero($stream);
            sodium_memzero($tail);
        }
        return $out;
    }

    private static function hexEncodeCTStatic(string $bytes): string {
        $hex = '';
        $len = strlen($bytes);
        for ($i = 0; $i < $len; $i++) {
            $val = ord($bytes[$i]);
            $hi = ($val >> 4) & 0x0F;
            $lo = $val & 0x0F;
            $hex .= chr((48 + $hi) + (((9 - $hi) >> 31) & 1) * 39)
                  . chr((48 + $lo) + (((9 - $lo) >> 31) & 1) * 39);
        }
        return $hex;
    }

    public static function forjarMacGap32V5Hex(string $txt, string $key, string $nonce): string {
        $dom = self::u64(0x47415033, 0x325F5635);
        $tag = self::sponge1024Digest($dom, [$key, $nonce, $txt], 128, 64);
        $hex = self::hexEncodeCTStatic($tag);
        if (function_exists('sodium_memzero')) sodium_memzero($tag);
        return $hex;
    }

    private static function extraerEntropiaMix64(): int {
        $ent = self::u64(0x9e3779b9, 0x7f4a7c15);
        $p1 = self::u64(0xbf58476d, 0x1ce4e5b9);
        $p2 = self::u64(0x94d049bb, 0x133111eb);
        for ($i = 0; $i < 512; $i++) {
            $t1 = hrtime(true);
            $t2 = hrtime(true);
            $ent = self::rotl64($ent, 7) ^ ($t2 - $t1);
        }
        $rnd = random_bytes(8);
        $r64 = unpack('J', $rnd)[1];
        if (function_exists('sodium_memzero')) sodium_memzero($rnd);
        $ent ^= $r64;
        $ent = self::mul64($ent ^ self::shr64($ent, 30), $p1);
        $ent = self::mul64($ent ^ self::shr64($ent, 27), $p2);
        return $ent ^ self::shr64($ent, 31);
    }

    private static function sellarAeadSponge1024(string $plano, string $clave, string $ctx): string {
        $rnd32 = random_bytes(32);
        $meta = pack('P2', hrtime(true), self::extraerEntropiaMix64());
        $nonce16 = self::sponge1024Digest(self::u64(0x4E4F4E43, 0x455F5635), [$rnd32, $meta, $ctx], 16, 1);
        if (function_exists('sodium_memzero')) { sodium_memzero($rnd32); sodium_memzero($meta); }

        $ks = self::sponge1024Digest(self::u64(0x5241545F, 0x454E4335), [$clave, $ctx, $nonce16], strlen($plano), 2);
        $ct = $plano ^ $ks;
        $mac32 = self::sponge1024Digest(self::u64(0x5241545F, 0x4D414335), [$clave, $ctx, $nonce16, $ct], 32, 2);
        if (function_exists('sodium_memzero')) sodium_memzero($ks);
        return "R58A" . $nonce16 . $mac32 . $ct;
    }

    private static function abrirAeadSponge1024(string $pkt, string $clave, string $ctx): ?string {
        if (strlen($pkt) < 52 || substr($pkt, 0, 4) !== "R58A") return null;
        $nonce16 = substr($pkt, 4, 16);
        $mac32 = substr($pkt, 20, 32);
        $ct = substr($pkt, 52);
        $macCalc = self::sponge1024Digest(self::u64(0x5241545F, 0x4D414335), [$clave, $ctx, $nonce16, $ct], 32, 2);
        if (!hash_equals($macCalc, $mac32)) return null;
        $ks = self::sponge1024Digest(self::u64(0x5241545F, 0x454E4335), [$clave, $ctx, $nonce16], strlen($ct), 2);
        $plano = $ct ^ $ks;
        if (function_exists('sodium_memzero')) sodium_memzero($ks);
        return $plano;
    }

    public static function abrirSobreCredencialAEAD(string $sobreTexto, string $codigoApertura, string $corporacion): SplFixedArray {
        $limpio = trim($sobreTexto);
        $pos = strpos($limpio, ':');
        if ($pos !== false) $limpio = trim(substr($limpio, $pos + 1));
        if ($limpio === '' || (strlen($limpio) % 2) !== 0 || !ctype_xdigit($limpio)) {
            throw new InvalidArgumentException("DISONANCIA AEAD: sobre hexadecimal invalido.");
        }
        $pkt = hex2bin($limpio);
        if ($pkt === false) throw new InvalidArgumentException("DISONANCIA AEAD: decodificacion hex fallida.");
        $pin = trim($codigoApertura);
        $plano = self::abrirAeadSponge1024($pkt, $pin, trim($corporacion));
        if (function_exists('sodium_memzero')) sodium_memzero($pin);
        if ($plano === null) {
            throw new RuntimeException("DISONANCIA AEAD: codigo de apertura, corporacion o sobre invalido.");
        }
        $arr = new SplFixedArray(strlen($plano));
        for ($i = 0; $i < strlen($plano); $i++) $arr[$i] = ord($plano[$i]);
        if (function_exists('sodium_memzero')) sodium_memzero($plano);
        return $arr;
    }

    private static function postCriptoPhp(): void {
        if (self::$postOk) return;
        if (PHP_INT_SIZE < 8) throw new RuntimeException("SDK B2B V5.9 requiere PHP 64-bit.");

        $m1 = '';
        for ($i = 0; $i < 4200; $i++) $m1 .= chr(($i * 37 + 11) & 0xFF);
        $m2 = $m1;
        $m2[0] = chr(ord($m2[0]) ^ 0x5A);
        $m2[4095] = chr(ord($m2[4095]) ^ 0x5A);

        $dom = self::u64(0x47415033, 0x325F5635);
        $t1 = self::sponge1024Digest($dom, ['K_POST', 'N_POST', $m1], 32, 1);
        $t2 = self::sponge1024Digest($dom, ['K_POST', 'N_POST', $m2], 32, 1);
        $diff = 0;
        for ($i = 0; $i < 32; $i++) {
            $x = ord($t1[$i]) ^ ord($t2[$i]);
            while ($x > 0) { $x &= ($x - 1); $diff++; }
        }
        $sac = round(($diff * 100.0) / 256.0, 2);

        $kT = "CLAVE_POST_B2B_V59";
        $pT = "ESTADO_RATCHET_0123456789ABCDEF";
        $pkt = self::sellarAeadSponge1024($pT, $kT, "CTX_B2B");
        $decOk = self::abrirAeadSponge1024($pkt, $kT, "CTX_B2B");
        $pkt[strlen($pkt) - 1] = chr(ord($pkt[strlen($pkt) - 1]) ^ 0x01);
        $decBad = self::abrirAeadSponge1024($pkt, $kT, "CTX_B2B");
        $aeadOk = ($decOk === $pT && $decBad === null);

        if ($t1 === $t2 || $sac < 34.0 || $sac > 66.0 || !$aeadOk) {
            throw new RuntimeException("FALLO_POST_SDK_PHP_V59: SAC={$sac}%");
        }
        self::$postSacPct = $sac;
        self::$postOk = true;
    }

    public function __construct(
        SplFixedArray $key_bytes,
        string $host = "https://artriemann.com",
        string $protocol = "GAP32-V5",
        string $certPinHex = "",
        bool $strictShm = false
    ) {
        self::postCriptoPhp();

        if (strpos($host, 'https://') !== 0 || preg_match('/[\r\n\s\0]/', $host)) {
            throw new InvalidArgumentException("DOCTRINA ZERO-TRUST: Solo esquema HTTPS limpio permitido.");
        }
        $parsed = parse_url(trim($host));
        if ($parsed === false || ($parsed['scheme'] ?? '') !== 'https' || empty($parsed['host']) || isset($parsed['user']) || isset($parsed['pass'])) {
            throw new InvalidArgumentException("DOCTRINA ZERO-TRUST: URL de Gateway invalida.");
        }

        $len = $key_bytes->getSize();
        if ($len === 0) throw new InvalidArgumentException("VIOLACION ESTRUCTURAL: Credencial vacia.");
        $this->api_key = '';
        for ($i = 0; $i < $len; $i++) {
            $this->api_key .= chr($key_bytes[$i] & 0xFF);
            $key_bytes[$i] = 0;
        }

        $this->base_host = (string)$parsed['host'];
        $this->base_port = isset($parsed['port']) ? (int)$parsed['port'] : 443;
        $pUp = strtoupper(trim($protocol));
        $this->protocol_defecto = ($pUp === 'GAP32-V4') ? 'GAP32-V4' : 'GAP32-V5';
        $this->strict_shm = $strictShm;
        if (trim($certPinHex) !== '') {
            foreach (explode(',', $certPinHex) as $p) {
                $t = strtolower(trim($p));
                if ($t !== '') $this->cert_pins_hex[] = $t;
            }
        }

        $this->P_HEX = gmp_init("F618033988749894848204586834365638117720309179805762862135448622705260462818902449707207204189391137484754088075386891752126633862223536931793180060766726354433389086", 16);
        $this->E_HEX = gmp_init("F718281828459045235360287471352662497757247093699959574966967627724076630353547594571382178525166427427466391932003059921817413596629043572900334295260595630738132328", 16);
        $this->MOD_HEX = gmp_init("F" . str_repeat("0", 254) . "1", 16);

        $accTag = $this->P_HEX;
        $limTag = min($len, 64);
        for ($i = 0; $i < $limTag; $i++) {
            $accTag = gmp_powm(gmp_add($accTag, ord($this->api_key[$i]) & 0xFF), 2, $this->MOD_HEX);
        }
        $keyTag = substr(strtolower(str_pad(gmp_strval($accTag, 16), 64, "0", STR_PAD_LEFT)), -16);
        $this->archivo_estado = (PHP_OS_FAMILY === 'Linux')
            ? "/dev/shm/art_cliente_" . $keyTag . ".ram"
            : sys_get_temp_dir() . DIRECTORY_SEPARATOR . "art_cliente_" . $keyTag . ".ram";

        $this->tpm_activo = $this->verificarEnclaveTPM();
        $this->huella_hardware = $this->extraerSilicio($this->tpm_activo);
        $this->ratchet_state = $this->api_key;
        $this->cargarRatchetSeguro();

        try {
            if (class_exists('FFI') && PHP_OS_FAMILY === 'Linux') {
                $this->ffi_libc = FFI::cdef("int mlock(const void *addr, size_t len); int munlock(const void *addr, size_t len); void *memset(void *s, int c, size_t n);", "libc.so.6");
                $this->ffi_libc->mlock($this->api_key, strlen($this->api_key));
                $this->ffi_libc->mlock($this->ratchet_state, strlen($this->ratchet_state));
            }
        } catch (Throwable $e) {}
    }

    public function postDiagnosticoLocal(): array {
        return [
            "sdk" => "php82",
            "version" => "V5.9-SPONGE1024-AEAD-SHM",
            "protocolo_defecto" => $this->protocol_defecto,
            "post_ok" => self::$postOk,
            "sac_256_pct" => self::$postSacPct,
            "aead_ram_sellado" => true,
            "ratchet_tamper_detectado" => $this->ratchet_tamper_detectado,
            "huella_hardware" => $this->huella_hardware,
            "chronos_delta_ms" => $this->delta_ms_chronos,
        ];
    }

    private function zeroizeString(string &$s): void {
        if ($s === '') return;
        if (function_exists('sodium_memzero')) {
            sodium_memzero($s);
        } elseif ($this->ffi_libc !== null) {
            $this->ffi_libc->memset($s, 0, strlen($s));
        } else {
            $n = strlen($s);
            for ($i = 0; $i < $n; $i++) $s[$i] = "\0";
        }
    }

    private function cargarRatchetSeguro(): void {
        $this->ratchet_state = $this->api_key;
        if (!file_exists($this->archivo_estado)) return;
        if (is_link($this->archivo_estado) || !is_file($this->archivo_estado)) {
            $this->ratchet_tamper_detectado = true;
            if ($this->strict_shm) throw new RuntimeException("KILL_SWITCH_RATCHET_SHM_SYMLINK");
            return;
        }
        if (PHP_OS_FAMILY !== 'Windows') {
            $perms = @fileperms($this->archivo_estado);
            if ($perms !== false && ($perms & 0077) !== 0) {
                $this->ratchet_tamper_detectado = true;
                if ($this->strict_shm) throw new RuntimeException("KILL_SWITCH_RATCHET_SHM_PERMISOS");
                return;
            }
        }
        $raw = @file_get_contents($this->archivo_estado);
        if ($raw === false) return;
        if (strlen($raw) >= 52 && substr($raw, 0, 4) === "R58A") {
            $plano = self::abrirAeadSponge1024($raw, $this->api_key, $this->huella_hardware);
            $this->zeroizeString($raw);
            if ($plano !== null && strlen($plano) === strlen($this->api_key)) {
                $this->ratchet_state = $plano;
                return;
            }
            $this->ratchet_tamper_detectado = true;
            if ($this->strict_shm) throw new RuntimeException("KILL_SWITCH_RATCHET_SHM_MAC");
            return;
        }
        if (strlen($raw) === strlen($this->api_key)) {
            $this->ratchet_state = $raw;
        }
    }

    private function guardarRatchetAtomico(): void {
        $paquete = self::sellarAeadSponge1024($this->ratchet_state, $this->api_key, $this->huella_hardware);
        $tmp_file = $this->archivo_estado . "." . getmypid() . ".tmp";
        if (@file_put_contents($tmp_file, $paquete, LOCK_EX) !== false) {
            @chmod($tmp_file, 0600);
            @rename($tmp_file, $this->archivo_estado);
        }
        $this->zeroizeString($paquete);
    }

    private function verificarPinCertTLS($fp): bool {
        if (empty($this->cert_pins_hex)) return true;
        $params = stream_context_get_params($fp);
        $certRes = $params['options']['ssl']['peer_certificate'] ?? null;
        if (!$certRes || !function_exists('openssl_x509_export')) return false;
        $pem = '';
        if (!@openssl_x509_export($certRes, $pem)) return false;
        $lines = array_filter(explode("\n", trim($pem)), fn($l) => !str_starts_with(trim($l), '-----'));
        $der = base64_decode(implode('', $lines), true);
        if ($der === false) return false;
        $pinCalc = self::hexEncodeCTStatic(self::sponge1024Digest(self::u64(0x43455254, 0x5F50494E), [$der], 32, 1));
        foreach ($this->cert_pins_hex as $p) {
            if (hash_equals($pinCalc, $p)) return true;
        }
        return false;
    }

    private function verificarEnclaveTPM(): bool {
        if (PHP_OS_FAMILY === 'Windows') {
            $sysRoot = getenv('SystemRoot') ?: 'C:\\Windows';
            return file_exists($sysRoot . '\\System32\\tbs.dll');
        }
        return file_exists('/dev/tpmrm0') || file_exists('/dev/tpm0');
    }

    private function derivarSustrato10Hex(): string {
        $seed = '';
        foreach (['/etc/machine-id', '/var/lib/dbus/machine-id'] as $p) {
            if (file_exists($p)) {
                $v = trim((string)@file_get_contents($p));
                if ($v !== '') { $seed = $v; break; }
            }
        }
        $seed .= '|' . (gethostname() ?: 'node') . '|' . php_uname('m');
        $acc = gmp_xor($this->P_HEX, $this->E_HEX);
        $lim = min(strlen($seed), 128);
        for ($i = 0; $i < $lim; $i++) $acc = gmp_powm(gmp_add($acc, ord($seed[$i]) & 0xFF), 2, $this->MOD_HEX);
        $h10 = substr(strtolower(str_pad(gmp_strval($acc, 16), 64, '0', STR_PAD_LEFT)), -10);
        return $h10 === '0000000000' ? '1618033988' : $h10;
    }

    private function extraerSilicio(bool $tpmPresente): string {
        $mac = '';
        $paths = glob('/sys/class/net/*/address') ?: [];
        foreach ($paths as $path) {
            if (strpos($path, '/lo/') === false) {
                $content = @file_get_contents($path);
                if ($content !== false) {
                    $cand = strtolower(substr(str_replace(':', '', trim($content)), 0, 10));
                    if (strlen($cand) === 10 && ctype_xdigit($cand) && $cand !== '0000000000') { $mac = $cand; break; }
                }
            }
        }
        if ($mac === '') $mac = $this->derivarSustrato10Hex();
        $pcrHash = '';
        if ($tpmPresente && file_exists('/sys/class/tpm/tpm0/pcr-sha256/0')) {
            $pcrVal = trim((string)@file_get_contents('/sys/class/tpm/tpm0/pcr-sha256/0'));
            if (strlen($pcrVal) >= 8) $pcrHash = '-' . substr($pcrVal, 0, 8);
        }
        return '0x' . $mac . ($tpmPresente ? '-TPM2' . $pcrHash : '-' . php_uname('m'));
    }

    public function calibrarRelojChronos(): void {
        try {
            $context = stream_context_create([
                'ssl' => [
                    'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
                    'peer_name' => $this->base_host,
                    'verify_peer' => true,
                    'verify_peer_name' => true,
                    'capture_peer_cert' => !empty($this->cert_pins_hex),
                ],
                'socket' => ['tcp_nodelay' => true]
            ]);
            $fp = @stream_socket_client("tls://{$this->base_host}:{$this->base_port}", $errno, $errstr, 6, STREAM_CLIENT_CONNECT, $context);
            if ($fp) {
                if (!$this->verificarPinCertTLS($fp)) { fclose($fp); return; }
                stream_set_timeout($fp, 6);
                $key_clean = trim(explode("\0", $this->api_key)[0]);
                $req = "GET /v1/audit HTTP/1.1\r\nHost: {$this->base_host}\r\nX-Riemann-API-Key: {$key_clean}\r\nConnection: close\r\n\r\n";
                $t_start = (int)floor(microtime(true) * 1000);
                fwrite($fp, $req);
                $resp = fread($fp, 4096);
                $t_end = (int)floor(microtime(true) * 1000);
                fclose($fp);
                $this->zeroizeString($req);
                if ($resp && str_contains(explode("\r\n", $resp, 2)[0], ' 200 ') && preg_match('/x-riemann-chronos:\s*(\d+)/i', $resp, $m)) {
                    $deltaCand = (int)$m[1] - ($t_start + intdiv($t_end - $t_start, 2));
                    if (abs($deltaCand) < 86400000) $this->delta_ms_chronos = $deltaCand;
                }
            }
        } catch (Throwable $e) {}
    }

    private function desencapsularChunked(string $body): string {
        $ensamblado = '';
        $cursor = 0;
        $l_body = strlen($body);
        while ($cursor < $l_body) {
            $rn_idx = strpos($body, "\r\n", $cursor);
            if ($rn_idx === false) break;
            $tam_hex = trim(explode(';', substr($body, $cursor, $rn_idx - $cursor))[0]);
            if ($tam_hex === '' || !ctype_xdigit($tam_hex)) break;
            $tam_chunk = (int)hexdec($tam_hex);
            if ($tam_chunk <= 0) break;
            $inicio_datos = $rn_idx + 2;
            if ($inicio_datos + $tam_chunk > $l_body) break;
            $ensamblado .= substr($body, $inicio_datos, $tam_chunk);
            $cursor = $inicio_datos + $tam_chunk + 2;
        }
        return $ensamblado !== '' ? $ensamblado : $body;
    }

    private function leerRespuestaDelimitada($fp, float $deadline): ?string {
        $resp = '';
        $sepIdx = false;
        $expectedLen = null;
        $isChunked = false;
        while (!feof($fp)) {
            $rem = $deadline - microtime(true);
            if ($rem <= 0.0) return null;
            stream_set_timeout($fp, max(1, (int)ceil($rem)));
            $chunk = fread($fp, 8192);
            if ($chunk === false || $chunk === '') {
                $meta = stream_get_meta_data($fp);
                if (!empty($meta['timed_out'])) return null;
                break;
            }
            if (strlen($resp) + strlen($chunk) > self::MAX_RESPONSE_BYTES) return null;
            $resp .= $chunk;
            if ($sepIdx === false) {
                $sepIdx = strpos($resp, "\r\n\r\n");
                if ($sepIdx !== false) {
                    $hdrPart = substr($resp, 0, $sepIdx);
                    if (preg_match('/^content-length:\s*(\d+)/im', $hdrPart, $mCl)) {
                        $expectedLen = (int)$mCl[1];
                    }
                    if (preg_match('/^transfer-encoding:.*chunked/im', $hdrPart)) {
                        $isChunked = true;
                    }
                }
            }
            if ($sepIdx !== false) {
                $bodyLen = strlen($resp) - ($sepIdx + 4);
                if ($expectedLen !== null && $bodyLen >= $expectedLen) break;
                if ($isChunked && str_ends_with($resp, "0\r\n\r\n")) break;
            }
        }
        return $resp;
    }

    public function ejecutar(string $endpoint, ?array $payload_array, string $method = "POST", bool $airGap = false, string $protocolOverride = ""): array {
        if ($method !== "GET" && $method !== "POST") return ["error" => "METODO_NO_PERMITIDO"];
        if ($endpoint === '' || $endpoint[0] !== '/' || strlen($endpoint) > 256 || str_contains($endpoint, '..') || preg_match('/[\r\n\s\0]/', $endpoint)) {
            return ["error" => "ENDPOINT_INVALIDO"];
        }

        $gc_activo = gc_enabled();
        if ($gc_activo) gc_disable();

        $lock_fp = @fopen($this->archivo_estado . ".lock", "c+");
        if ($lock_fp !== false) {
            @chmod($this->archivo_estado . ".lock", 0600);
            @flock($lock_fp, LOCK_EX);
        }

        $fp = false;
        try {
            $this->cargarRatchetSeguro();

            if ($payload_array !== null) {
                ksort($payload_array);
                $raw_data = json_encode($payload_array, JSON_UNESCAPED_SLASHES);
                if ($raw_data === false) return ["error" => "DISONANCIA_JSON"];
            } else {
                $raw_data = "vacio_absoluto";
            }

            $braid_str = '';
            if ($method !== "GET" && strlen($raw_data) > 0 && $raw_data !== "vacio_absoluto") {
                $braid_rnd = random_bytes(8);
                if ($this->tpm_activo && file_exists('/dev/hwrng')) {
                    $hw_b = @file_get_contents('/dev/hwrng', false, null, 0, 8);
                    if ($hw_b !== false && strlen($hw_b) === 8) $braid_rnd ^= $hw_b;
                }
                $braid_str = self::hexEncodeCTStatic($braid_rnd);
                $this->zeroizeString($braid_rnd);
                $data = '{"X-Braid": "' . $braid_str . '", "payload": ' . $raw_data . '}';
            } else {
                $data = $raw_data;
            }

            $payload_len = strlen($data);
            $key_clean = trim(explode("\0", $this->api_key)[0]);
            $usar_estatica = (
                $endpoint === "/v1/audit" ||
                str_starts_with($endpoint, "/v1/admin/") ||
                str_starts_with($endpoint, "/v1/bastion/") ||
                str_starts_with($endpoint, "/v1/almacen_frio/")
            );
            $protoEf = trim($protocolOverride) !== '' ? strtoupper(trim($protocolOverride)) : $this->protocol_defecto;
            if ($usar_estatica) $protoEf = 'GAP32-V4';

            $est_txt = null;
            $est_key_base = null;
            if ($protoEf !== 'GAP32-V5') {
                $limite_txt = $payload_len < 4096 ? $payload_len : 4095;
                $txt_padded = str_pad(substr($data, 0, $limite_txt), 4096, "\0", STR_PAD_RIGHT);
                if ($payload_len > 4095) {
                    for ($i = 4095; $i < $payload_len; $i++) {
                        $pos_f = $i % 4095;
                        $v = (ord($txt_padded[$pos_f]) ^ ord($data[$i]) ^ (($i >> 8) & 0x7F)) & 0x7F;
                        $txt_padded[$pos_f] = chr($v !== 0 ? $v : 1);
                    }
                }
                $est_txt = $this->P_HEX;
                for ($i = 0; $i < 4096; $i++) $est_txt = gmp_powm(gmp_add($est_txt, ord($txt_padded[$i]) & 0xFF), 2, $this->MOD_HEX);

                $key_raw = $usar_estatica ? $key_clean : $this->ratchet_state;
                $key_padded = str_pad(substr($key_raw, 0, 256), 256, "\0", STR_PAD_RIGHT);
                $est_key_base = $this->E_HEX;
                for ($i = 0; $i < 256; $i++) $est_key_base = gmp_powm(gmp_add($est_key_base, ord($key_padded[$i]) & 0xFF), 2, $this->MOD_HEX);
                $this->zeroizeString($txt_padded);
                $this->zeroizeString($key_padded);
            }

            $deadline = microtime(true) + 60.0;
            $context = stream_context_create([
                'ssl' => [
                    'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
                    'peer_name' => $this->base_host,
                    'verify_peer' => true,
                    'verify_peer_name' => true,
                    'capture_peer_cert' => !empty($this->cert_pins_hex),
                ],
                'socket' => ['tcp_nodelay' => true]
            ]);

            $fp = @stream_socket_client("tls://{$this->base_host}:{$this->base_port}", $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $context);
            if (!$fp) return ["error" => "FALLO_ENLACE_TLS", "detalle" => $errstr];
            if (!$this->verificarPinCertTLS($fp)) {
                fclose($fp); $fp = false;
                return ["error" => "PINNING_CERTIFICADO", "detalle" => "Discrepancia MITM detectada."];
            }

            $ts_abs = (int)floor(microtime(true) * 1000) + $this->delta_ms_chronos;
            $entHex = self::hexEncodeCTStatic(pack('J', self::extraerEntropiaMix64()));
            $nonce = $ts_abs . '-' . $entHex;

            $hw_real = $this->extraerSilicio($this->tpm_activo);
            $hw_alterado = !hash_equals($hw_real, $this->huella_hardware);

            if ($protoEf === 'GAP32-V5') {
                $kCopy = $this->ratchet_state;
                if ($hw_alterado && strlen($kCopy) > 0) $kCopy[0] = chr(ord($kCopy[0]) ^ 0xFF);
                $masaV5 = ($method === "GET" || $payload_len === 0) ? "vacio_absoluto" : $data;
                $firma = self::forjarMacGap32V5Hex($masaV5, $kCopy, $nonce);
                $this->zeroizeString($kCopy);
            } else {
                $est_key = $est_key_base;
                $nonce_padded = str_pad(substr($nonce, 0, 64), 64, "\0", STR_PAD_RIGHT);
                for ($i = 0; $i < 64; $i++) $est_key = gmp_powm(gmp_add($est_key, ord($nonce_padded[$i]) & 0xFF), 2, $this->MOD_HEX);
                $this->zeroizeString($nonce_padded);
                if ($hw_alterado) $est_key = gmp_mod(gmp_add($est_key, $this->P_HEX), $this->MOD_HEX);
                $colapso = gmp_powm(gmp_add($est_txt, $est_key), 2, $this->MOD_HEX);
                $firma = substr(strtolower(str_pad(gmp_strval($colapso, 16), 256, "0", STR_PAD_LEFT)), -256);
            }

            $ratchet_hex = self::hexEncodeCTStatic($this->ratchet_state);
            $header = "{$method} {$endpoint} HTTP/1.1\r\nHost: {$this->base_host}\r\n";
            if ($method !== "GET") {
                $header .= "Content-Type: application/json\r\nContent-Length: {$payload_len}\r\n";
                if ($braid_str !== '') $header .= "X-Braid: {$braid_str}\r\n";
            }
            $header .= "X-Riemann-API-Key: {$key_clean}\r\n" .
                       "X-Riemann-Ratchet-State: {$ratchet_hex}\r\n" .
                       "X-GAP32-Signature: {$firma}\r\n" .
                       "X-Riemann-Nonce: {$nonce}\r\n" .
                       "X-GAP32-Hardware: {$this->huella_hardware}\r\n";
            if ($protoEf === 'GAP32-V5') $header .= "X-Riemann-Protocol: GAP32-V5\r\n";
            if ($this->tpm_activo) $header .= "X-Riemann-TPM-Enclave: Verified\r\n";
            if ($airGap) $header .= "X-Riemann-Air-Gap: True\r\n";
            $header .= "Connection: close\r\n\r\n";

            fwrite($fp, $header);
            if ($method !== "GET") fwrite($fp, $data);
            $response = $this->leerRespuestaDelimitada($fp, $deadline);
            fclose($fp);
            $fp = false;

            $this->zeroizeString($header);
            $this->zeroizeString($firma);
            $this->zeroizeString($nonce);
            $this->zeroizeString($ratchet_hex);
            $this->zeroizeString($data);

            if ($response === null) return ["error" => "FALLO_TRANSPORTE_O_COTA"];
            $sep = strpos($response, "\r\n\r\n");
            if ($sep === false) return ["error" => "RESPUESTA_HTTP_INCOMPLETA"];

            $hdr_text = substr($response, 0, $sep);
            $body = substr($response, $sep + 4);
            $hdr_lines = explode("\r\n", $hdr_text);
            $status_code = 0;
            if (!empty($hdr_lines[0]) && preg_match('/^HTTP\/\d\.\d\s+(\d{3})/', $hdr_lines[0], $ms)) $status_code = (int)$ms[1];

            $hdr_map = [];
            for ($i = 1; $i < count($hdr_lines); $i++) {
                $colon = strpos($hdr_lines[$i], ':');
                if ($colon !== false) $hdr_map[strtolower(trim(substr($hdr_lines[$i], 0, $colon)))] = trim(substr($hdr_lines[$i], $colon + 1));
            }

            if (isset($hdr_map['x-riemann-chronos']) && ctype_digit($hdr_map['x-riemann-chronos'])) {
                $deltaCand = (int)$hdr_map['x-riemann-chronos'] - (int)floor(microtime(true) * 1000);
                if (abs($deltaCand) < 86400000) $this->delta_ms_chronos = $deltaCand;
            }
            if (isset($hdr_map['transfer-encoding']) && stripos($hdr_map['transfer-encoding'], 'chunked') !== false) {
                $body = $this->desencapsularChunked($body);
            }
            $this->zeroizeString($response);

            if ($status_code !== 200) {
                $det = json_decode($body, true) ?? trim($body);
                return ["error" => "RECHAZO_CAPA_CERO", "status" => $status_code, "detalle" => $det];
            }

            if (!$usar_estatica) {
                $sig_srv = $hdr_map['x-gap32-signature'] ?? '';
                $krein_srv = $hdr_map['x-riemann-krein-metric'] ?? '';
                $sigOk = strlen($sig_srv) >= 64 && strlen($sig_srv) <= 256 && ctype_xdigit($sig_srv);
                if (!$sigOk || $krein_srv !== '0.50000000') {
                    return ["error" => "DISONANCIA_ATESTACION_SERVIDOR", "detalle" => "Falta sello de atestacion mutua L2."];
                }
            }

            if (isset($hdr_map['x-riemann-ratchet']) && strlen($hdr_map['x-riemann-ratchet']) === 64 && ctype_xdigit($hdr_map['x-riemann-ratchet'])) {
                $r_bytes = hex2bin($hdr_map['x-riemann-ratchet']);
                if ($r_bytes !== false && strlen($r_bytes) === 32) {
                    $k_len = strlen($this->ratchet_state);
                    for ($i = 0; $i < $k_len; $i++) {
                        $this->ratchet_state[$i] = chr(ord($this->ratchet_state[$i]) ^ ord($r_bytes[$i % 32]));
                    }
                    $this->zeroizeString($r_bytes);
                    $this->guardarRatchetAtomico();
                }
            }

            $json = json_decode($body, true);
            return $json !== null ? $json : ["raw" => $body];
        } finally {
            if (is_resource($fp)) @fclose($fp);
            if (is_resource($lock_fp)) { @flock($lock_fp, LOCK_UN); @fclose($lock_fp); }
            if ($gc_activo) gc_enable();
        }
    }

    // --- 13 MOTORES SOBERANOS ---
    public function Riemann_Mat(array $matriz, bool $airGap = false): array {
        if (empty($matriz)) throw new InvalidArgumentException("DISONANCIA IEEE-754: Vector vacio.");
        $datos = [];
        foreach ($matriz as $d) {
            if (is_bool($d)) throw new InvalidArgumentException("DISONANCIA IEEE-754: Booleano rechazado.");
            $s = trim((string)$d);
            if ($s === '' || strlen($s) > 64 || !is_numeric($s) || !is_finite((float)$s)) {
                throw new InvalidArgumentException("DISONANCIA IEEE-754: Valor invalido ({$s}).");
            }
            $datos[] = $s;
        }
        return $this->ejecutar("/v1/oraculo", ["datos" => $datos], "POST", $airGap);
    }
    public function Riemann_Cripto(string $msg, bool $airGap = false): array { return $this->ejecutar("/v1/cripto", ["msg" => $msg], "POST", $airGap); }
    public function Riemann_Vault(string $b64, bool $airGap = false): array { return $this->ejecutar("/v1/vault", ["archivo_base64" => $b64], "POST", $airGap); }
    public function Riemann_Blok(array $tx, bool $airGap = false): array { return $this->ejecutar("/v1/por", ["tx" => array_values($tx)], "POST", $airGap); }
    public function Riemann_Vortice(string $b64, bool $airGap = false): array { return $this->ejecutar("/v1/vortice", ["archivo_base64" => $b64], "POST", $airGap); }
    public function Riemann_Firm(string $b64, bool $airGap = false): array { return $this->ejecutar("/v1/firm", ["documento_base64" => $b64], "POST", $airGap); }
    public function Riemann_Fin(bool $airGap = false): array { return $this->ejecutar("/v1/rng", null, "GET", $airGap); }
    public function Riemann_Signature(string $semilla, bool $airGap = false): array { return $this->ejecutar("/v1/diofantica", ["semilla" => $semilla], "POST", $airGap); }
    public function Riemann_Spectra(string $trama, bool $airGap = false): array { return $this->ejecutar("/v1/spectra", ["trama" => $trama], "POST", $airGap); }
    public function Riemann_Chronos(string $nodo, bool $airGap = false): array { return $this->ejecutar("/v1/chronos", ["nodo" => $nodo], "POST", $airGap); }
    public function Riemann_ZK(string $cipher, bool $airGap = false): array { return $this->ejecutar("/v1/zk_audit", ["cipher" => $cipher], "POST", $airGap); }
    public function Riemann_Nexus(string $telemetria_bio, bool $airGap = false): array { return $this->ejecutar("/v1/nexus", ["telemetria_bio" => $telemetria_bio], "POST", $airGap); }
    public function Riemann_Supra(bool $airGap = false): array { return $this->ejecutar("/v1/supra", null, "POST", $airGap); }
    public function Auditoria(): array { return $this->ejecutar("/v1/audit", null, "GET", false); }

    // --- PRIMITIVAS POST-CUÁNTICAS Y AEAD V5.9 ---
    public function PQ_Keygen(string $modo = "xmss", int $altura = 4): array {
        return $this->ejecutar("/v1/pq/keygen", ["altura" => $altura, "modo" => $modo !== '' ? $modo : "xmss"], "POST", false);
    }
    public function PQ_Sign(string $mensaje, string $privateKey, string $publicKey, string $modo = "xmss", int|string $leafIndex = "auto"): array {
        return $this->ejecutar("/v1/pq/sign", [
            "leaf_index" => $leafIndex, "mensaje" => $mensaje, "modo" => $modo !== '' ? $modo : "xmss",
            "private_key" => $privateKey, "public_key" => $publicKey
        ], "POST", false);
    }
    public function PQ_Verify(string $mensaje, string $firma, string $publicKey, string $modo = "xmss"): array {
        return $this->ejecutar("/v1/pq/verify", [
            "firma" => $firma, "mensaje" => $mensaje, "modo" => $modo !== '' ? $modo : "xmss", "public_key" => $publicKey
        ], "POST", false);
    }
    public function Blok_Cifrar(string $datos, string $hashAnterior = "GENESIS"): array {
        return $this->ejecutar("/v1/blok/cifrar", ["datos" => $datos, "hash_anterior" => $hashAnterior !== '' ? $hashAnterior : "GENESIS"], "POST", false);
    }
    public function Blok_Descifrar_AEAD(string $cifradoHex, string $selloBloque, string $hashAnterior = "GENESIS"): array {
        return $this->ejecutar("/v1/blok/descifrar_aead", [
            "cifrado_hex" => $cifradoHex, "hash_anterior" => $hashAnterior !== '' ? $hashAnterior : "GENESIS", "sello_bloque" => $selloBloque
        ], "POST", false);
    }

    public function destruirLlave(): void {
        $kLen = strlen($this->api_key);
        if ($this->ffi_libc !== null) {
            try {
                $lenA = strlen($this->api_key);
                $lenR = strlen($this->ratchet_state);
                $this->ffi_libc->memset($this->api_key, 0, $lenA);
                $this->ffi_libc->memset($this->ratchet_state, 0, $lenR);
                $this->ffi_libc->munlock($this->api_key, $lenA);
                $this->ffi_libc->munlock($this->ratchet_state, $lenR);
            } catch (Throwable $e) {}
        } else {
            $this->zeroizeString($this->api_key);
            $this->zeroizeString($this->ratchet_state);
        }
        if (file_exists($this->archivo_estado) && is_file($this->archivo_estado) && !is_link($this->archivo_estado)) {
            $sz = max((int)@filesize($this->archivo_estado), $kLen + 64);
            @file_put_contents($this->archivo_estado, str_repeat("\0", $sz));
        }
        @unlink($this->archivo_estado);
        @unlink($this->archivo_estado . ".lock");
    }
}
?>

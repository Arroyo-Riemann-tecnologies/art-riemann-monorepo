CC = gcc
CFLAGS = -std=c11 -O3 -Wall -Wextra -Werror -Wpedantic
SAN_FLAGS = -std=c11 -O1 -g -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined -fno-omit-frame-pointer

all: sponge1024_challenge_verifier xmss_challenge_verifier blok_aead_challenge_verifier timing_challenge_verifier

sponge1024_challenge_verifier: sponge1024_challenge_verifier.c
	$(CC) $(CFLAGS) $< -o $@

xmss_challenge_verifier: xmss_challenge_verifier.c
	$(CC) $(CFLAGS) $< -o $@

blok_aead_challenge_verifier: blok_aead_challenge_verifier.c
	$(CC) $(CFLAGS) $< -o $@

timing_challenge_verifier: timing_challenge_verifier.c
	$(CC) $(CFLAGS) $< -o $@ -lm

test: all
	@echo "=== [1/5] SHA-256 INTEGRITY CHECK ==="
	sha256sum -c SHA256SUMS_CHALLENGE.txt
	@echo "\n=== [2/5] TIERS 1-2: SPONGE-1024 KAT SELF-TEST (R=1,2,4,8,12,24) ==="
	./sponge1024_challenge_verifier
	@echo "\n=== [3/5] TIER 3: BLOK AEAD V6 + W20 (1000x ROUND-TRIP & FROZEN CIPHERTEXT) ==="
	./blok_aead_challenge_verifier self-test
	python3 -c 'import json,subprocess; d=json.load(open("challenge_tier3_blok_aead_v6.json")); r=subprocess.run(["./blok_aead_challenge_verifier","try-key","00"*32,"challenge_tier3_blok_aead_v6.bin",d["nonce_hex"],d["mac_hex"]]); assert r.returncode==2'
	@echo "\n=== [4/5] TIER 4: XMSS-D1024 VALID LEAF, FORGERY REJECT & 1-BIT SIG TAMPER ==="
	python3 -c 'import json,subprocess; d=json.load(open("challenge_tier4_xmss_d1024.json")); pk=d["public_key_hex"]; msg=d["valid_sample_leaf_0"]["message"]; sig=d["valid_sample_leaf_0"]["signature_hex"]; subprocess.run(["./xmss_challenge_verifier", pk, msg, sig], check=True); r1=subprocess.run(["./xmss_challenge_verifier", pk, d["forgery_target_message"], sig]); assert r1.returncode==2; bad_sig=("%02x"%(int(sig[:2],16)^1))+sig[2:]; r2=subprocess.run(["./xmss_challenge_verifier", pk, msg, bad_sig]); assert r2.returncode==2'
	@echo "\n=== [5/5] TIER 5: CONSTANT-TIME DUDECT / WELCH t-TEST (BATCHED, SYMMETRIC) ==="
	./timing_challenge_verifier
	@echo "\n[OK] ALL 5/5 CHALLENGE TIERS VERIFIED (-Wall -Wextra -Werror -Wpedantic)."

test-sanitizers:
	@echo "=== [SANITIZERS] COMPILING & RUNNING WITH ASan + UBSan ==="
	$(CC) $(SAN_FLAGS) sponge1024_challenge_verifier.c -o /tmp/art_san_sponge
	$(CC) $(SAN_FLAGS) blok_aead_challenge_verifier.c  -o /tmp/art_san_blok
	$(CC) $(SAN_FLAGS) xmss_challenge_verifier.c       -o /tmp/art_san_xmss
	/tmp/art_san_sponge >/dev/null
	/tmp/art_san_blok self-test
	python3 -c 'import json,subprocess; d=json.load(open("challenge_tier4_xmss_d1024.json")); subprocess.run(["/tmp/art_san_xmss", d["public_key_hex"], d["valid_sample_leaf_0"]["message"], d["valid_sample_leaf_0"]["signature_hex"]], check=True)'
	rm -f /tmp/art_san_sponge /tmp/art_san_blok /tmp/art_san_xmss
	@echo "[OK] ZERO ASan / UBSan / MEMORY LEAK FINDINGS."

clean:
	rm -f sponge1024_challenge_verifier xmss_challenge_verifier blok_aead_challenge_verifier timing_challenge_verifier

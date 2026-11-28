CC = gcc
CFLAGS = -std=c11 -O3 -Wall -Wextra -Werror -Wpedantic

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
	@echo "\n=== [2/5] TIERS 1-2: SPONGE-1024 REFERENCE VECTORS (R=1,2,4,8,12,24) ==="
	./sponge1024_challenge_verifier
	@echo "\n=== [3/5] TIER 3: BLOK AEAD V6 + W20 SELF-TEST & FROZEN CIPHERTEXT CHECK ==="
	./blok_aead_challenge_verifier self-test
	python3 -c 'import json,subprocess; d=json.load(open("challenge_tier3_blok_aead_v6.json")); r=subprocess.run(["./blok_aead_challenge_verifier","try-key","00"*32,"challenge_tier3_blok_aead_v6.bin",d["nonce_hex"],d["mac_hex"]]); assert r.returncode==2'
	@echo "\n=== [4/5] TIER 4: XMSS-D1024 PUBLIC KEY SAMPLE & FORGERY REJECTION ==="
	python3 -c 'import json,subprocess; d=json.load(open("challenge_tier4_xmss_d1024.json")); subprocess.run(["./xmss_challenge_verifier", d["public_key_hex"], d["valid_sample_leaf_0"]["message"], d["valid_sample_leaf_0"]["signature_hex"]], check=True); r=subprocess.run(["./xmss_challenge_verifier", d["public_key_hex"], d["forgery_target_message"], d["valid_sample_leaf_0"]["signature_hex"]]); assert r.returncode==2'
	@echo "\n=== [5/5] TIER 5: CONSTANT-TIME DUDECT / WELCH t-TEST AUDIT ==="
	./timing_challenge_verifier
	@echo "\n[OK] ALL 5/5 CHALLENGE TIERS VERIFIED (-Wall -Wextra -Werror -Wpedantic)."

clean:
	rm -f sponge1024_challenge_verifier xmss_challenge_verifier blok_aead_challenge_verifier timing_challenge_verifier

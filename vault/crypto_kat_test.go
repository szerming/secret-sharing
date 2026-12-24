package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func concatBytes(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestAADGoldenVectors(t *testing.T) {
	vid := mustHexArray16(t, vecVaultIDHex)
	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{
			"payload gen1",
			aadPayload(vid, 1),
			"66616d696c792d7661756c743a76313a7061796c6f616400000102030405060708090a0b0c0d0e0f0000000000000001",
		},
		{
			"payload gen 0x0102030405060708",
			aadPayload(vid, 0x0102030405060708),
			"66616d696c792d7661756c743a76313a7061796c6f616400000102030405060708090a0b0c0d0e0f0102030405060708",
		},
		{
			"share gen1 idx1",
			aadShare(vid, 1, 1),
			"66616d696c792d7661756c743a76313a736861726500000102030405060708090a0b0c0d0e0f000000000000000101",
		},
		{
			"share gen1 idx2",
			aadShare(vid, 1, 2),
			"66616d696c792d7661756c743a76313a736861726500000102030405060708090a0b0c0d0e0f000000000000000102",
		},
		{
			"share gen1 idx3",
			aadShare(vid, 1, 3),
			"66616d696c792d7661756c743a76313a736861726500000102030405060708090a0b0c0d0e0f000000000000000103",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := mustHex(t, tc.want)
			if !bytes.Equal(tc.got, want) {
				t.Fatalf("AAD mismatch:\n got: %x\nwant: %x", tc.got, want)
			}
		})
	}
	if len(aadPayload(vid, 1)) != len(aadPayloadPrefix)+VaultIDBytes+8 {
		t.Fatal("payload AAD length mismatch")
	}
	if len(aadShare(vid, 1, 1)) != len(aadSharePrefix)+VaultIDBytes+8+1 {
		t.Fatal("share AAD length mismatch")
	}
}

func TestPayloadAESGCMKAT(t *testing.T) {
	dek := mustHex(t, vecDEKHex)
	nonce := mustHex(t, vecPayloadNonceHex)
	aad := aadPayload(mustHexArray16(t, vecVaultIDHex), 1)
	pt := mustHex(t, vecPlaintextHex)
	wantCT := mustHex(t, vecPayloadCTHex)

	ct, err := sealAESGCM(dek, nonce, pt, aad)
	if err != nil {
		t.Fatalf("sealAESGCM: %v", err)
	}
	if !bytes.Equal(ct, wantCT) {
		t.Fatalf("payload ciphertext mismatch:\n got: %x\nwant: %x", ct, wantCT)
	}
	wantB64 := "ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"
	if base64.RawURLEncoding.EncodeToString(ct) != wantB64 {
		t.Fatalf("base64 mismatch: %s", base64.RawURLEncoding.EncodeToString(ct))
	}
	gotPT, err := openAESGCM(dek, nonce, ct, aad)
	if err != nil {
		t.Fatalf("openAESGCM: %v", err)
	}
	if !bytes.Equal(gotPT, pt) {
		t.Fatalf("plaintext mismatch")
	}
	// Tampered ciphertext must fail authentication.
	bad := append([]byte(nil), ct...)
	bad[0] ^= 0x80
	if _, err := openAESGCM(dek, nonce, bad, aad); err == nil {
		t.Fatal("tampered ciphertext authenticated")
	}
	// Deliberately broken AAD must not reproduce the frozen KAT; this asserts
	// independent vectors catch symmetric AAD/encoding mistakes.
	brokenAAD := append([]byte(nil), aad...)
	brokenAAD[0] ^= 0x01
	brokenCT, err := sealAESGCM(dek, nonce, pt, brokenAAD)
	if err != nil {
		t.Fatalf("seal with broken AAD: %v", err)
	}
	if bytes.Equal(brokenCT, wantCT) {
		t.Fatal("broken AAD unexpectedly matched frozen KAT")
	}
	if _, err := openAESGCM(dek, nonce, wantCT, brokenAAD); err == nil {
		t.Fatal("payload opened with broken AAD")
	}
}

func TestScryptAndWrappedShareKAT(t *testing.T) {
	pass := vecPass1
	salt := mustHex(t, vecSalt1Hex)
	key, err := deriveWrappingKey(pass, salt)
	if err != nil {
		t.Fatalf("deriveWrappingKey: %v", err)
	}
	if hex.EncodeToString(key) != vecWrapKey1Hex {
		t.Fatalf("scrypt key mismatch: got %x want %s", key, vecWrapKey1Hex)
	}
	if len(key) != ScryptKeyLen {
		t.Fatalf("key length %d", len(key))
	}

	share1 := mustHex(t, vecShare1Hex)
	nonce := mustHex(t, vecShareNonce1Hex)
	aad := aadShare(mustHexArray16(t, vecVaultIDHex), 1, 1)
	wrapped, err := sealAESGCM(key, nonce, share1, aad)
	if err != nil {
		t.Fatalf("seal wrapped share: %v", err)
	}
	wantWrapped := mustHex(t, "14a26cf9ea9941568aa6eaa124e5f4adfc3a081c9a28a3e3d40deb753a6c11595430b0e2bc6fd7cdede6b9868db0e4be47")
	if !bytes.Equal(wrapped, wantWrapped) {
		t.Fatalf("wrapped share mismatch:\n got: %x\nwant: %x", wrapped, wantWrapped)
	}
	if base64.RawURLEncoding.EncodeToString(wrapped) != vecWrapped1B64 {
		t.Fatalf("wrapped share base64 mismatch")
	}
	openShare, err := openAESGCM(key, nonce, wrapped, aad)
	if err != nil || !bytes.Equal(openShare, share1) {
		t.Fatalf("wrapped share open failed: %v", err)
	}
}

func TestVectorScryptKeysAllMembers(t *testing.T) {
	// Verifies the three member scrypt keys from docs/test-vectors.md §5 using
	// the real fixed suite.
	cases := []struct {
		pass []byte
		salt string
		want string
	}{
		{vecPass1, vecSalt1Hex, vecWrapKey1Hex},
		{vecPass2, vecSalt2Hex, vecWrapKey2Hex},
		{vecPass3, vecSalt3Hex, vecWrapKey3Hex},
	}
	for i, tc := range cases {
		key, err := deriveWrappingKey(tc.pass, mustHex(t, tc.salt))
		if err != nil {
			t.Fatalf("member %d derive: %v", i+1, err)
		}
		if hex.EncodeToString(key) != tc.want {
			t.Fatalf("member %d scrypt key mismatch: got %x want %s", i+1, key, tc.want)
		}
		zeroBytes(key)
	}
}

func TestDeterministicFullArtifactsAndUnlock(t *testing.T) {
	secret := mustHex(t, vecPlaintextHex)
	passes := [3][]byte{vecPass1, vecPass2, vecPass3}

	// Exact deterministic randomness draw order used by createWith:
	// vault_id(16), DEK(32), payload nonce(12), Shamir coefficients(32), then
	// for members 1..3: salt(16), share nonce(12).
	rngBytes := concatBytes(
		mustHex(t, vecVaultIDHex),
		mustHex(t, vecDEKHex),
		mustHex(t, vecPayloadNonceHex),
		mustHex(t, vecCoeffHex),
		mustHex(t, vecSalt1Hex), mustHex(t, vecShareNonce1Hex),
		mustHex(t, vecSalt2Hex), mustHex(t, vecShareNonce2Hex),
		mustHex(t, vecSalt3Hex), mustHex(t, vecShareNonce3Hex),
	)
	arts, err := createWith(secret, passes, bytes.NewReader(rngBytes), deriveWrappingKey)
	if err != nil {
		t.Fatalf("createWith(real scrypt): %v", err)
	}
	wantJSON := [3]string{vecArtifact1JSON, vecArtifact2JSON, vecArtifact3JSON}
	wantSHA := [3]string{vecArtifact1SHA, vecArtifact2SHA, vecArtifact3SHA}
	for i := 0; i < 3; i++ {
		if string(arts[i]) != wantJSON[i] {
			t.Fatalf("artifact %d mismatch:\n got: %s\nwant: %s", i+1, arts[i], wantJSON[i])
		}
		sum := sha256Hex(arts[i])
		if sum != wantSHA[i] {
			t.Fatalf("artifact %d SHA-256 mismatch: got %s want %s", i+1, sum, wantSHA[i])
		}
	}

	// All three artifact pairs unlock to the exact secret under the real scrypt
	// suite through the public API.
	pairs := [][2]int{{0, 1}, {0, 2}, {1, 2}}
	for _, pair := range pairs {
		i, j := pair[0], pair[1]
		got, err := Unlock([2][]byte{arts[i], arts[j]}, [2][]byte{passes[i], passes[j]})
		if err != nil {
			t.Fatalf("Unlock pair %d-%d: %v", i+1, j+1, err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("Unlock pair %d-%d secret mismatch", i+1, j+1)
		}
		zeroBytes(got)
	}
}

// sha256Hex is a tiny test helper.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

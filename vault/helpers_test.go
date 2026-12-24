package vault

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

// Frozen vector values from docs/test-vectors.md (public test values).
const (
	vecVaultIDHex      = "000102030405060708090a0b0c0d0e0f"
	vecDEKHex          = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	vecCoeffHex        = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
	vecPlaintextHex    = "0001024142000aff"
	vecPayloadNonceHex = "101112131415161718191a1b"
	vecPayloadCTHex    = "7dff9a570bc9304c2ae1ce6d16e91176c6fba677dbccb706"
	vecShare1Hex       = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a001"
	vecShare2Hex       = "5b585d5e57545152434045464f4c494a6b686d6e67646162737075767f7c797a02"
	vecShare3Hex       = "fbf9fffdf3f1f7f5ebe9efede3e1e7e5dbd9dfddd3d1d7d5cbc9cfcdc3c1c7c503"
	vecSalt1Hex        = "202122232425262728292a2b2c2d2e2f"
	vecSalt2Hex        = "404142434445464748494a4b4c4d4e4f"
	vecSalt3Hex        = "606162636465666768696a6b6c6d6e6f"
	vecShareNonce1Hex  = "303132333435363738393a3b"
	vecShareNonce2Hex  = "505152535455565758595a5b"
	vecShareNonce3Hex  = "707172737475767778797a7b"
	vecWrapKey1Hex     = "1764c97e55868f605fb725d959558364914ca3ae7bea49b6d2a9faea07fb50e2"
	vecWrapKey2Hex     = "b2d36f5a5fc8453fd0b4c3b648f6533aa73a38099edf335797744f38eae6d386"
	vecWrapKey3Hex     = "97b6b6f36857ba0ef91b0982b581e6a9e386ea7150c33ac3ef9a7b8a0561c71e"
	vecWrapped1B64     = "FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"
	vecWrapped2B64     = "1ASsBpkPWpVd3Dd1EsJj7kugh5OYbEJ5lReb6kFuq1ne4G-j48z9dNnlm31sMyIAtQ"
	vecWrapped3B64     = "CfUqh_bch33C5NB0-Al2b4WZiKHR7m0fjWupXpEy9eQ3ciGp7M5ECRkkoPrd9f3KMw"
	vecArtifact1JSON   = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":1,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}}`
	vecArtifact2JSON   = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":2,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"QEFCQ0RFRkdISUpLTE1OTw","nonce":"UFFSU1RVVldYWVpb","wrapped":"1ASsBpkPWpVd3Dd1EsJj7kugh5OYbEJ5lReb6kFuq1ne4G-j48z9dNnlm31sMyIAtQ"}}`
	vecArtifact3JSON   = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":3,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"YGFiY2RlZmdoaWprbG1ubw","nonce":"cHFyc3R1dnd4eXp7","wrapped":"CfUqh_bch33C5NB0-Al2b4WZiKHR7m0fjWupXpEy9eQ3ciGp7M5ECRkkoPrd9f3KMw"}}`
	vecArtifact1SHA    = "4bc4c9c8ea64a86e03465326dbc082ea973003a104ae30ba7083df945ec90a01"
	vecArtifact2SHA    = "b3f8f25083b79796981998173df9841c0c84dce6b9968fbed79c0b055ad98962"
	vecArtifact3SHA    = "8421b4a7dd4de957c468ec84d631baa01b829ef8711b6d8371054f6e74718839"
)

var (
	vecPass1 = []byte("correct horse battery staple one")
	vecPass2 = []byte("correct horse battery staple two")
	vecPass3 = []byte("correct horse battery staple three")
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func mustHexArray16(t testing.TB, s string) [16]byte {
	t.Helper()
	b := mustHex(t, s)
	var out [16]byte
	copy(out[:], b)
	return out
}

func mustHexArray12(t testing.TB, s string) [12]byte {
	t.Helper()
	b := mustHex(t, s)
	var out [12]byte
	copy(out[:], b)
	return out
}

func patternBytes(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i)
	}
	return out
}

// fastKDF is a deliberately cheap deterministic KDF used only by behavioral
// tests. KAT and full-artifact vector tests always use deriveWrappingKey
// (real scrypt N=2^17, r=8, p=1).
func fastKDF(passphrase, salt []byte) ([]byte, error) {
	h := sha256.New()
	h.Write(passphrase)
	h.Write([]byte{0})
	h.Write(salt)
	return h.Sum(nil), nil
}

func fastArtifacts(t testing.TB, secret []byte, passes [3][]byte) [3][]byte {
	t.Helper()
	rng := bytes.NewReader(patternBytes(512))
	arts, err := createWith(secret, passes, rng, fastKDF)
	if err != nil {
		t.Fatalf("createWith(fastKDF): %v", err)
	}
	return arts
}

func fastArtifactsWithReader(t testing.TB, secret []byte, passes [3][]byte, rng io.Reader) [3][]byte {
	t.Helper()
	arts, err := createWith(secret, passes, rng, fastKDF)
	if err != nil {
		t.Fatalf("createWith(fastKDF): %v", err)
	}
	return arts
}

func mustUnlockFast(t testing.TB, arts [2][]byte, passes [2][]byte) []byte {
	t.Helper()
	pt, err := unlockWith(arts, passes, fastKDF)
	if err != nil {
		t.Fatalf("unlockWith(fastKDF): %v", err)
	}
	return pt
}

func assertErrIs(t testing.TB, err, target error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error wrapping %v, got nil", target)
	}
	if !errors.Is(err, target) {
		t.Fatalf("expected error wrapping %v, got %v", target, err)
	}
}

func assertEqualBytes(t testing.TB, got, want []byte) {
	t.Helper()
	if subtle.ConstantTimeCompare(got, want) != 1 || len(got) != len(want) {
		t.Fatalf("bytes mismatch:\n got: %x\nwant: %x", got, want)
	}
}

type failAfterReader struct {
	data []byte
	pos  int
	// limit is the number of bytes successfully delivered before failure.
	limit int
	err   error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if r.pos >= r.limit {
		return 0, r.err
	}
	n := len(p)
	if remain := r.limit - r.pos; n > remain {
		n = remain
	}
	if remain := len(r.data) - r.pos; n > remain {
		n = remain
	}
	if n <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	copy(p, r.data[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

// capturingKDF wraps a KDF and records every passphrase/salt/derived-key
// slice passed to or returned by it so tests can assert core zeroed owned
// buffers and KDF outputs on return. It stores the slices themselves (not
// copies) to observe in-place clearing.
type capturingKDF struct {
	slices [][]byte
	salts  [][]byte
	keys   [][]byte
	calls  int
	fn     kdfFunc
}

func newCapturingKDF(base kdfFunc) (*capturingKDF, kdfFunc) {
	c := &capturingKDF{fn: base}
	return c, func(passphrase, salt []byte) ([]byte, error) {
		c.calls++
		c.slices = append(c.slices, passphrase)
		c.salts = append(c.salts, salt)
		key, err := c.fn(passphrase, salt)
		if key != nil {
			c.keys = append(c.keys, key)
		}
		return key, err
	}
}

func (c *capturingKDF) assertAllZero(t testing.TB) {
	t.Helper()
	for i, s := range c.slices {
		for j, b := range s {
			if b != 0 {
				t.Fatalf("captured passphrase slice %d byte %d was not zeroed (len=%d)", i, j, len(s))
			}
		}
	}
	// Salts are public values; some captured slices point at value-copied
	// Artifact parameters rather than caller-owned secret buffers, so they are
	// not asserted zero here.
	_ = c.salts
	for i, s := range c.keys {
		for j, b := range s {
			if b != 0 {
				t.Fatalf("captured derived key %d byte %d was not zeroed (len=%d)", i, j, len(s))
			}
		}
	}
}

func (c *capturingKDF) assertNoCalls(t testing.TB) {
	t.Helper()
	if c.calls != 0 {
		t.Fatalf("KDF called %d times, want 0", c.calls)
	}
}

func shiftedPatternBytes(n, offset int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i + offset)
	}
	return out
}

func mustParseArtifact(t testing.TB, data []byte) Artifact {
	t.Helper()
	a, err := ParseArtifact(data)
	if err != nil {
		t.Fatalf("ParseArtifact: %v", err)
	}
	return a
}

func mustMarshalArtifact(t testing.TB, a Artifact) []byte {
	t.Helper()
	b, err := MarshalArtifact(a)
	if err != nil {
		t.Fatalf("MarshalArtifact: %v", err)
	}
	return b
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b...)
}

func assertAllZeroSlice(t testing.TB, b []byte) {
	t.Helper()
	for i, v := range b {
		if v != 0 {
			t.Fatalf("slice byte %d not zeroed: %d", i, v)
		}
	}
}

func artifactsZero(arts [3][]byte) bool {
	for _, a := range arts {
		for _, b := range a {
			if b != 0 {
				return false
			}
		}
	}
	return true
}

func pairOf(arts [3][]byte, i, j int) [2][]byte {
	return [2][]byte{arts[i], arts[j]}
}

func firstTwo(arts [3][]byte) [2][]byte {
	return [2][]byte{arts[0], arts[1]}
}

package vault

import (
	"bytes"
	"errors"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzParseArtifact(f *testing.F) {
	for _, s := range []string{vecArtifact1JSON, vecArtifact2JSON, vecArtifact3JSON, "{}", "[]", "null", "", "{\"format\":null}"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := ParseArtifact(data)
		if err != nil {
			if !errors.Is(err, ErrStructural) {
				t.Fatalf("parser error not ErrStructural: %v", err)
			}
			return
		}
		b, err := MarshalArtifact(a)
		if err != nil {
			t.Fatalf("accepted artifact failed marshal: %v", err)
		}
		a2, err := ParseArtifact(b)
		if err != nil {
			t.Fatalf("marshaled artifact failed parse: %v", err)
		}
		b2, err := MarshalArtifact(a2)
		if err != nil {
			t.Fatalf("re-marshaled artifact failed: %v", err)
		}
		if !bytes.Equal(b, b2) {
			t.Fatalf("artifact roundtrip not stable")
		}
	})
}

func FuzzNormalizePassphrase(f *testing.F) {
	for _, s := range []string{
		"", "a", "correct horse battery staple one",
		string(mustHexRaw("43616665cc812d706173737068726173652dc3a9")),
		string(mustHexRaw("436166c3a92d706173737068726173652dc3a9")),
		"bad\x00control", "bad\ttab", "bad\nline", "bad\u0085c1",
		string(bytes.Repeat([]byte("a"), 512)),
		string(bytes.Repeat([]byte("a"), 513)),
		string(bytes.Repeat([]byte("\u0344"), 124)),
		"invalid\xffutf8", "éééééééééééééé", "ééééééééééééé",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		rawCopy := append([]byte(nil), data...)
		for _, enforce := range []bool{false, true} {
			out, err := NormalizePassphrase(data, enforce)
			if !bytes.Equal(data, rawCopy) {
				t.Fatalf("NormalizePassphrase mutated input")
			}
			if err != nil {
				if !errors.Is(err, ErrPolicy) {
					t.Fatalf("normalization error not ErrPolicy: %v", err)
				}
				if out != nil {
					t.Fatalf("error returned output")
				}
				continue
			}
			if len(out) > MaxPassphraseBytes {
				t.Fatalf("accepted normalized length %d", len(out))
			}
			if !utf8.Valid(out) {
				t.Fatalf("accepted invalid UTF-8 output")
			}
			runes := 0
			for i := 0; i < len(out); {
				r, size := utf8.DecodeRune(out[i:])
				if unicode.IsControl(r) {
					t.Fatalf("accepted control character %U", r)
				}
				runes++
				i += size
			}
			if enforce && runes < MinPassphraseRunes {
				t.Fatalf("new policy accepted %d runes", runes)
			}
			// Output must be fresh and idempotent.
			out2, err := NormalizePassphrase(out, enforce)
			if err != nil {
				t.Fatalf("normalizing accepted output failed: %v", err)
			}
			if !bytes.Equal(out, out2) {
				t.Fatalf("normalization not idempotent")
			}
			if len(out) > 0 && len(out2) > 0 && &out[0] == &out2[0] {
				t.Fatalf("NormalizePassphrase aliased its input")
			}
		}
	})
}

func mustHexRaw(s string) []byte {
	b := make([]byte, len(s)/2)
	for i := 0; i < len(b); i++ {
		hi := hexNibble(s[2*i])
		lo := hexNibble(s[2*i+1])
		b[i] = hi<<4 | lo
	}
	return b
}

func hexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func FuzzShamirCombineAndRoundTrip(f *testing.F) {
	dek := mustHexRaw(vecDEKHex)
	coeff := mustHexRaw(vecCoeffHex)
	f.Add(append(append(append([]byte(nil), dek...), coeff...), 43))
	f.Add(append(append([]byte(nil), dek...), 42))
	f.Add([]byte{1, 2, 3})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) >= 64 {
			dek := data[:32]
			coeff := data[32:64]
			shares, err := splitDEKWithCoefficients(dek, coeff)
			if err != nil {
				t.Fatalf("split valid lengths: %v", err)
			}
			for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
				i, j := pair[0], pair[1]
				got, err := CombineShares(i+1, shares[i][:], j+1, shares[j][:])
				if err != nil {
					t.Fatalf("combine split shares: %v", err)
				}
				if !bytes.Equal(got, dek) {
					t.Fatalf("combine roundtrip mismatch")
				}
			}
		}
		// Arbitrary indices/share shapes must never panic and must either
		// succeed or return the generic authentication error.
		if len(data) >= 2 {
			idx1 := int(data[0])
			idx2 := int(data[1])
			s1 := make([]byte, int(data[0])%40)
			s2 := make([]byte, int(data[1])%40)
			if len(data) > 2 {
				copy(s1, data[2:])
				copy(s2, data[2:])
			}
			if len(data) >= 3 {
				if len(s1) == ShareBytes {
					s1[ShareBytes-1] = byte(idx1)
				}
				if len(s2) == ShareBytes {
					s2[ShareBytes-1] = byte(idx2)
				}
			}
			out, err := CombineShares(idx1, s1, idx2, s2)
			if err != nil {
				if !errors.Is(err, ErrAuthentication) || err.Error() != ErrAuthentication.Error() {
					t.Fatalf("CombineShares malformed error not generic auth: %v", err)
				}
				if out != nil {
					t.Fatalf("CombineShares error returned output")
				}
			}
		}
	})
}

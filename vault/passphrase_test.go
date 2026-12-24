package vault

import (
	"bytes"
	"strings"
	"testing"
)

func TestNormalizePassphraseNFCAndNonAliasing(t *testing.T) {
	nfd := mustHex(t, "43616665cc812d706173737068726173652dc3a9")
	nfc := mustHex(t, "436166c3a92d706173737068726173652dc3a9")

	rawNFD := append([]byte(nil), nfd...)
	rawNFC := append([]byte(nil), nfc...)
	outNFD, err := NormalizePassphrase(rawNFD, true)
	if err != nil {
		t.Fatalf("normalize NFD: %v", err)
	}
	outNFC, err := NormalizePassphrase(rawNFC, true)
	if err != nil {
		t.Fatalf("normalize NFC: %v", err)
	}
	if !bytes.Equal(outNFD, nfc) {
		t.Fatalf("NFD output mismatch:\n got: %x\nwant: %x", outNFD, nfc)
	}
	if !bytes.Equal(outNFC, nfc) {
		t.Fatalf("NFC output mismatch:\n got: %x\nwant: %x", outNFC, nfc)
	}
	// Raw caller inputs remain untouched.
	if !bytes.Equal(rawNFD, nfd) || !bytes.Equal(rawNFC, nfc) {
		t.Fatal("NormalizePassphrase mutated caller input")
	}
	// Output must be fresh and non-aliasing: mutating raw must not alter out.
	if len(outNFC) > 0 && len(rawNFC) > 0 && &outNFC[0] == &rawNFC[0] {
		t.Fatal("NormalizePassphrase aliased already-NFC input")
	}
	rawNFC[0] = 'X'
	if !bytes.Equal(outNFC, nfc) {
		t.Fatal("output aliased raw input")
	}
	// And mutating output must not alter raw.
	rawCopy := append([]byte(nil), nfc...)
	out2, err := NormalizePassphrase(rawCopy, true)
	if err != nil {
		t.Fatal(err)
	}
	out2[0] = 'Y'
	if !bytes.Equal(rawCopy, nfc) {
		t.Fatal("raw input aliased output")
	}
	// Empty input still returns a fresh slice and does not panic.
	empty, err := NormalizePassphrase(nil, false)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty normalize: out=%#v err=%v", empty, err)
	}
}

func TestNormalizePassphrasePolicyBoundaries(t *testing.T) {
	// 13/14/15 code point boundaries; multibyte runes count as one code point.
	for _, tc := range []struct {
		name      string
		runes     int
		multibyte bool
	}{
		{"ascii 13", 13, false},
		{"ascii 14", 14, false},
		{"ascii 15", 15, false},
		{"multibyte 13", 13, true},
		{"multibyte 14", 14, true},
		{"multibyte 15", 15, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw []byte
			if tc.multibyte {
				raw = bytes.Repeat([]byte("é"), tc.runes)
			} else {
				raw = bytes.Repeat([]byte("a"), tc.runes)
			}
			out, err := NormalizePassphrase(raw, false)
			if err != nil {
				t.Fatalf("unlock policy rejected %d runes: %v", tc.runes, err)
			}
			if len(out) != len(raw) {
				t.Fatalf("output length %d", len(out))
			}
			out2, err := NormalizePassphrase(raw, true)
			if tc.runes < MinPassphraseRunes {
				assertErrIs(t, err, ErrPolicy)
				if out2 != nil {
					t.Fatal("failed normalization returned data")
				}
			} else if err != nil {
				t.Fatalf("new policy rejected %d runes: %v", tc.runes, err)
			}
		})
	}

	// One-code-point and short phrases are valid for unlock (no minimum), but
	// empty is rejected only by creation/rotation policy.
	for _, p := range []string{"a", "short", "1234567890123"} {
		out, err := NormalizePassphrase([]byte(p), false)
		if err != nil {
			t.Fatalf("unlock policy rejected %q: %v", p, err)
		}
		if string(out) != p {
			t.Fatalf("unlock normalization altered %q", p)
		}
		if _, err := NormalizePassphrase([]byte(p), true); err == nil {
			t.Fatalf("new policy accepted %q", p)
		}
	}
	if out, err := NormalizePassphrase(nil, true); err == nil || out != nil {
		t.Fatalf("new policy accepted empty: out=%v err=%v", out, err)
	} else {
		assertErrIs(t, err, ErrPolicy)
	}
}

func TestNormalizePassphraseWhitespaceAndControls(t *testing.T) {
	// Spaces, leading/trailing spaces, and non-control Unicode whitespace are
	// significant and preserved exactly.
	spaces := []byte("  correct horse battery staple  ")
	got, err := NormalizePassphrase(spaces, true)
	if err != nil || !bytes.Equal(got, spaces) {
		t.Fatalf("spaces not preserved: %q err=%v", got, err)
	}
	nb := append([]byte("correct"), []byte("\u00a0\u2003")...)
	nb = append(nb, []byte("battery staple")...)
	got, err = NormalizePassphrase(nb, true)
	if err != nil || !bytes.Equal(got, nb) {
		t.Fatalf("non-control whitespace not preserved: %x err=%v", got, err)
	}

	base := []byte("correct horse battery ")
	controls := [][]byte{
		{0x00},
		{'\t'},
		{'\n'},
		{'\r'},
		{0x08},
		{0x7f},
		[]byte("\u0080"),
		[]byte("\u0085"),
		[]byte("\u009f"),
	}
	for _, c := range controls {
		for _, enforce := range []bool{false, true} {
			raw := append(append([]byte(nil), base...), c...)
			raw = append(raw, []byte("staple")...)
			if out, err := NormalizePassphrase(raw, enforce); err == nil {
				t.Fatalf("control %x accepted (enforce=%v): %q", c, enforce, out)
			} else {
				assertErrIs(t, err, ErrPolicy)
			}
		}
	}
}

func TestNormalizePassphraseLengthCaps(t *testing.T) {
	// Raw cap acceptance/rejection.
	ok512 := bytes.Repeat([]byte("a"), 512)
	if out, err := NormalizePassphrase(ok512, true); err != nil || len(out) != 512 {
		t.Fatalf("512-byte raw passphrase: len=%d err=%v", len(out), err)
	}
	over513 := bytes.Repeat([]byte("a"), 513)
	if out, err := NormalizePassphrase(over513, true); err == nil || out != nil {
		t.Fatalf("513-byte raw passphrase accepted")
	} else {
		assertErrIs(t, err, ErrPolicy)
	}
	// Raw input <=512 can normalize to >512 bytes: U+0344 (2 bytes) expands
	// to two combining marks (4 bytes) under NFC.
	expander := []byte("\u0344")
	rawNFC512 := bytes.Repeat(expander, 124) // 248 raw -> exactly 512 bytes NFC
	out, err := NormalizePassphrase(rawNFC512, true)
	if err != nil || len(out) != 512 {
		t.Fatalf("NFC 512-byte boundary: len=%d err=%v", len(out), err)
	}
	rawNFC513 := append(append([]byte(nil), rawNFC512...), 'a') // 249 raw -> exactly 513 bytes NFC
	if out, err := NormalizePassphrase(rawNFC513, true); err == nil || out != nil {
		t.Fatalf("NFC 513 accepted (len=%d)", len(out))
	} else {
		assertErrIs(t, err, ErrPolicy)
	}
	rawNFC516 := bytes.Repeat(expander, 125) // 250 raw -> 516 bytes NFC
	if out, err := NormalizePassphrase(rawNFC516, true); err == nil || out != nil {
		t.Fatalf("NFC >512 accepted (len=%d)", len(out))
	} else {
		assertErrIs(t, err, ErrPolicy)
	}
}

func TestNormalizePassphraseInvalidUTF8(t *testing.T) {
	cases := [][]byte{
		{0xff},
		{'a', 0xc3},
		{0xc0, 0xaf},
		{0xed, 0xa0, 0x80},
		{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 0x80},
	}
	for _, raw := range cases {
		for _, enforce := range []bool{false, true} {
			if out, err := NormalizePassphrase(raw, enforce); err == nil {
				t.Fatalf("invalid UTF-8 %x accepted: %q", raw, out)
			} else {
				assertErrIs(t, err, ErrPolicy)
			}
		}
	}
}

func TestNormalizePassphraseErrorsDoNotContainInput(t *testing.T) {
	token := []byte("TOPSECRETPHRASE")
	raw := append(append([]byte(nil), token...), 0x00)
	_, err := NormalizePassphrase(raw, true)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), string(token)) {
		t.Fatalf("error leaked passphrase bytes: %q", err.Error())
	}
}

func TestZeroBytesClears(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5}
	orig := b
	zeroBytes(b)
	for i, v := range orig {
		if v != 0 {
			t.Fatalf("byte %d not cleared: %d", i, v)
		}
	}
}

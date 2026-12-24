package vault

import (
	"crypto/subtle"
	"fmt"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// NormalizePassphrase validates raw passphrase bytes, applies Unicode NFC, and
// returns a freshly allocated normalized slice that never aliases raw. The
// caller retains ownership of raw and must zero the returned slice when done.
//
// Validation always enforces the v1 hard caps (raw and NFC <=512 bytes), valid
// UTF-8, and no Unicode control characters. When enforceNewPolicy is true the
// creation/rotation minimum of 14 Unicode code points is also enforced.
// Whitespace, including leading/trailing spaces and non-control Unicode space
// separators, is preserved exactly. No secret or passphrase bytes are ever
// converted to a Go string.
func NormalizePassphrase(raw []byte, enforceNewPolicy bool) ([]byte, error) {
	if len(raw) > MaxRawPassphraseBytes {
		return nil, fmt.Errorf("%w: raw passphrase exceeds %d bytes", ErrPolicy, MaxRawPassphraseBytes)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: passphrase is not valid UTF-8", ErrPolicy)
	}

	normalized := norm.NFC.Bytes(raw)
	out := make([]byte, len(normalized))
	copy(out, normalized)
	// x/text may return raw unchanged when it is already NFC. Ensure the
	// returned buffer is fresh and clear any separate normalization allocation.
	if len(normalized) > 0 && (len(raw) == 0 || &normalized[0] != &raw[0]) {
		zeroBytes(normalized)
	}

	fail := func(err error) ([]byte, error) {
		zeroBytes(out)
		return nil, err
	}

	if len(out) > MaxPassphraseBytes {
		return fail(fmt.Errorf("%w: normalized passphrase exceeds %d bytes", ErrPolicy, MaxPassphraseBytes))
	}
	if !utf8.Valid(out) {
		return fail(fmt.Errorf("%w: normalized passphrase is not valid UTF-8", ErrPolicy))
	}

	runes := 0
	for i := 0; i < len(out); {
		r, size := utf8.DecodeRune(out[i:])
		if r == utf8.RuneError && size == 1 {
			return fail(fmt.Errorf("%w: normalized passphrase is not valid UTF-8", ErrPolicy))
		}
		if unicode.IsControl(r) {
			return fail(fmt.Errorf("%w: passphrase contains a control character", ErrPolicy))
		}
		runes++
		i += size
	}
	if enforceNewPolicy && runes < MinPassphraseRunes {
		return fail(fmt.Errorf("%w: passphrase must contain at least %d Unicode code points", ErrPolicy, MinPassphraseRunes))
	}
	return out, nil
}

// equalBytesCT compares two byte slices using constant-time equality when
// lengths match; different lengths are treated as distinct. It is used for
// passphrase distinctness, rotation reuse checks, and secret verification.
func equalBytesCT(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// validateNewPassphrases enforces pairwise distinctness among the three
// normalized new passphrases and, when haveOld is true, distinctness from both
// old normalized passphrases entered during rotation.
func validateNewPassphrases(newNorm [3][]byte, oldNorm [2][]byte, haveOld bool) error {
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			if equalBytesCT(newNorm[i], newNorm[j]) {
				return fmt.Errorf("%w: passphrases for members %d and %d must be distinct", ErrPolicy, i+1, j+1)
			}
		}
	}
	if haveOld {
		for i := 0; i < 3; i++ {
			for j := 0; j < 2; j++ {
				if equalBytesCT(newNorm[i], oldNorm[j]) {
					return fmt.Errorf("%w: new passphrase for member %d must differ from the old passphrases", ErrPolicy, i+1)
				}
			}
		}
	}
	return nil
}

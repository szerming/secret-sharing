package vault

import (
	"crypto/rand"
	"fmt"
	"io"
)

// gfMul multiplies two elements of GF(2^8) modulo 0x11B using a fixed eight
// iteration bit loop with masked reduction. There are no secret-dependent
// branches or memory lookups.
func gfMul(a, b byte) byte {
	var product byte
	for i := 0; i < 8; i++ {
		mask := byte(-(b & 1))
		product ^= a & mask
		hi := byte(-(a >> 7))
		a = (a << 1) ^ (0x1b & hi)
		b >>= 1
	}
	return product
}

// gfInv returns a^254 = a^-1 in GF(2^8) for nonzero a (and 0 for a == 0).
// The fixed exponent product is branch-free with no secret-indexed tables.
func gfInv(a byte) byte {
	r := byte(1)
	p := gfMul(a, a) // a^2
	for i := 0; i < 7; i++ {
		r = gfMul(r, p)
		p = gfMul(p, p)
	}
	return r
}

// gfDiv returns a / b in GF(2^8). Callers guarantee b != 0.
func gfDiv(a, b byte) byte {
	return gfMul(a, gfInv(b))
}

// splitDEKWithCoefficients derives the three fixed-x shares from a 32-byte DEK
// and a 32-byte degree-1 coefficient vector without reading randomness.
func splitDEKWithCoefficients(dek, coeff []byte) ([3][ShareBytes]byte, error) {
	var shares [3][ShareBytes]byte
	if len(dek) != ScryptKeyLen {
		return shares, fmt.Errorf("%w: DEK must be %d bytes", ErrUsage, ScryptKeyLen)
	}
	if len(coeff) != ScryptKeyLen {
		return shares, fmt.Errorf("%w: coefficient vector must be %d bytes", ErrUsage, ScryptKeyLen)
	}
	for i := 0; i < 3; i++ {
		x := byte(i + 1)
		for j := 0; j < ScryptKeyLen; j++ {
			shares[i][j] = gfMul(coeff[j], x) ^ dek[j]
		}
		shares[i][ScryptKeyLen] = x
	}
	return shares, nil
}

// splitDEK reads 32 random coefficient bytes and splits dek into three 33-byte
// fixed-x shares (x=1,2,3). Randomness failures abort fail-closed.
func splitDEK(dek []byte, rng io.Reader) ([3][ShareBytes]byte, error) {
	var shares [3][ShareBytes]byte
	if len(dek) != ScryptKeyLen {
		return shares, fmt.Errorf("%w: DEK must be %d bytes", ErrUsage, ScryptKeyLen)
	}
	var coeff [ScryptKeyLen]byte
	defer zeroBytes(coeff[:])
	if err := readRandom(rng, coeff[:]); err != nil {
		return shares, err
	}
	shares, err := splitDEKWithCoefficients(dek, coeff[:])
	if err != nil {
		for i := range shares {
			zeroBytes(shares[i][:])
		}
		return [3][ShareBytes]byte{}, err
	}
	return shares, nil
}

// SplitDEK splits a 32-byte DEK into three v1 Shamir shares using fresh
// crypto/rand coefficients. Each returned share is 33 bytes: y[32] || x with
// x equal to the member index 1, 2, or 3.
func SplitDEK(dek []byte) ([3][ShareBytes]byte, error) {
	return splitDEK(dek, rand.Reader)
}

// combineShares recovers the 32-byte DEK from exactly two authenticated shares
// with fixed member indices. All validation failures return ErrAuthentication
// with the generic post-prompt message.
func combineShares(idx1 int, share1 []byte, idx2 int, share2 []byte) ([]byte, error) {
	if idx1 < 1 || idx1 > 3 || idx2 < 1 || idx2 > 3 {
		return nil, ErrAuthentication
	}
	if idx1 == idx2 {
		return nil, ErrAuthentication
	}
	if len(share1) != ShareBytes || len(share2) != ShareBytes {
		return nil, ErrAuthentication
	}
	if int(share1[ScryptKeyLen]) != idx1 || int(share2[ScryptKeyLen]) != idx2 {
		return nil, ErrAuthentication
	}
	c1 := gfDiv(byte(idx2), byte(idx1^idx2))
	c2 := gfDiv(byte(idx1), byte(idx1^idx2))
	out := make([]byte, ScryptKeyLen)
	for j := 0; j < ScryptKeyLen; j++ {
		out[j] = gfMul(share1[j], c1) ^ gfMul(share2[j], c2)
	}
	return out, nil
}

// CombineShares combines exactly two authenticated member shares using
// Lagrange interpolation at x=0 over GF(2^8). Both shares must be 33 bytes
// with x tags equal to their provided member indices in 1..3; indices must be
// distinct. Malformed, duplicate, zero-x, or mismatched inputs fail closed
// with ErrAuthentication and the generic message.
func CombineShares(idx1 int, share1 []byte, idx2 int, share2 []byte) ([]byte, error) {
	return combineShares(idx1, share1, idx2, share2)
}

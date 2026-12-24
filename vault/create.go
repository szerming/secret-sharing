package vault

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Create encrypts secret under a fresh DEK, splits the DEK 3-of-2 with the
// in-tree fixed-x Shamir scheme, wraps each share with a fresh salt/nonce and
// a scrypt key derived from the three normalized passphrases, verifies all
// three 2-of-3 pairs in memory, and returns the three serialized v1 member
// artifacts. It performs no file I/O. Input slices remain caller-owned and are
// never mutated or zeroed by core.
func Create(secret []byte, passphrases [3][]byte) ([3][]byte, error) {
	return createWith(secret, passphrases, rand.Reader, deriveWrappingKey)
}

// createWith is the unexported randomness/KDF seam used by tests. Production
// callers always reach it through Create with crypto/rand.Reader and scrypt.
func createWith(secret []byte, passphrases [3][]byte, rng io.Reader, derive kdfFunc) ([3][]byte, error) {
	return createWithHooks(secret, passphrases, rng, derive, nil)
}

func createWithHooks(secret []byte, passphrases [3][]byte, rng io.Reader, derive kdfFunc, hooks *cryptoHooks) (out [3][]byte, retErr error) {
	if len(secret) < 1 || len(secret) > MaxSecretBytes {
		return out, fmt.Errorf("%w: secret must be 1..%d bytes", ErrUsage, MaxSecretBytes)
	}
	if derive == nil {
		return out, fmt.Errorf("%w: key derivation function is nil", ErrUsage)
	}
	secretCopy := make([]byte, len(secret))
	copy(secretCopy, secret)

	var norm [3][]byte
	defer func() {
		zeroBytes(secretCopy)
		for i := range norm {
			zeroBytes(norm[i])
		}
		if retErr != nil {
			for i := range out {
				zeroBytes(out[i])
			}
		}
	}()

	for i := 0; i < 3; i++ {
		n, err := NormalizePassphrase(passphrases[i], true)
		if err != nil {
			return out, err
		}
		norm[i] = n
	}
	if err := validateNewPassphrases(norm, [2][]byte{}, false); err != nil {
		return out, err
	}

	var vaultID [VaultIDBytes]byte
	if err := readRandom(rng, vaultID[:]); err != nil {
		return out, err
	}
	arts, err := buildArtifactsWithHooks(secretCopy, norm, vaultID, 1, rng, derive, hooks)
	if err != nil {
		return out, err
	}
	out = arts
	return out, nil
}

// buildArtifacts creates, serializes, strictly re-parses, and verifies a full
// generation of three artifacts for an already normalized passphrase set.
// Passphrase slices and secret are borrowed read-only; all buffers owned by
// this function are zeroed on every return path.
func buildArtifacts(secret []byte, norm [3][]byte, vaultID [VaultIDBytes]byte, generation uint64, rng io.Reader, derive kdfFunc) ([3][]byte, error) {
	return buildArtifactsWithHooks(secret, norm, vaultID, generation, rng, derive, nil)
}

func buildArtifactsWithHooks(secret []byte, norm [3][]byte, vaultID [VaultIDBytes]byte, generation uint64, rng io.Reader, derive kdfFunc, hooks *cryptoHooks) (out [3][]byte, retErr error) {
	h := hooks.withDefaults()
	var dek [ScryptKeyLen]byte
	var payloadNonce [NonceBytes]byte
	var payloadCT []byte
	var shares [3][ShareBytes]byte
	var salts [3][SaltBytes]byte
	var snonces [3][NonceBytes]byte
	var wrapped [3][WrappedShareBytes]byte
	var parsed [3]Artifact

	defer func() {
		zeroBytes(dek[:])
		zeroBytes(payloadNonce[:])
		zeroBytes(payloadCT)
		for i := range shares {
			zeroBytes(shares[i][:])
		}
		for i := range salts {
			zeroBytes(salts[i][:])
		}
		for i := range snonces {
			zeroBytes(snonces[i][:])
		}
		for i := range wrapped {
			zeroBytes(wrapped[i][:])
		}
		for i := range parsed {
			zeroArtifact(&parsed[i])
		}
		if retErr != nil {
			for i := range out {
				zeroBytes(out[i])
			}
		}
	}()

	if err := readRandom(rng, dek[:]); err != nil {
		return out, err
	}
	if err := readRandom(rng, payloadNonce[:]); err != nil {
		return out, err
	}
	payloadAAD := aadPayload(vaultID, generation)
	ct, err := h.seal(dek[:], payloadNonce[:], secret, payloadAAD)
	zeroBytes(payloadAAD)
	if err != nil {
		// Defensive: a custom/injected seal hook could return partial output
		// alongside an error; never leave such a buffer unzeroed.
		zeroBytes(ct)
		return out, fmt.Errorf("%w: payload encryption failed: %w", ErrVerify, err)
	}
	payloadCT = ct

	sh, err := splitDEK(dek[:], rng)
	if err != nil {
		return out, err
	}
	shares = sh

	for i := 0; i < 3; i++ {
		memberIndex := i + 1
		if err := readRandom(rng, salts[i][:]); err != nil {
			return out, err
		}
		shareAAD := aadShare(vaultID, generation, memberIndex)
		err := wrapShareWithSeal(shares[i][:], norm[i], salts[i][:], rng, shareAAD, &snonces[i], &wrapped[i], derive, h.seal)
		zeroBytes(shareAAD)
		if err != nil {
			return out, err
		}
	}

	for i := 0; i < 3; i++ {
		art := Artifact{
			Format:      FormatV1,
			VaultID:     vaultID,
			Generation:  generation,
			MemberIndex: i + 1,
			Payload: Payload{
				Nonce:      payloadNonce,
				Ciphertext: payloadCT,
			},
			MemberShare: MemberShare{
				Salt:    salts[i],
				Nonce:   snonces[i],
				Wrapped: wrapped[i],
			},
		}
		b, err := MarshalArtifact(art)
		if err != nil {
			return out, fmt.Errorf("%w: %w", ErrVerify, err)
		}
		out[i] = b
	}

	for i := 0; i < 3; i++ {
		a, err := ParseArtifact(out[i])
		if err != nil {
			return out, fmt.Errorf("%w: re-parse failed: %v", ErrVerify, err)
		}
		parsed[i] = a
	}

	pairs := [3][2]int{{0, 1}, {0, 2}, {1, 2}}
	for _, pair := range pairs {
		pt, err := decryptPairNormWithOpen(parsed[pair[0]], parsed[pair[1]], norm[pair[0]], norm[pair[1]], derive, h.open)
		if err != nil {
			if errors.Is(err, ErrIO) {
				return out, err
			}
			return out, fmt.Errorf("%w: pre-write verification failed", ErrVerify)
		}
		match := equalBytesCT(pt, secret)
		zeroBytes(pt)
		if !match {
			return out, fmt.Errorf("%w: pre-write verification mismatch", ErrVerify)
		}
	}
	return out, nil
}

// wrapShare derives one wrapping key, reads a fresh share nonce, seals share,
// and zeroes the derived key immediately after use.
func wrapShare(share, passNorm, salt []byte, rng io.Reader, aad []byte, nonceOut *[NonceBytes]byte, wrappedOut *[WrappedShareBytes]byte, derive kdfFunc) error {
	return wrapShareWithSeal(share, passNorm, salt, rng, aad, nonceOut, wrappedOut, derive, sealAESGCM)
}

func wrapShareWithSeal(share, passNorm, salt []byte, rng io.Reader, aad []byte, nonceOut *[NonceBytes]byte, wrappedOut *[WrappedShareBytes]byte, derive kdfFunc, seal func(key, nonce, plaintext, aad []byte) ([]byte, error)) error {
	key, err := derive(passNorm, salt)
	if err != nil {
		if key != nil {
			zeroBytes(key)
		}
		return fmt.Errorf("%w: key derivation failed: %w", ErrIO, err)
	}
	defer releaseDerivedKey(key)
	if len(key) != ScryptKeyLen {
		return fmt.Errorf("%w: key derivation returned %d bytes", ErrVerify, len(key))
	}
	if err := readRandom(rng, nonceOut[:]); err != nil {
		return err
	}
	sealed, err := seal(key, nonceOut[:], share, aad)
	// Defensive: zero any non-nil output even when a custom/injected seal hook
	// also returns an error (production sealAESGCM returns nil on error).
	defer zeroBytes(sealed)
	if err != nil {
		return fmt.Errorf("%w: share wrap failed: %w", ErrVerify, err)
	}
	if len(sealed) != WrappedShareBytes {
		return fmt.Errorf("%w: wrapped share length %d", ErrVerify, len(sealed))
	}
	copy(wrappedOut[:], sealed)
	return nil
}

// decryptPairNorm validates a pair structurally, unwraps both shares using
// already normalized passphrases, combines them, and decrypts the payload.
func decryptPairNorm(a1, a2 Artifact, pass1Norm, pass2Norm []byte, derive kdfFunc) ([]byte, error) {
	return decryptPairNormWithOpen(a1, a2, pass1Norm, pass2Norm, derive, openAESGCM)
}

func decryptPairNormWithOpen(a1, a2 Artifact, pass1Norm, pass2Norm []byte, derive kdfFunc, open func(key, nonce, ciphertext, aad []byte) ([]byte, error)) ([]byte, error) {
	if err := validatePair(a1, a2); err != nil {
		return nil, err
	}
	share1, err := unwrapShareNormWithOpen(a1, pass1Norm, derive, open)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(share1)
	share2, err := unwrapShareNormWithOpen(a2, pass2Norm, derive, open)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(share2)
	return combineAndDecryptWithOpen(a1, share1, a2, share2, open)
}

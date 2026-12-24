package vault

import (
	"bytes"
	"errors"
	"fmt"
)

// validatePair performs the pre-prompt structural matching checks for two
// parsed artifacts. All errors wrap ErrStructural and contain no secret data.
func validatePair(a, b Artifact) error {
	if a.MemberIndex < 1 || a.MemberIndex > 3 {
		return fmt.Errorf("%w: member_index must be 1..3", ErrStructural)
	}
	if b.MemberIndex < 1 || b.MemberIndex > 3 {
		return fmt.Errorf("%w: member_index must be 1..3", ErrStructural)
	}
	if a.MemberIndex == b.MemberIndex {
		return fmt.Errorf("%w: duplicate member_index %d", ErrStructural, a.MemberIndex)
	}
	if a.VaultID != b.VaultID {
		return fmt.Errorf("%w: vault_id mismatch between artifacts", ErrStructural)
	}
	if a.Generation != b.Generation {
		return fmt.Errorf("%w: generation mismatch between artifacts", ErrStructural)
	}
	if a.Payload.Nonce != b.Payload.Nonce {
		return fmt.Errorf("%w: payload nonce mismatch between artifacts", ErrStructural)
	}
	if !bytes.Equal(a.Payload.Ciphertext, b.Payload.Ciphertext) {
		return fmt.Errorf("%w: payload ciphertext mismatch between artifacts", ErrStructural)
	}
	return nil
}

// parsePair parses and structurally validates exactly two artifacts. On error
// any locally decoded buffers are cleared.
func parsePair(artifacts [2][]byte) (a, b Artifact, err error) {
	a, err = ParseArtifact(artifacts[0])
	if err != nil {
		return Artifact{}, Artifact{}, err
	}
	b, err = ParseArtifact(artifacts[1])
	if err != nil {
		zeroArtifact(&a)
		return Artifact{}, Artifact{}, err
	}
	if err := validatePair(a, b); err != nil {
		zeroArtifact(&a)
		zeroArtifact(&b)
		return Artifact{}, Artifact{}, err
	}
	return a, b, nil
}

// unwrapShareNorm derives the wrapping key for an artifact from an already
// normalized passphrase, opens the wrapped share with the share AAD, and
// clears the derived key. Authentication failures return ErrAuthentication
// directly; KDF/operational failures preserve their typed classification.
func unwrapShareNorm(a Artifact, passNorm []byte, derive kdfFunc) ([]byte, error) {
	return unwrapShareNormWithOpen(a, passNorm, derive, openAESGCM)
}

func unwrapShareNormWithOpen(a Artifact, passNorm []byte, derive kdfFunc, open func(key, nonce, ciphertext, aad []byte) ([]byte, error)) ([]byte, error) {
	key, err := derive(passNorm, a.MemberShare.Salt[:])
	if err != nil {
		if key != nil {
			zeroBytes(key)
		}
		return nil, fmt.Errorf("%w: key derivation failed: %w", ErrIO, err)
	}
	defer releaseDerivedKey(key)
	if len(key) != ScryptKeyLen {
		return nil, fmt.Errorf("%w: key derivation returned %d bytes", ErrVerify, len(key))
	}
	shareAAD := aadShare(a.VaultID, a.Generation, a.MemberIndex)
	defer zeroBytes(shareAAD)
	share, err := open(key, a.MemberShare.Nonce[:], a.MemberShare.Wrapped[:], shareAAD)
	if err != nil {
		// Defensive: a custom/injected open hook could return partial output
		// alongside an error; never leave such a buffer unzeroed.
		zeroBytes(share)
		return nil, ErrAuthentication
	}
	return share, nil
}

// combineAndDecrypt combines two authenticated shares and decrypts the payload.
// All post-unwrap failures (malformed share, duplicate/zero x, index mismatch,
// payload authentication or length) return ErrAuthentication directly.
func combineAndDecrypt(a1 Artifact, share1 []byte, a2 Artifact, share2 []byte) ([]byte, error) {
	return combineAndDecryptWithOpen(a1, share1, a2, share2, openAESGCM)
}

func combineAndDecryptWithOpen(a1 Artifact, share1 []byte, a2 Artifact, share2 []byte, open func(key, nonce, ciphertext, aad []byte) ([]byte, error)) ([]byte, error) {
	dek, err := combineShares(a1.MemberIndex, share1, a2.MemberIndex, share2)
	if err != nil {
		return nil, ErrAuthentication
	}
	defer zeroBytes(dek)
	payloadAAD := aadPayload(a1.VaultID, a1.Generation)
	defer zeroBytes(payloadAAD)
	pt, err := open(dek, a1.Payload.Nonce[:], a1.Payload.Ciphertext, payloadAAD)
	if err != nil {
		// Defensive: a custom/injected open hook could return partial output
		// alongside an error; never leave such a buffer unzeroed.
		zeroBytes(pt)
		return nil, ErrAuthentication
	}
	if len(pt) < 1 || len(pt) > MaxSecretBytes {
		zeroBytes(pt)
		return nil, ErrAuthentication
	}
	return pt, nil
}

// Unlock is the convenience in-memory helper for tests and pre-write
// verification. Passphrases are positional with respect to artifacts, are
// caller-owned and never mutated/zeroed, and only one attempt per member is
// performed. Structural errors occur before normalization or decryption; all
// post-prompt failures are ErrAuthentication or typed policy/IO errors.
func Unlock(artifacts [2][]byte, passphrases [2][]byte) ([]byte, error) {
	return unlockWith(artifacts, passphrases, deriveWrappingKey)
}

func unlockWith(artifacts [2][]byte, passphrases [2][]byte, derive kdfFunc) ([]byte, error) {
	return unlockWithHooks(artifacts, passphrases, derive, nil)
}

func unlockWithHooks(artifacts [2][]byte, passphrases [2][]byte, derive kdfFunc, hooks *cryptoHooks) ([]byte, error) {
	h := hooks.withDefaults()
	a, b, err := parsePair(artifacts)
	if err != nil {
		return nil, err
	}
	defer zeroArtifact(&a)
	defer zeroArtifact(&b)

	p := [2][]byte{passphrases[0], passphrases[1]}
	if b.MemberIndex < a.MemberIndex {
		a, b = b, a
		p[0], p[1] = p[1], p[0]
	}

	var norm [2][]byte
	var shares [2][]byte
	defer func() {
		zeroBytes(norm[0])
		zeroBytes(norm[1])
		zeroBytes(shares[0])
		zeroBytes(shares[1])
	}()
	// Normalize and unwrap each member sequentially so error precedence matches
	// UnlockWithPrompter (a policy error on member 2 is not surfaced before a
	// member-1 authentication failure).
	arts := [2]Artifact{a, b}
	for i := 0; i < 2; i++ {
		n, err := NormalizePassphrase(p[i], false)
		if err != nil {
			return nil, err
		}
		norm[i] = n
		share, err := unwrapShareNormWithOpen(arts[i], norm[i], derive, h.open)
		if err != nil {
			return nil, err
		}
		shares[i] = share
	}
	return combineAndDecryptWithOpen(a, shares[0], b, shares[1], h.open)
}

// UnlockWithPrompter performs the full unlock contract: strict structural
// validation of both artifacts before any prompt, sorting by member index,
// up to three hidden-passphrase attempts per member via ask(memberIndex,
// attempt), unwrapping both shares, combining, and decrypting the payload.
// The passphrase slice returned by ask has its ownership transferred to core
// and is zeroed after normalization/use on every path. A retry occurs only on
// wrapped-share authentication failure; prompt errors and policy rejections
// abort immediately. All post-prompt authentication/combine/payload failures
// return ErrAuthentication and no plaintext.
func UnlockWithPrompter(artifacts [2][]byte, ask func(memberIndex, attempt int) ([]byte, error)) ([]byte, error) {
	return unlockWithPrompter(artifacts, ask, deriveWrappingKey)
}

func unlockWithPrompter(artifacts [2][]byte, ask func(memberIndex, attempt int) ([]byte, error), derive kdfFunc) ([]byte, error) {
	return unlockWithPrompterHooks(artifacts, ask, derive, nil)
}

func unlockWithPrompterHooks(artifacts [2][]byte, ask func(memberIndex, attempt int) ([]byte, error), derive kdfFunc, hooks *cryptoHooks) ([]byte, error) {
	h := hooks.withDefaults()
	a, b, err := parsePair(artifacts)
	if err != nil {
		return nil, err
	}
	defer zeroArtifact(&a)
	defer zeroArtifact(&b)
	if ask == nil {
		return nil, fmt.Errorf("%w: prompt callback is nil", ErrUsage)
	}

	if b.MemberIndex < a.MemberIndex {
		a, b = b, a
	}
	arts := [2]Artifact{a, b}

	var shares [2][]byte
	defer func() {
		zeroBytes(shares[0])
		zeroBytes(shares[1])
	}()

	for pos := 0; pos < 2; pos++ {
		art := arts[pos]
		memberIndex := art.MemberIndex
		var got []byte
		for attempt := 1; attempt <= 3; attempt++ {
			raw, askErr := ask(memberIndex, attempt)
			if askErr != nil {
				if raw != nil {
					zeroBytes(raw)
				}
				return nil, fmt.Errorf("%w: prompt failed: %w", ErrIO, askErr)
			}
			norm, normErr := NormalizePassphrase(raw, false)
			zeroBytes(raw)
			if normErr != nil {
				return nil, normErr
			}
			share, unwrapErr := unwrapShareNormWithOpen(art, norm, derive, h.open)
			zeroBytes(norm)
			if unwrapErr == nil {
				got = share
				break
			}
			zeroBytes(share)
			if errors.Is(unwrapErr, ErrAuthentication) {
				if attempt == 3 {
					return nil, ErrAuthentication
				}
				continue
			}
			return nil, unwrapErr
		}
		shares[pos] = got
	}
	if shares[0] == nil || shares[1] == nil {
		return nil, ErrAuthentication
	}
	return combineAndDecryptWithOpen(arts[0], shares[0], arts[1], shares[1], h.open)
}

// ValidatePair performs the pre-prompt structural matching validation for two
// parsed artifacts: distinct member indices in 1..3, matching vault ID and
// generation, and byte-identical payload nonce and ciphertext. All failures
// wrap ErrStructural and occur before any passphrase prompt or key derivation.
func ValidatePair(a, b Artifact) error {
	return validatePair(a, b)
}

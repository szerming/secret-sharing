package vault

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Rotate is the in-memory rotation helper for explicit old/new passphrases. It
// validates the old pair before any key derivation, unwraps both old shares,
// rejects generation uint64 max, enforces new-passphrase policy (including
// distinctness from both old normalized passphrases), generates fresh
// generation+1 artifacts with the same vault ID, and verifies all three pairs
// before returning serialized artifacts. Direct input slices remain
// caller-owned and are never mutated/zeroed.
func Rotate(oldArtifacts [2][]byte, oldPassphrases [2][]byte, newPassphrases [3][]byte) ([3][]byte, error) {
	return rotateWith(oldArtifacts, oldPassphrases, newPassphrases, rand.Reader, deriveWrappingKey)
}

func rotateWith(oldArtifacts [2][]byte, oldPassphrases [2][]byte, newPassphrases [3][]byte, rng io.Reader, derive kdfFunc) ([3][]byte, error) {
	return rotateWithHooks(oldArtifacts, oldPassphrases, newPassphrases, rng, derive, nil)
}

func rotateWithHooks(oldArtifacts [2][]byte, oldPassphrases [2][]byte, newPassphrases [3][]byte, rng io.Reader, derive kdfFunc, hooks *cryptoHooks) (out [3][]byte, retErr error) {
	h := hooks.withDefaults()
	a, b, err := parsePair(oldArtifacts)
	if err != nil {
		return out, err
	}
	var arts [2]Artifact = [2]Artifact{a, b}
	defer func() {
		zeroArtifact(&arts[0])
		zeroArtifact(&arts[1])
	}()
	if arts[0].Generation == MaxGeneration {
		return out, fmt.Errorf("%w: generation cannot be incremented beyond uint64 max", ErrStructural)
	}

	oldP := [2][]byte{oldPassphrases[0], oldPassphrases[1]}
	if arts[1].MemberIndex < arts[0].MemberIndex {
		arts[0], arts[1] = arts[1], arts[0]
		oldP[0], oldP[1] = oldP[1], oldP[0]
	}

	var oldNorm [2][]byte
	var newNorm [3][]byte
	var shares [2][]byte
	var secret []byte
	defer func() {
		for i := range oldNorm {
			zeroBytes(oldNorm[i])
		}
		for i := range newNorm {
			zeroBytes(newNorm[i])
		}
		for i := range shares {
			zeroBytes(shares[i])
		}
		zeroBytes(secret)
		if retErr != nil {
			for i := range out {
				zeroBytes(out[i])
			}
		}
	}()

	for i := 0; i < 2; i++ {
		n, err := NormalizePassphrase(oldP[i], false)
		if err != nil {
			return out, err
		}
		oldNorm[i] = n
	}
	for i := 0; i < 2; i++ {
		share, err := unwrapShareNormWithOpen(arts[i], oldNorm[i], derive, h.open)
		if err != nil {
			return out, err
		}
		shares[i] = share
	}
	secret, err = combineAndDecryptWithOpen(arts[0], shares[0], arts[1], shares[1], h.open)
	if err != nil {
		return out, err
	}

	for i := 0; i < 3; i++ {
		n, err := NormalizePassphrase(newPassphrases[i], true)
		if err != nil {
			return out, err
		}
		newNorm[i] = n
	}
	if err := validateNewPassphrases(newNorm, oldNorm, true); err != nil {
		return out, err
	}
	// Old normalized phrases are retained only until reuse checks finish.
	for i := range oldNorm {
		zeroBytes(oldNorm[i])
		oldNorm[i] = nil
	}

	res, err := buildArtifactsWithHooks(secret, newNorm, arts[0].VaultID, arts[0].Generation+1, rng, derive, hooks)
	if err != nil {
		return out, err
	}
	out = res
	return out, nil
}

// RotateWithPrompter is the CLI rotation path. It validates the old pair and
// checks generation overflow before prompting, prompts old passphrases with
// the same three-attempt retry semantics as UnlockWithPrompter, then calls
// askNew(1), askNew(2), askNew(3) once each in index order. Callback slices
// have ownership transferred to core and are zeroed on every path. Successful
// old normalized phrases are retained only until the new-passphrase reuse
// checks complete. New artifacts are generated at generation+1 with the same
// vault ID and verified across all three pairs before return.
func RotateWithPrompter(oldArtifacts [2][]byte,
	askOld func(memberIndex, attempt int) ([]byte, error),
	askNew func(memberIndex int) ([]byte, error)) ([3][]byte, error) {
	return rotatePrompterWith(oldArtifacts, askOld, askNew, rand.Reader, deriveWrappingKey)
}

func rotatePrompterWith(oldArtifacts [2][]byte,
	askOld func(memberIndex, attempt int) ([]byte, error),
	askNew func(memberIndex int) ([]byte, error),
	rng io.Reader, derive kdfFunc) ([3][]byte, error) {
	return rotatePrompterWithHooks(oldArtifacts, askOld, askNew, rng, derive, nil)
}

func rotatePrompterWithHooks(oldArtifacts [2][]byte,
	askOld func(memberIndex, attempt int) ([]byte, error),
	askNew func(memberIndex int) ([]byte, error),
	rng io.Reader, derive kdfFunc, hooks *cryptoHooks) (out [3][]byte, retErr error) {
	h := hooks.withDefaults()
	a, b, err := parsePair(oldArtifacts)
	if err != nil {
		return out, err
	}
	var arts [2]Artifact = [2]Artifact{a, b}
	defer func() {
		zeroArtifact(&arts[0])
		zeroArtifact(&arts[1])
	}()
	if arts[0].Generation == MaxGeneration {
		return out, fmt.Errorf("%w: generation cannot be incremented beyond uint64 max", ErrStructural)
	}
	if askOld == nil || askNew == nil {
		return out, fmt.Errorf("%w: prompt callback is nil", ErrUsage)
	}
	if arts[1].MemberIndex < arts[0].MemberIndex {
		arts[0], arts[1] = arts[1], arts[0]
	}

	var oldNorm [2][]byte
	var newNorm [3][]byte
	var shares [2][]byte
	var secret []byte
	defer func() {
		for i := range oldNorm {
			zeroBytes(oldNorm[i])
		}
		for i := range newNorm {
			zeroBytes(newNorm[i])
		}
		for i := range shares {
			zeroBytes(shares[i])
		}
		zeroBytes(secret)
		if retErr != nil {
			for i := range out {
				zeroBytes(out[i])
			}
		}
	}()

	for pos := 0; pos < 2; pos++ {
		art := arts[pos]
		memberIndex := art.MemberIndex
		var gotShare []byte
		var keptNorm []byte
		for attempt := 1; attempt <= 3; attempt++ {
			raw, askErr := askOld(memberIndex, attempt)
			if askErr != nil {
				if raw != nil {
					zeroBytes(raw)
				}
				return out, fmt.Errorf("%w: prompt failed: %w", ErrIO, askErr)
			}
			norm, normErr := NormalizePassphrase(raw, false)
			zeroBytes(raw)
			if normErr != nil {
				return out, normErr
			}
			share, unwrapErr := unwrapShareNormWithOpen(art, norm, derive, h.open)
			if unwrapErr == nil {
				gotShare = share
				keptNorm = norm
				break
			}
			zeroBytes(share)
			zeroBytes(norm)
			if errors.Is(unwrapErr, ErrAuthentication) {
				if attempt == 3 {
					return out, ErrAuthentication
				}
				continue
			}
			return out, unwrapErr
		}
		if gotShare == nil || keptNorm == nil {
			return out, ErrAuthentication
		}
		shares[pos] = gotShare
		oldNorm[pos] = keptNorm
	}

	secret, err = combineAndDecryptWithOpen(arts[0], shares[0], arts[1], shares[1], h.open)
	if err != nil {
		return out, err
	}

	for i := 0; i < 3; i++ {
		raw, askErr := askNew(i + 1)
		if askErr != nil {
			if raw != nil {
				zeroBytes(raw)
			}
			return out, fmt.Errorf("%w: prompt failed: %w", ErrIO, askErr)
		}
		norm, normErr := NormalizePassphrase(raw, true)
		zeroBytes(raw)
		if normErr != nil {
			return out, normErr
		}
		newNorm[i] = norm
	}
	if err := validateNewPassphrases(newNorm, oldNorm, true); err != nil {
		return out, err
	}
	for i := range oldNorm {
		zeroBytes(oldNorm[i])
		oldNorm[i] = nil
	}

	res, err := buildArtifactsWithHooks(secret, newNorm, arts[0].VaultID, arts[0].Generation+1, rng, derive, hooks)
	if err != nil {
		return out, err
	}
	out = res
	return out, nil
}

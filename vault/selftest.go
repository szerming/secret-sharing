package vault

import (
	"errors"
	"fmt"
)

// PairResult reports whether one member pair passed selftest.
type PairResult struct {
	A, B int
	Pass bool
}

// SelfTestResult reports all three pair outcomes in order 1-2, 1-3, 2-3.
type SelfTestResult struct {
	Pairs   [3]PairResult
	AllPass bool
}

// SelfTest validates three artifacts and passphrases, unwraps each member
// share once, decrypts the payload for each pair whose shares unwrapped,
// compares recovered secrets across successful pairs using constant-time
// equality, and returns pair outcomes. Structural errors and passphrase policy
// errors are returned as errors; wrong/unauthenticated passphrases produce
// failed pair results with a nil error. The secret is never returned or logged.
func SelfTest(artifacts [3][]byte, passphrases [3][]byte) (SelfTestResult, error) {
	return selfTestWith(artifacts, passphrases, deriveWrappingKey)
}

func selfTestWith(artifacts [3][]byte, passphrases [3][]byte, derive kdfFunc) (SelfTestResult, error) {
	return selfTestWithHooks(artifacts, passphrases, derive, nil)
}

func selfTestWithHooks(artifacts [3][]byte, passphrases [3][]byte, derive kdfFunc, hooks *cryptoHooks) (result SelfTestResult, retErr error) {
	h := hooks.withDefaults()
	if derive == nil {
		return result, fmt.Errorf("%w: key derivation function is nil", ErrUsage)
	}
	var arts [3]Artifact
	defer func() {
		for i := range arts {
			zeroArtifact(&arts[i])
		}
	}()

	for i := 0; i < 3; i++ {
		a, err := ParseArtifact(artifacts[i])
		if err != nil {
			return result, err
		}
		arts[i] = a
	}
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			if arts[i].MemberIndex == arts[j].MemberIndex {
				return result, fmt.Errorf("%w: duplicate member_index %d", ErrStructural, arts[i].MemberIndex)
			}
		}
	}
	for i := 1; i < 3; i++ {
		if err := validatePair(arts[0], arts[i]); err != nil {
			return result, err
		}
	}

	// Sort artifacts and passphrases by member index so pairs are processed in
	// index order 1..3.
	p := [3][]byte{passphrases[0], passphrases[1], passphrases[2]}
	for i := 1; i < 3; i++ {
		for j := i; j > 0 && arts[j].MemberIndex < arts[j-1].MemberIndex; j-- {
			arts[j], arts[j-1] = arts[j-1], arts[j]
			p[j], p[j-1] = p[j-1], p[j]
		}
	}

	var norm [3][]byte
	var shares [3][]byte
	var plaintexts [3][]byte
	defer func() {
		for i := range norm {
			zeroBytes(norm[i])
		}
		for i := range shares {
			zeroBytes(shares[i])
		}
		for i := range plaintexts {
			zeroBytes(plaintexts[i])
		}
	}()

	for i := 0; i < 3; i++ {
		n, err := NormalizePassphrase(p[i], false)
		if err != nil {
			return result, err
		}
		norm[i] = n
	}

	var unwrapped [3]bool
	for i := 0; i < 3; i++ {
		share, err := unwrapShareNormWithOpen(arts[i], norm[i], derive, h.open)
		zeroBytes(norm[i])
		norm[i] = nil
		if err != nil {
			if errors.Is(err, ErrAuthentication) {
				unwrapped[i] = false
				continue
			}
			return result, err
		}
		shares[i] = share
		unwrapped[i] = true
	}

	pairIdx := [3][2]int{{0, 1}, {0, 2}, {1, 2}}
	for k, pair := range pairIdx {
		i, j := pair[0], pair[1]
		result.Pairs[k] = PairResult{A: i + 1, B: j + 1}
		if !unwrapped[i] || !unwrapped[j] {
			continue
		}
		pt, err := combineAndDecryptWithOpen(arts[i], shares[i], arts[j], shares[j], h.open)
		if err != nil {
			if errors.Is(err, ErrAuthentication) {
				continue
			}
			return result, err
		}
		plaintexts[k] = pt
	}

	for k := 0; k < 3; k++ {
		if plaintexts[k] == nil {
			result.Pairs[k].Pass = false
			continue
		}
		pass := true
		for m := 0; m < 3; m++ {
			if m == k || plaintexts[m] == nil {
				continue
			}
			if !equalBytesCT(plaintexts[k], plaintexts[m]) {
				pass = false
				break
			}
		}
		result.Pairs[k].Pass = pass
	}
	result.AllPass = result.Pairs[0].Pass && result.Pairs[1].Pass && result.Pairs[2].Pass
	return result, nil
}

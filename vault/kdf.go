package vault

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"

	"golang.org/x/crypto/scrypt"
)

// kdfFunc derives a 32-byte wrapping key from a normalized passphrase and a
// 16-byte salt. Production code always uses deriveWrappingKey; unexported
// operation implementations accept this parameter so tests can inject
// deterministic or failing KDFs without any production mutable state.
type kdfFunc func(passphrase, salt []byte) ([]byte, error)

// deriveWrappingKey applies the single fixed v1 scrypt suite:
// N=131072, r=8, p=1, keyLen=32. Errors abort the operation; there is no
// fallback to weaker parameters.
func deriveWrappingKey(passphrase, salt []byte) ([]byte, error) {
	if len(salt) != SaltBytes {
		return nil, errors.New("kdf: invalid salt length")
	}
	key, err := scrypt.Key(passphrase, salt, ScryptN, ScryptR, ScryptP, ScryptKeyLen)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// releaseDerivedKey zeroes a derived key and reclaims the previous scrypt
// scratch allocation before the next derivation starts. Derivation is always
// sequential; callers invoke this after each key's single use.
func releaseDerivedKey(key []byte) {
	if key != nil {
		zeroBytes(key)
	}
	runtime.GC()
	// The scrypt scratch allocation is large (~128 MiB) and belongs to the Go
	// heap. Return unused spans to the OS after collection so the next
	// sequential derivation does not transiently overlap resident pages from
	// the previous scratch allocation; this keeps peak RSS bounded on
	// constrained devices.
	debug.FreeOSMemory()
}

// readRandom fills dst with io.ReadFull from the given source. Any error or
// short read fails closed and clears the destination.
func readRandom(r io.Reader, dst []byte) error {
	if r == nil {
		zeroBytes(dst)
		return fmt.Errorf("%w: random source is nil", ErrIO)
	}
	if _, err := io.ReadFull(r, dst); err != nil {
		zeroBytes(dst)
		return fmt.Errorf("%w: random source failed: %w", ErrIO, err)
	}
	return nil
}

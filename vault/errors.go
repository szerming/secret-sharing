package vault

import "errors"

// Sentinel errors classify core failures for callers such as the CLI.
// Post-prompt authentication failures are always exactly ErrAuthentication so
// the CLI can emit the single generic error text.
var (
	// ErrUsage indicates invalid direct API input shape or size.
	ErrUsage = errors.New("vault: invalid input")

	// ErrStructural indicates a pre-prompt artifact/format/pair validation
	// failure. Wrapped errors add specific field detail without secret data.
	ErrStructural = errors.New("vault: structural artifact error")

	// ErrAuthentication is the generic post-prompt failure message required by
	// the v1 contract. Do not wrap it with additional detail.
	ErrAuthentication = errors.New("unable to decrypt: wrong passphrase or damaged artifact")

	// ErrPolicy indicates a passphrase policy rejection (normalization,
	// control characters, length, distinctness, or rotation reuse).
	ErrPolicy = errors.New("vault: passphrase policy rejected")

	// ErrIO indicates an input/randomness/KDF operational failure.
	ErrIO = errors.New("vault: I/O or randomness error")

	// ErrVerify indicates an internal encryption, key, encoding, or pre-write
	// verification failure.
	ErrVerify = errors.New("vault: verification failed")
)

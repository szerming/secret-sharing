// Package vault implements the family-vault-member/v1 core protocol.
//
// The package performs all v1 cryptography, strict member artifact parsing and
// encoding, passphrase normalization and policy, and in-memory create/unlock/
// rotate/selftest operations. It performs no file, terminal, or network I/O and
// never converts secret or passphrase bytes to immutable Go strings.
//
// Calls that derive keys with scrypt are sequential and must not be run
// concurrently against shared buffers; the package has no mutable package-level
// cryptographic state.
package vault

const (
	// FormatV1 is the exact v1 member artifact format identifier.
	FormatV1 = "family-vault-member/v1"

	// MaxSecretBytes is the v1 plaintext length cap (1 MiB).
	MaxSecretBytes = 1 << 20

	// MinPassphraseRunes is the creation/rotation minimum in Unicode code
	// points after NFC normalization.
	MinPassphraseRunes = 14

	// MaxPassphraseBytes is the NFC-normalized passphrase byte cap.
	MaxPassphraseBytes = 512

	// MaxRawPassphraseBytes is the raw passphrase byte cap before NFC.
	MaxRawPassphraseBytes = 512

	// MaxArtifactBytes is the maximum member artifact JSON size (2 MiB).
	MaxArtifactBytes = 2 << 20

	// Fixed v1 scrypt suite.
	ScryptN      = 131072
	ScryptR      = 8
	ScryptP      = 1
	ScryptKeyLen = 32

	// Fixed v1 encoding sizes.
	VaultIDBytes      = 16
	SaltBytes         = 16
	NonceBytes        = 12
	TagBytes          = 16
	ShareBytes        = 33
	WrappedShareBytes = 49

	// MinCiphertextBytes and MaxCiphertextBytes bound the payload ciphertext
	// including the 16-byte GCM tag.
	MinCiphertextBytes = 1 + TagBytes
	MaxCiphertextBytes = MaxSecretBytes + TagBytes

	// MaxGeneration is the largest valid v1 generation.
	MaxGeneration uint64 = 1<<64 - 1
)

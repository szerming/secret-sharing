package vault

import "encoding/binary"

const (
	aadPayloadPrefix = "family-vault:v1:payload\x00"
	aadSharePrefix   = "family-vault:v1:share\x00"

	aadPayloadLen = len(aadPayloadPrefix) + VaultIDBytes + 8
	aadShareLen   = len(aadSharePrefix) + VaultIDBytes + 8 + 1
)

// aadPayload returns the exact v1 payload AAD:
//
//	"family-vault:v1:payload\x00" || vault_id[16] || uint64_be(generation)
func aadPayload(vaultID [VaultIDBytes]byte, generation uint64) []byte {
	out := make([]byte, aadPayloadLen)
	n := copy(out, aadPayloadPrefix)
	n += copy(out[n:], vaultID[:])
	binary.BigEndian.PutUint64(out[n:], generation)
	return out
}

// aadShare returns the exact v1 share AAD:
//
//	"family-vault:v1:share\x00" || vault_id[16] || uint64_be(generation) || member_index_u8
//
// Callers must pass a validated member index in 1..3.
func aadShare(vaultID [VaultIDBytes]byte, generation uint64, memberIndex int) []byte {
	out := make([]byte, aadShareLen)
	n := copy(out, aadSharePrefix)
	n += copy(out[n:], vaultID[:])
	binary.BigEndian.PutUint64(out[n:], generation)
	n += 8
	out[n] = byte(memberIndex)
	return out
}

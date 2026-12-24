package vault

// cryptoHooks are unexported test seams for fault injection in create/rotate
// pre-write verification. A nil hook uses the production AEAD primitives;
// there is no package-level mutable state and production callers always pass
// nil.
type cryptoHooks struct {
	seal func(key, nonce, plaintext, aad []byte) ([]byte, error)
	open func(key, nonce, ciphertext, aad []byte) ([]byte, error)
}

func (h *cryptoHooks) withDefaults() cryptoHooks {
	out := cryptoHooks{seal: sealAESGCM, open: openAESGCM}
	if h != nil {
		if h.seal != nil {
			out.seal = h.seal
		}
		if h.open != nil {
			out.open = h.open
		}
	}
	return out
}

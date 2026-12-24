package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

func newAESGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != ScryptKeyLen {
		return nil, fmt.Errorf("aes-gcm: invalid key length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if gcm.NonceSize() != NonceBytes || gcm.Overhead() != TagBytes {
		return nil, fmt.Errorf("aes-gcm: unexpected parameters")
	}
	return gcm, nil
}

// sealAESGCM encrypts plaintext with AES-256-GCM and returns ciphertext||tag.
// It allocates a fresh output slice and does not modify its inputs.
func sealAESGCM(key, nonce, plaintext, aad []byte) ([]byte, error) {
	if len(nonce) != NonceBytes {
		return nil, fmt.Errorf("aes-gcm: invalid nonce length %d", len(nonce))
	}
	gcm, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

// openAESGCM authenticates and decrypts ciphertext||tag. On any authentication
// failure it returns no plaintext; the caller maps the error to the generic
// authentication sentinel.
func openAESGCM(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != NonceBytes {
		return nil, fmt.Errorf("aes-gcm: invalid nonce length %d", len(nonce))
	}
	if len(ciphertext) < TagBytes {
		return nil, fmt.Errorf("aes-gcm: ciphertext too short")
	}
	gcm, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		zeroBytes(plaintext)
		return nil, err
	}
	return plaintext, nil
}

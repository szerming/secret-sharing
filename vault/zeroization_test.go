package vault

import (
	"bytes"
	"errors"
	"testing"
)

// capturingCrypto wraps the production AEAD operations and retains slices
// passed to/returned from them so tests can observe in-place zeroization of
// core-owned buffers after create/unlock/rotate/selftest returns.
type capturingCrypto struct {
	sealKeys      [][]byte
	sealNonces    [][]byte
	sealPlaintext [][]byte
	sealAADs      [][]byte
	sealOutputs   [][]byte

	openKeys        [][]byte
	openNonces      [][]byte
	openCiphertexts [][]byte
	openAADs        [][]byte
	openSharePTs    [][]byte
	openPayloadPTs  [][]byte

	failSeal bool
	failOpen bool
}

func (c *capturingCrypto) hooks() *cryptoHooks {
	return &cryptoHooks{
		seal: func(key, nonce, plaintext, aad []byte) ([]byte, error) {
			c.sealKeys = append(c.sealKeys, key)
			c.sealNonces = append(c.sealNonces, nonce)
			c.sealPlaintext = append(c.sealPlaintext, plaintext)
			c.sealAADs = append(c.sealAADs, aad)
			if c.failSeal {
				return nil, errors.New("injected seal failure")
			}
			out, err := sealAESGCM(key, nonce, plaintext, aad)
			if out != nil {
				c.sealOutputs = append(c.sealOutputs, out)
			}
			return out, err
		},
		open: func(key, nonce, ciphertext, aad []byte) ([]byte, error) {
			c.openKeys = append(c.openKeys, key)
			c.openNonces = append(c.openNonces, nonce)
			c.openCiphertexts = append(c.openCiphertexts, ciphertext)
			c.openAADs = append(c.openAADs, aad)
			if c.failOpen {
				return nil, errors.New("injected open failure")
			}
			pt, err := openAESGCM(key, nonce, ciphertext, aad)
			if err == nil {
				if bytes.HasPrefix(aad, []byte(aadSharePrefix)) {
					c.openSharePTs = append(c.openSharePTs, pt)
				} else {
					c.openPayloadPTs = append(c.openPayloadPTs, pt)
				}
			}
			return pt, err
		},
	}
}

func assertSlicesAllZero(t testing.TB, label string, slices [][]byte) {
	t.Helper()
	for i, s := range slices {
		for j, b := range s {
			if b != 0 {
				t.Fatalf("%s[%d] byte %d not zeroed (len=%d)", label, i, j, len(s))
			}
		}
	}
}

// assertAllZero checks every retained buffer except payload plaintext slices
// when allowReturnedPayloadPlaintext is true (unlock returns caller-owned
// secret bytes that the caller must clear).
func (c *capturingCrypto) assertAllZero(t testing.TB, allowReturnedPayloadPlaintext bool) {
	t.Helper()
	assertSlicesAllZero(t, "sealKeys", c.sealKeys)
	assertSlicesAllZero(t, "sealNonces", c.sealNonces)
	assertSlicesAllZero(t, "sealPlaintext", c.sealPlaintext)
	assertSlicesAllZero(t, "sealAADs", c.sealAADs)
	assertSlicesAllZero(t, "sealOutputs", c.sealOutputs)
	assertSlicesAllZero(t, "openKeys", c.openKeys)
	// openNonces/openCiphertexts may alias value-copied Artifact parameters;
	// they are public artifact fields, not secret owned buffers.
	_ = c.openNonces
	_ = c.openCiphertexts
	assertSlicesAllZero(t, "openAADs", c.openAADs)
	assertSlicesAllZero(t, "openSharePTs", c.openSharePTs)
	if !allowReturnedPayloadPlaintext {
		assertSlicesAllZero(t, "openPayloadPTs", c.openPayloadPTs)
	}
}

func TestCreateZeroizesOwnedBuffers(t *testing.T) {
	secret := []byte("zeroization secret\x00\xff")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	secretCopy := cloneBytes(secret)
	passCopies := [3][]byte{cloneBytes(passes[0]), cloneBytes(passes[1]), cloneBytes(passes[2])}
	cc := &capturingCrypto{}
	capture, kdf := newCapturingKDF(fastKDF)
	out, err := createWithHooks(secret, passes, bytes.NewReader(patternBytes(512)), kdf, cc.hooks())
	if err != nil {
		t.Fatalf("createWithHooks: %v", err)
	}
	if !bytes.Equal(secret, secretCopy) {
		t.Fatal("create mutated caller secret")
	}
	for i := range passes {
		if !bytes.Equal(passes[i], passCopies[i]) {
			t.Fatalf("create mutated caller passphrase %d", i+1)
		}
	}
	if artifactsZero(out) {
		t.Fatal("successful create returned zeroed artifacts")
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)

	// Error during verification: same owned buffers must all be cleared.
	cc = &capturingCrypto{failOpen: true}
	capture, kdf = newCapturingKDF(fastKDF)
	out, err = createWithHooks(secret, passes, bytes.NewReader(patternBytes(512)), kdf, cc.hooks())
	assertErrIs(t, err, ErrVerify)
	if !artifactsZero(out) {
		t.Fatal("failed create returned artifacts")
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)

	// Error during payload seal: captured payload plaintext (owned secret copy)
	// must still be cleared.
	cc = &capturingCrypto{failSeal: true}
	capture, kdf = newCapturingKDF(fastKDF)
	out, err = createWithHooks(secret, passes, bytes.NewReader(patternBytes(512)), kdf, cc.hooks())
	assertErrIs(t, err, ErrVerify)
	if !artifactsZero(out) {
		t.Fatal("failed create returned artifacts")
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)
	if !bytes.Equal(secret, secretCopy) {
		t.Fatal("failed create mutated caller secret")
	}
}

func TestUnlockZeroizesOwnedBuffers(t *testing.T) {
	secret := []byte("unlock zeroization\x00")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	arts := fastArtifacts(t, secret, passes)
	artCopies := [3][]byte{cloneBytes(arts[0]), cloneBytes(arts[1]), cloneBytes(arts[2])}
	passCopies := [3][]byte{cloneBytes(passes[0]), cloneBytes(passes[1]), cloneBytes(passes[2])}

	cc := &capturingCrypto{}
	capture, kdf := newCapturingKDF(fastKDF)
	got, err := unlockWithHooks([2][]byte{arts[1], arts[0]}, [2][]byte{passes[1], passes[0]}, kdf, cc.hooks())
	if err != nil {
		t.Fatalf("unlockWithHooks: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("unlock secret mismatch: %x", got)
	}
	// The returned plaintext is caller-owned; it is not yet zeroed by core.
	for _, pt := range cc.openPayloadPTs {
		if !bytes.Equal(pt, secret) {
			t.Fatal("captured returned plaintext did not alias result")
		}
	}
	zeroBytes(got)
	cc.assertAllZero(t, true)
	assertSlicesAllZero(t, "openPayloadPTs", cc.openPayloadPTs)
	capture.assertAllZero(t)
	for i := range arts {
		if !bytes.Equal(arts[i], artCopies[i]) {
			t.Fatalf("unlock mutated caller artifact %d", i+1)
		}
	}
	for i := range passes {
		if !bytes.Equal(passes[i], passCopies[i]) {
			t.Fatalf("unlock mutated caller passphrase %d", i+1)
		}
	}

	// Wrong passphrase error path clears normalized passphrase, KDF key, salt,
	// and share AAD without producing plaintext.
	cc = &capturingCrypto{}
	capture, kdf = newCapturingKDF(fastKDF)
	got, err = unlockWithHooks([2][]byte{arts[0], arts[1]}, [2][]byte{[]byte("wrong passphrase phrase"), passes[1]}, kdf, cc.hooks())
	assertErrIs(t, err, ErrAuthentication)
	if got != nil {
		t.Fatal("auth failure returned plaintext")
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)
	for i := range passes {
		if !bytes.Equal(passes[i], passCopies[i]) {
			t.Fatalf("failed unlock mutated caller passphrase %d", i+1)
		}
	}

	// Exhausted prompter retries clear callback buffers and prior buffers.
	cc = &capturingCrypto{}
	capture, kdf = newCapturingKDF(fastKDF)
	var raws [][]byte
	got, err = unlockWithPrompterHooks([2][]byte{arts[0], arts[1]}, func(memberIndex, attempt int) ([]byte, error) {
		raw := cloneBytes([]byte("wrong passphrase phrase"))
		raws = append(raws, raw)
		return raw, nil
	}, kdf, cc.hooks())
	assertErrIs(t, err, ErrAuthentication)
	if got != nil {
		t.Fatal("exhausted prompts returned plaintext")
	}
	for _, raw := range raws {
		assertAllZeroSlice(t, raw)
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)
}

func TestRotateZeroizesOwnedBuffers(t *testing.T) {
	secret := []byte("rotate zeroization secret")
	oldPasses := [3][]byte{
		[]byte("old correct horse battery 1"),
		[]byte("old correct horse battery 2"),
		[]byte("old correct horse battery 3"),
	}
	newPasses := [3][]byte{
		[]byte("new correct horse battery 1"),
		[]byte("new correct horse battery 2"),
		[]byte("new correct horse battery 3"),
	}
	arts := fastArtifacts(t, secret, oldPasses)
	oldCopies := [3][]byte{cloneBytes(arts[0]), cloneBytes(arts[1]), cloneBytes(arts[2])}
	oldPassCopies := [2][]byte{cloneBytes(oldPasses[0]), cloneBytes(oldPasses[1])}
	newPassCopies := [3][]byte{cloneBytes(newPasses[0]), cloneBytes(newPasses[1]), cloneBytes(newPasses[2])}

	cc := &capturingCrypto{}
	capture, kdf := newCapturingKDF(fastKDF)
	out, err := rotateWithHooks([2][]byte{arts[1], arts[0]}, [2][]byte{oldPasses[1], oldPasses[0]}, newPasses, bytes.NewReader(shiftedPatternBytes(512, 41)), kdf, cc.hooks())
	if err != nil {
		t.Fatalf("rotateWithHooks: %v", err)
	}
	if artifactsZero(out) {
		t.Fatal("successful rotate returned zeroed artifacts")
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)
	for i := range arts {
		if !bytes.Equal(arts[i], oldCopies[i]) {
			t.Fatalf("rotate mutated caller old artifact %d", i+1)
		}
	}
	for i := range oldPassCopies {
		if !bytes.Equal(oldPasses[i], oldPassCopies[i]) {
			t.Fatalf("rotate mutated caller old passphrase %d", i+1)
		}
	}
	for i := range newPasses {
		if !bytes.Equal(newPasses[i], newPassCopies[i]) {
			t.Fatalf("rotate mutated caller new passphrase %d", i+1)
		}
	}

	// Policy rejection after old secret recovery (duplicate new phrases) must
	// clear the recovered secret and all old-recovery buffers.
	badNew := [3][]byte{cloneBytes(newPasses[0]), cloneBytes(newPasses[0]), cloneBytes(newPasses[2])}
	cc = &capturingCrypto{}
	capture, kdf = newCapturingKDF(fastKDF)
	out, err = rotateWithHooks([2][]byte{arts[0], arts[1]}, [2][]byte{oldPasses[0], oldPasses[1]}, badNew, bytes.NewReader(patternBytes(512)), kdf, cc.hooks())
	assertErrIs(t, err, ErrPolicy)
	if !artifactsZero(out) {
		t.Fatal("policy failure returned artifacts")
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)
	for i := range arts {
		if !bytes.Equal(arts[i], oldCopies[i]) {
			t.Fatalf("failed rotate mutated caller old artifact %d", i+1)
		}
	}
}

func TestHookReturnedBuffersZeroedOnError(t *testing.T) {
	secret := []byte("hook-zeroization secret")
	passes := [3][]byte{
		[]byte("hook passphrase alpha one"),
		[]byte("hook passphrase bravo two"),
		[]byte("hook passphrase charlie three"),
	}
	newPasses := [3][]byte{
		[]byte("hook new phrase alpha one"),
		[]byte("hook new phrase bravo two"),
		[]byte("hook new phrase charlie three"),
	}
	partial := func() []byte {
		b := bytes.Repeat([]byte{0xAA}, 64)
		return b
	}

	// create: payload seal hook returns a non-nil buffer alongside an error.
	var payloadSealBuf []byte
	_, err := createWithHooks(secret, passes, bytes.NewReader(patternBytes(512)), fastKDF, &cryptoHooks{
		seal: func(key, nonce, plaintext, aad []byte) ([]byte, error) {
			if bytes.HasPrefix(aad, []byte(aadPayloadPrefix)) {
				payloadSealBuf = partial()
				return payloadSealBuf, errors.New("injected payload seal error")
			}
			return sealAESGCM(key, nonce, plaintext, aad)
		},
	})
	assertErrIs(t, err, ErrVerify)
	assertAllZeroSlice(t, payloadSealBuf)

	// create: share-wrap seal hook returns a non-nil buffer alongside an error.
	var shareSealBuf []byte
	_, err = createWithHooks(secret, passes, bytes.NewReader(patternBytes(512)), fastKDF, &cryptoHooks{
		seal: func(key, nonce, plaintext, aad []byte) ([]byte, error) {
			if bytes.HasPrefix(aad, []byte(aadSharePrefix)) {
				shareSealBuf = partial()
				return shareSealBuf, errors.New("injected share seal error")
			}
			return sealAESGCM(key, nonce, plaintext, aad)
		},
	})
	assertErrIs(t, err, ErrVerify)
	assertAllZeroSlice(t, shareSealBuf)

	arts := fastArtifacts(t, secret, passes)

	// unlock: wrapped-share open hook returns a non-nil buffer with an error.
	var shareOpenBuf []byte
	_, err = unlockWithHooks([2][]byte{arts[0], arts[1]}, [2][]byte{passes[0], passes[1]}, fastKDF, &cryptoHooks{
		open: func(key, nonce, ciphertext, aad []byte) ([]byte, error) {
			if bytes.HasPrefix(aad, []byte(aadSharePrefix)) {
				shareOpenBuf = partial()
				return shareOpenBuf, errors.New("injected share open error")
			}
			return openAESGCM(key, nonce, ciphertext, aad)
		},
	})
	assertErrIs(t, err, ErrAuthentication)
	assertAllZeroSlice(t, shareOpenBuf)

	// unlock: payload open hook returns a non-nil buffer with an error.
	var payloadOpenBuf []byte
	_, err = unlockWithHooks([2][]byte{arts[0], arts[1]}, [2][]byte{passes[0], passes[1]}, fastKDF, &cryptoHooks{
		open: func(key, nonce, ciphertext, aad []byte) ([]byte, error) {
			if bytes.HasPrefix(aad, []byte(aadPayloadPrefix)) {
				payloadOpenBuf = partial()
				return payloadOpenBuf, errors.New("injected payload open error")
			}
			return openAESGCM(key, nonce, ciphertext, aad)
		},
	})
	assertErrIs(t, err, ErrAuthentication)
	assertAllZeroSlice(t, payloadOpenBuf)

	// rotate: old wrapped-share open hook returns a non-nil buffer with an error.
	var rotateOpenBuf []byte
	_, err = rotateWithHooks([2][]byte{arts[0], arts[1]}, [2][]byte{passes[0], passes[1]}, newPasses, bytes.NewReader(patternBytes(512)), fastKDF, &cryptoHooks{
		open: func(key, nonce, ciphertext, aad []byte) ([]byte, error) {
			if bytes.HasPrefix(aad, []byte(aadSharePrefix)) {
				rotateOpenBuf = partial()
				return rotateOpenBuf, errors.New("injected rotate open error")
			}
			return openAESGCM(key, nonce, ciphertext, aad)
		},
	})
	assertErrIs(t, err, ErrAuthentication)
	assertAllZeroSlice(t, rotateOpenBuf)

	// rotate: pre-write payload open failure returning partial output must also
	// zero the returned buffer; fail after the old pair's three opens succeed.
	openCalls := 0
	var prewriteOpenBuf []byte
	_, err = rotateWithHooks([2][]byte{arts[0], arts[1]}, [2][]byte{passes[0], passes[1]}, newPasses, bytes.NewReader(patternBytes(512)), fastKDF, &cryptoHooks{
		open: func(key, nonce, ciphertext, aad []byte) ([]byte, error) {
			openCalls++
			if openCalls > 3 && bytes.HasPrefix(aad, []byte(aadPayloadPrefix)) {
				prewriteOpenBuf = partial()
				return prewriteOpenBuf, errors.New("injected prewrite payload open error")
			}
			return openAESGCM(key, nonce, ciphertext, aad)
		},
	})
	assertErrIs(t, err, ErrVerify)
	assertAllZeroSlice(t, prewriteOpenBuf)
}

func TestSelfTestZeroizesOwnedBuffers(t *testing.T) {
	secret := []byte("selftest zeroization secret")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	passCopies := [3][]byte{cloneBytes(passes[0]), cloneBytes(passes[1]), cloneBytes(passes[2])}
	arts := fastArtifacts(t, secret, passes)
	artCopies := [3][]byte{cloneBytes(arts[0]), cloneBytes(arts[1]), cloneBytes(arts[2])}

	cc := &capturingCrypto{}
	capture, kdf := newCapturingKDF(fastKDF)
	res, err := selfTestWithHooks(arts, passes, kdf, cc.hooks())
	if err != nil {
		t.Fatalf("selfTestWithHooks: %v", err)
	}
	if !res.AllPass {
		t.Fatalf("selftest did not pass: %+v", res)
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)
	for i := range passes {
		if !bytes.Equal(passes[i], passCopies[i]) {
			t.Fatalf("selftest mutated caller passphrase %d", i+1)
		}
	}
	for i := range arts {
		if !bytes.Equal(arts[i], artCopies[i]) {
			t.Fatalf("selftest mutated caller artifact %d", i+1)
		}
	}

	// Wrong passphrase pair failure path also clears shares/keys/aads.
	bad := [3][]byte{passes[0], []byte("wrong passphrase phrase"), passes[2]}
	cc = &capturingCrypto{}
	capture, kdf = newCapturingKDF(fastKDF)
	res, err = selfTestWithHooks(arts, bad, kdf, cc.hooks())
	if err != nil {
		t.Fatalf("selfTestWithHooks wrong phrase: %v", err)
	}
	if res.AllPass {
		t.Fatal("wrong phrase reported all pass")
	}
	capture.assertAllZero(t)
	cc.assertAllZero(t, false)
}

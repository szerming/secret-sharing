package vault

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestCreateValidationAndOwnership(t *testing.T) {
	validPasses := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	// Secret size bounds.
	for _, n := range []int{0, MaxSecretBytes + 1} {
		secret := make([]byte, n)
		capture, kdf := newCapturingKDF(fastKDF)
		out, err := createWith(secret, validPasses, bytes.NewReader(patternBytes(512)), kdf)
		assertErrIs(t, err, ErrUsage)
		if !artifactsZero(out) {
			t.Fatal("invalid secret returned artifacts")
		}
		capture.assertNoCalls(t)
	}

	// Passphrase policy and distinctness are rejected before any randomness.
	shortPasses := [3][]byte{[]byte("thirteen char"), []byte("correct horse battery two"), []byte("correct horse battery three")} // 13 chars
	capture, kdf := newCapturingKDF(fastKDF)
	out, err := createWith([]byte("secret"), shortPasses, &failAfterReader{limit: 0, err: errors.New("must not read")}, kdf)
	assertErrIs(t, err, ErrPolicy)
	if !artifactsZero(out) {
		t.Fatal("policy failure returned artifacts")
	}
	capture.assertNoCalls(t)

	dup := validPasses
	dup[2] = cloneBytes(validPasses[0])
	out, err = createWith([]byte("secret"), dup, &failAfterReader{limit: 0, err: errors.New("must not read")}, fastKDF)
	assertErrIs(t, err, ErrPolicy)
	if !artifactsZero(out) {
		t.Fatal("duplicate passphrases returned artifacts")
	}
	// NFC-equivalent distinct raw strings are still duplicates.
	nfd := []byte("Cafe\u0301-passphrase-one")
	nfc := []byte("Caf\u00e9-passphrase-one")
	if len([]rune(string(nfd))) < MinPassphraseRunes {
		t.Fatal("fixture shorter than minimum")
	}
	nfcDup := [3][]byte{nfd, nfc, []byte("correct horse battery three")}
	out, err = createWith([]byte("secret"), nfcDup, &failAfterReader{limit: 0, err: errors.New("must not read")}, fastKDF)
	assertErrIs(t, err, ErrPolicy)
	if !artifactsZero(out) {
		t.Fatal("NFC-equivalent passphrases returned artifacts")
	}
	// Control characters rejected.
	ctrl := [3][]byte{[]byte("correct horse battery\x00"), validPasses[1], validPasses[2]}
	out, err = createWith([]byte("secret"), ctrl, &failAfterReader{limit: 0, err: errors.New("must not read")}, fastKDF)
	assertErrIs(t, err, ErrPolicy)
	if !artifactsZero(out) {
		t.Fatal("control char returned artifacts")
	}
	// Nil/empty passphrase rejected at create.
	empty := [3][]byte{nil, validPasses[1], validPasses[2]}
	out, err = createWith([]byte("secret"), empty, &failAfterReader{limit: 0, err: errors.New("must not read")}, fastKDF)
	assertErrIs(t, err, ErrPolicy)
	if !artifactsZero(out) {
		t.Fatal("empty passphrase returned artifacts")
	}

	// Caller-owned slices are never mutated/zeroed on success or failure.
	secret := []byte{0, 1, 2, 3, 4, 5, 6, 7}
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	secretCopy := cloneBytes(secret)
	passCopies := [3][]byte{cloneBytes(passes[0]), cloneBytes(passes[1]), cloneBytes(passes[2])}
	arts := fastArtifacts(t, secret, passes)
	if !bytes.Equal(secret, secretCopy) {
		t.Fatal("Create mutated caller secret")
	}
	for i := range passes {
		if !bytes.Equal(passes[i], passCopies[i]) {
			t.Fatalf("Create mutated caller passphrase %d", i+1)
		}
	}
	// Basic artifact invariants.
	var parsed [3]Artifact
	for i := 0; i < 3; i++ {
		a := mustParseArtifact(t, arts[i])
		parsed[i] = a
		if a.Format != FormatV1 || a.Generation != 1 || a.MemberIndex != i+1 {
			t.Fatalf("artifact %d unexpected fields", i+1)
		}
		if len(a.Payload.Ciphertext) != len(secret)+TagBytes {
			t.Fatalf("artifact %d ciphertext len %d", i+1, len(a.Payload.Ciphertext))
		}
		if !bytes.Equal(a.Payload.Nonce[:], parsed[0].Payload.Nonce[:]) ||
			!bytes.Equal(a.Payload.Ciphertext, parsed[0].Payload.Ciphertext) ||
			a.VaultID != parsed[0].VaultID || a.Generation != parsed[0].Generation {
			t.Fatalf("artifact %d payload/vault mismatch", i+1)
		}
	}
	if parsed[0].MemberShare.Salt == parsed[1].MemberShare.Salt || parsed[0].MemberShare.Salt == parsed[2].MemberShare.Salt || parsed[1].MemberShare.Salt == parsed[2].MemberShare.Salt {
		t.Fatal("salts not distinct across members")
	}
}

func TestCreateRNGAndKDFFailurePaths(t *testing.T) {
	secret := []byte("binary\x00secret\xff")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	// Draw layout: vaultID(16), DEK(32), payload nonce(12), coeff(32),
	// salt1(16), nonce1(12), salt2(16), nonce2(12), salt3(16), nonce3(12):
	// 10 draw sites, 176 bytes total. Exercise a failure/short read at every
	// byte boundary so every draw site (start, interior, and final byte) is
	// covered.
	const totalDrawBytes = 16 + 32 + 12 + 32 + 3*(16+12)
	for limit := 0; limit < totalDrawBytes; limit++ {
		capture, kdf := newCapturingKDF(fastKDF)
		r := &failAfterReader{data: patternBytes(256), limit: limit, err: errors.New("rng fail")}
		out, err := createWith(secret, passes, r, kdf)
		assertErrIs(t, err, ErrIO)
		if !artifactsZero(out) {
			t.Fatalf("rng limit %d returned artifacts", limit)
		}
		capture.assertAllZero(t)
	}
	// A short read that reports io.ErrUnexpectedEOF (from io.ReadFull) also
	// aborts with zero artifacts and no fallback.
	for _, limit := range []int{0, 15, 16, 47, 48, 59, 60, 91, 92, 163, 164, 175} {
		capture, kdf := newCapturingKDF(fastKDF)
		r := &failAfterReader{data: patternBytes(256), limit: limit, err: io.ErrUnexpectedEOF}
		out, err := createWith(secret, passes, r, kdf)
		assertErrIs(t, err, ErrIO)
		if !artifactsZero(out) {
			t.Fatalf("short rng limit %d returned artifacts", limit)
		}
		capture.assertAllZero(t)
	}
	capture, kdf := newCapturingKDF(fastKDF)
	out, err := createWith(secret, passes, nil, kdf)
	assertErrIs(t, err, ErrIO)
	if !artifactsZero(out) {
		t.Fatal("nil RNG returned artifacts")
	}
	capture.assertAllZero(t)

	// KDF error on first derivation propagates ErrIO and original error while
	// zeroing any returned key and all normalized phrases.
	sentinel := errors.New("kdf failure sentinel")
	leakedKey := []byte("01234567890123456789012345678901")
	calls := 0
	var captured [][]byte
	kdfErr := func(pass, salt []byte) ([]byte, error) {
		calls++
		captured = append(captured, pass)
		return leakedKey, sentinel
	}
	out, err = createWith(secret, passes, bytes.NewReader(patternBytes(512)), kdfErr)
	if !errors.Is(err, sentinel) {
		t.Fatalf("KDF error did not preserve sentinel: %v", err)
	}
	assertErrIs(t, err, ErrIO)
	if !artifactsZero(out) || calls != 1 {
		t.Fatalf("KDF error: out zero=%v calls=%d", artifactsZero(out), calls)
	}
	assertAllZeroSlice(t, leakedKey)
	for _, s := range captured {
		assertAllZeroSlice(t, s)
	}

	// KDF error during pre-write verification also aborts fail-closed.
	calls = 0
	captured = nil
	kdfVerifyErr := func(pass, salt []byte) ([]byte, error) {
		calls++
		captured = append(captured, pass)
		if calls >= 4 {
			return nil, sentinel
		}
		return fastKDF(pass, salt)
	}
	out, err = createWith(secret, passes, bytes.NewReader(patternBytes(512)), kdfVerifyErr)
	if !errors.Is(err, sentinel) {
		t.Fatalf("verify KDF error did not preserve sentinel: %v", err)
	}
	assertErrIs(t, err, ErrIO)
	if !artifactsZero(out) {
		t.Fatal("verify KDF error returned artifacts")
	}
	for _, s := range captured {
		assertAllZeroSlice(t, s)
	}

	// Pre-write verification failure in the third pair must return ErrVerify,
	// return no artifacts, and zero normalized phrases.
	calls = 0
	captured = nil
	kdfWrongThirdPair := func(pass, salt []byte) ([]byte, error) {
		calls++
		captured = append(captured, pass)
		if calls == 9 {
			bad := make([]byte, ScryptKeyLen)
			return bad, nil
		}
		return fastKDF(pass, salt)
	}
	out, err = createWith(secret, passes, bytes.NewReader(patternBytes(512)), kdfWrongThirdPair)
	assertErrIs(t, err, ErrVerify)
	if !artifactsZero(out) {
		t.Fatal("verification failure returned artifacts")
	}
	if calls != 9 {
		t.Fatalf("expected 9 derivations before injected third-pair failure, got %d", calls)
	}
	for _, s := range captured {
		assertAllZeroSlice(t, s)
	}
}

func TestUnlockAllPairsAndOwnership(t *testing.T) {
	secret := []byte{0, 0, 1, 2, 0xff, '\n', 'A'}
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	arts := fastArtifacts(t, secret, passes)
	artCopies := [3][]byte{cloneBytes(arts[0]), cloneBytes(arts[1]), cloneBytes(arts[2])}
	passCopies := [3][]byte{cloneBytes(passes[0]), cloneBytes(passes[1]), cloneBytes(passes[2])}

	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}, {1, 0}, {2, 0}, {2, 1}} {
		i, j := pair[0], pair[1]
		got, err := unlockWith([2][]byte{arts[i], arts[j]}, [2][]byte{passes[i], passes[j]}, fastKDF)
		if err != nil {
			t.Fatalf("Unlock pair %d-%d: %v", i+1, j+1, err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("Unlock pair %d-%d mismatch: %x", i+1, j+1, got)
		}
		zeroBytes(got)
	}
	for i := 0; i < 3; i++ {
		if !bytes.Equal(arts[i], artCopies[i]) {
			t.Fatalf("Unlock mutated artifact %d", i+1)
		}
		if !bytes.Equal(passes[i], passCopies[i]) {
			t.Fatalf("Unlock mutated passphrase %d", i+1)
		}
	}
	// Wrong/swapped/empty passphrases fail with the generic authentication
	// error.
	for _, tc := range []struct {
		name string
		p    [2][]byte
	}{
		{"wrong first", [2][]byte{[]byte("wrong wrong wrong wrong"), passes[1]}},
		{"swapped", [2][]byte{passes[1], passes[0]}},
		{"empty first", [2][]byte{nil, passes[1]}},
	} {
		got, err := unlockWith([2][]byte{arts[0], arts[1]}, tc.p, fastKDF)
		if err == nil || got != nil {
			t.Fatalf("%s: expected auth failure, got len=%d err=%v", tc.name, len(got), err)
		}
		assertErrIs(t, err, ErrAuthentication)
		if err.Error() != "unable to decrypt: wrong passphrase or damaged artifact" {
			t.Fatalf("%s: non-generic error %q", tc.name, err.Error())
		}
	}
}

func TestUnlockStructuralErrorsBeforePrompts(t *testing.T) {
	secret := []byte("hello structural")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	arts := fastArtifacts(t, secret, passes)
	a1 := mustParseArtifact(t, arts[0])
	a2 := mustParseArtifact(t, arts[1])

	// Duplicate same artifact twice.
	dupSame := [2][]byte{arts[0], arts[0]}
	// Duplicate member index with differing wrapped content.
	a2DupIdx := a2
	a2DupIdx.MemberIndex = a1.MemberIndex
	dupIdx := [2][]byte{mustMarshalArtifact(t, a1), mustMarshalArtifact(t, a2DupIdx)}
	// Vault ID mismatch.
	a2DiffVault := a2
	a2DiffVault.VaultID[0] ^= 0x01
	diffVault := [2][]byte{arts[0], mustMarshalArtifact(t, a2DiffVault)}
	// Generation mismatch.
	a2DiffGen := a2
	a2DiffGen.Generation = 2
	diffGen := [2][]byte{arts[0], mustMarshalArtifact(t, a2DiffGen)}
	// Payload nonce mismatch.
	a2DiffNonce := a2
	a2DiffNonce.Payload.Nonce[0] ^= 0x01
	diffNonce := [2][]byte{arts[0], mustMarshalArtifact(t, a2DiffNonce)}
	// Payload ciphertext mismatch.
	a2DiffCT := a2
	a2DiffCT.Payload.Ciphertext = cloneBytes(a2.Payload.Ciphertext)
	a2DiffCT.Payload.Ciphertext[0] ^= 0x01
	diffCT := [2][]byte{arts[0], mustMarshalArtifact(t, a2DiffCT)}

	cases := []struct {
		name string
		arts [2][]byte
	}{
		{"malformed first", [2][]byte{[]byte("{"), arts[1]}},
		{"malformed second", [2][]byte{arts[0], []byte("not json")}},
		{"duplicate same", dupSame},
		{"duplicate index", dupIdx},
		{"vault mismatch", diffVault},
		{"generation mismatch", diffGen},
		{"payload nonce mismatch", diffNonce},
		{"payload ciphertext mismatch", diffCT},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capture, kdf := newCapturingKDF(fastKDF)
			got, err := unlockWith(tc.arts, [2][]byte{passes[0], passes[1]}, kdf)
			assertErrIs(t, err, ErrStructural)
			if got != nil {
				t.Fatal("structural error returned plaintext")
			}
			capture.assertNoCalls(t)

			promptCalls := 0
			got, err = unlockWithPrompter(tc.arts, func(memberIndex, attempt int) ([]byte, error) {
				promptCalls++
				return cloneBytes(passes[memberIndex-1]), nil
			}, fastKDF)
			assertErrIs(t, err, ErrStructural)
			if got != nil || promptCalls != 0 {
				t.Fatalf("prompter structural error: got=%v calls=%d", got, promptCalls)
			}
		})
	}
}

func TestUnlockWithPrompterRetryAndOwnership(t *testing.T) {
	secret := []byte("retry secret")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	arts := fastArtifacts(t, secret, passes)

	t.Run("sorting and callback zeroing", func(t *testing.T) {
		capture, kdf := newCapturingKDF(fastKDF)
		var raws [][]byte
		var calls [][2]int
		got, err := unlockWithPrompter([2][]byte{arts[1], arts[0]}, func(memberIndex, attempt int) ([]byte, error) {
			calls = append(calls, [2]int{memberIndex, attempt})
			raw := cloneBytes(passes[memberIndex-1])
			raws = append(raws, raw)
			return raw, nil
		}, kdf)
		if err != nil {
			t.Fatalf("unlock: %v", err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatalf("secret mismatch: %x", got)
		}
		if len(calls) != 2 || calls[0] != [2]int{1, 1} || calls[1] != [2]int{2, 1} {
			t.Fatalf("prompt order/attempts: %v", calls)
		}
		for i, raw := range raws {
			assertAllZeroSlice(t, raw)
			_ = i
		}
		capture.assertAllZero(t)
	})

	t.Run("wrong then success", func(t *testing.T) {
		var rawCorrect []byte
		rawWrong := cloneBytes([]byte("wrong passphrase phrase"))
		var calls [][2]int
		got, err := unlockWithPrompter([2][]byte{arts[0], arts[1]}, func(memberIndex, attempt int) ([]byte, error) {
			calls = append(calls, [2]int{memberIndex, attempt})
			if memberIndex == 1 && attempt < 2 {
				return rawWrong, nil
			}
			raw := cloneBytes(passes[memberIndex-1])
			if memberIndex == 1 {
				rawCorrect = raw
			}
			return raw, nil
		}, fastKDF)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("unlock after retry: %v", err)
		}
		want := [][2]int{{1, 1}, {1, 2}, {2, 1}}
		if len(calls) != len(want) {
			t.Fatalf("calls=%v want=%v", calls, want)
		}
		for i := range want {
			if calls[i] != want[i] {
				t.Fatalf("calls=%v want=%v", calls, want)
			}
		}
		assertAllZeroSlice(t, rawWrong)
		assertAllZeroSlice(t, rawCorrect)
	})

	t.Run("exhaust first member three attempts", func(t *testing.T) {
		var raws [][]byte
		var calls [][2]int
		got, err := unlockWithPrompter([2][]byte{arts[0], arts[1]}, func(memberIndex, attempt int) ([]byte, error) {
			calls = append(calls, [2]int{memberIndex, attempt})
			raw := cloneBytes([]byte("wrong passphrase phrase"))
			raws = append(raws, raw)
			return raw, nil
		}, fastKDF)
		assertErrIs(t, err, ErrAuthentication)
		if got != nil {
			t.Fatal("exhausted attempts returned plaintext")
		}
		if len(calls) != 3 {
			t.Fatalf("calls=%v", calls)
		}
		for i, c := range calls {
			if c != [2]int{1, i + 1} {
				t.Fatalf("call %d = %v", i, c)
			}
		}
		if err.Error() != ErrAuthentication.Error() {
			t.Fatalf("non-generic auth error: %q", err.Error())
		}
		for _, raw := range raws {
			assertAllZeroSlice(t, raw)
		}
	})

	t.Run("exhaust second member zeros first share and norms", func(t *testing.T) {
		capture, kdf := newCapturingKDF(fastKDF)
		var raws [][]byte
		var calls [][2]int
		got, err := unlockWithPrompter([2][]byte{arts[0], arts[1]}, func(memberIndex, attempt int) ([]byte, error) {
			calls = append(calls, [2]int{memberIndex, attempt})
			var raw []byte
			if memberIndex == 1 {
				raw = cloneBytes(passes[0])
			} else {
				raw = cloneBytes([]byte("still wrong passphrase"))
			}
			raws = append(raws, raw)
			return raw, nil
		}, kdf)
		assertErrIs(t, err, ErrAuthentication)
		if got != nil {
			t.Fatal("exhausted second member returned plaintext")
		}
		if len(calls) != 4 || calls[0] != [2]int{1, 1} || calls[1] != [2]int{2, 1} || calls[3] != [2]int{2, 3} {
			t.Fatalf("calls=%v", calls)
		}
		for _, raw := range raws {
			assertAllZeroSlice(t, raw)
		}
		capture.assertAllZero(t)
	})

	t.Run("policy rejection aborts without retry", func(t *testing.T) {
		for _, rawBad := range [][]byte{
			append([]byte("correct horse battery\x00"), 'x'),
			{0xff, 0xfe},
			bytes.Repeat([]byte("a"), MaxRawPassphraseBytes+1),
		} {
			raw := cloneBytes(rawBad)
			calls := 0
			got, err := unlockWithPrompter([2][]byte{arts[0], arts[1]}, func(memberIndex, attempt int) ([]byte, error) {
				calls++
				return raw, nil
			}, fastKDF)
			assertErrIs(t, err, ErrPolicy)
			if got != nil || calls != 1 {
				t.Fatalf("policy rejection: got=%v calls=%d", got, calls)
			}
			assertAllZeroSlice(t, raw)
		}
	})

	t.Run("prompt error aborts and preserves error", func(t *testing.T) {
		sentinel := errors.New("terminal read failed")
		raw := cloneBytes([]byte("abc"))
		calls := 0
		got, err := unlockWithPrompter([2][]byte{arts[0], arts[1]}, func(memberIndex, attempt int) ([]byte, error) {
			calls++
			return raw, sentinel
		}, fastKDF)
		if !errors.Is(err, sentinel) {
			t.Fatalf("prompt error not preserved: %v", err)
		}
		assertErrIs(t, err, ErrIO)
		if got != nil || calls != 1 {
			t.Fatalf("prompt error: got=%v calls=%d", got, calls)
		}
		assertAllZeroSlice(t, raw)

		// Error on second member after first share was recovered: first share
		// and normalized phrase are cleared, prompt error is not retried.
		capture, kdf := newCapturingKDF(fastKDF)
		secondRaw := cloneBytes([]byte("second prompt buf"))
		calls = 0
		got, err = unlockWithPrompter([2][]byte{arts[0], arts[1]}, func(memberIndex, attempt int) ([]byte, error) {
			calls++
			if memberIndex == 1 {
				return cloneBytes(passes[0]), nil
			}
			return secondRaw, sentinel
		}, kdf)
		if !errors.Is(err, sentinel) {
			t.Fatalf("second prompt error not preserved: %v", err)
		}
		assertErrIs(t, err, ErrIO)
		if got != nil || calls != 2 {
			t.Fatalf("second prompt error: got=%v calls=%d", got, calls)
		}
		assertAllZeroSlice(t, secondRaw)
		capture.assertAllZero(t)
	})

	t.Run("KDF error aborts without retry", func(t *testing.T) {
		sentinel := errors.New("injected kdf error")
		calls := 0
		raw := cloneBytes(passes[0])
		kdf := func(pass, salt []byte) ([]byte, error) {
			return nil, sentinel
		}
		got, err := unlockWithPrompter([2][]byte{arts[0], arts[1]}, func(memberIndex, attempt int) ([]byte, error) {
			calls++
			return raw, nil
		}, kdf)
		if !errors.Is(err, sentinel) {
			t.Fatalf("kdf error not preserved: %v", err)
		}
		assertErrIs(t, err, ErrIO)
		if got != nil || calls != 1 {
			t.Fatalf("kdf error: got=%v calls=%d", got, calls)
		}
		assertAllZeroSlice(t, raw)
	})
}

func TestUnlockPostPromptAuthenticationFailures(t *testing.T) {
	secret := []byte("post prompt auth")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	arts := fastArtifacts(t, secret, passes)
	a1 := mustParseArtifact(t, arts[0])
	a2 := mustParseArtifact(t, arts[1])

	// Payload ciphertext tampered identically in both artifacts: structural
	// pair validation passes, wrapped shares unwrap, payload GCM fails.
	tamperCT := func() [2][]byte {
		x1 := mustParseArtifact(t, arts[0])
		x2 := mustParseArtifact(t, arts[1])
		x1.Payload.Ciphertext[0] ^= 0x01
		x2.Payload.Ciphertext = cloneBytes(x1.Payload.Ciphertext)
		return [2][]byte{mustMarshalArtifact(t, x1), mustMarshalArtifact(t, x2)}
	}()
	// Payload nonce tampered identically in both.
	tamperNonce := func() [2][]byte {
		x1 := mustParseArtifact(t, arts[0])
		x2 := mustParseArtifact(t, arts[1])
		x1.Payload.Nonce[0] ^= 0x01
		x2.Payload.Nonce = x1.Payload.Nonce
		return [2][]byte{mustMarshalArtifact(t, x1), mustMarshalArtifact(t, x2)}
	}()
	// Vault ID tampered identically in both: share AAD mismatch.
	tamperVault := func() [2][]byte {
		x1 := mustParseArtifact(t, arts[0])
		x2 := mustParseArtifact(t, arts[1])
		x1.VaultID[0] ^= 0x01
		x2.VaultID = x1.VaultID
		return [2][]byte{mustMarshalArtifact(t, x1), mustMarshalArtifact(t, x2)}
	}()
	// Generation tampered identically in both: share AAD mismatch.
	tamperGen := func() [2][]byte {
		x1 := mustParseArtifact(t, arts[0])
		x2 := mustParseArtifact(t, arts[1])
		x1.Generation = 2
		x2.Generation = 2
		return [2][]byte{mustMarshalArtifact(t, x1), mustMarshalArtifact(t, x2)}
	}()
	// Wrapped share tampered on one artifact.
	tamperWrapped := func() [2][]byte {
		x2 := mustParseArtifact(t, arts[1])
		x2.MemberShare.Wrapped[0] ^= 0x01
		return [2][]byte{arts[0], mustMarshalArtifact(t, x2)}
	}()
	// Swapped member_share between artifacts (AAD index mismatch).
	swapShare := func() [2][]byte {
		x1 := mustParseArtifact(t, arts[0])
		x2 := mustParseArtifact(t, arts[1])
		x1.MemberShare = a2.MemberShare
		x2.MemberShare = a1.MemberShare
		return [2][]byte{mustMarshalArtifact(t, x1), mustMarshalArtifact(t, x2)}
	}()

	for _, tc := range []struct {
		name string
		arts [2][]byte
	}{
		{"payload ciphertext tamper", tamperCT},
		{"payload nonce tamper", tamperNonce},
		{"vault id tamper both", tamperVault},
		{"generation tamper both", tamperGen},
		{"wrapped tamper", tamperWrapped},
		{"share swap", swapShare},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := unlockWith(tc.arts, [2][]byte{passes[0], passes[1]}, fastKDF)
			assertErrIs(t, err, ErrAuthentication)
			if got != nil {
				t.Fatalf("auth failure returned %d plaintext bytes", len(got))
			}
			if err.Error() != ErrAuthentication.Error() {
				t.Fatalf("non-generic error: %q", err.Error())
			}
		})
	}

	// Construct artifacts whose wrapped share authenticates under the member's
	// passphrase and AAD but whose plaintext x tag is wrong or zero; combine
	// must map these post-unwrap failures to the generic authentication error.
	buildCrafted := func(xTag1, xTag2 byte) [2][]byte {
		vid := mustHexArray16(t, vecVaultIDHex)
		salt1 := mustHex(t, vecSalt1Hex)
		salt2 := mustHex(t, vecSalt2Hex)
		nonce1 := mustHex(t, vecShareNonce1Hex)
		nonce2 := mustHex(t, vecShareNonce2Hex)
		payloadNonce := mustHex(t, vecPayloadNonceHex)
		payloadCT := make([]byte, MinCiphertextBytes)
		share1 := bytes.Repeat([]byte{0x11}, ShareBytes)
		share1[ShareBytes-1] = xTag1
		share2 := bytes.Repeat([]byte{0x22}, ShareBytes)
		share2[ShareBytes-1] = xTag2
		key1, _ := fastKDF(passes[0], salt1)
		key2, _ := fastKDF(passes[1], salt2)
		w1, err := sealAESGCM(key1, nonce1, share1, aadShare(vid, 1, 1))
		if err != nil {
			t.Fatal(err)
		}
		w2, err := sealAESGCM(key2, nonce2, share2, aadShare(vid, 1, 2))
		if err != nil {
			t.Fatal(err)
		}
		mk := func(idx int, salt, snonce, wrapped []byte) []byte {
			var a Artifact
			a.Format = FormatV1
			a.VaultID = vid
			a.Generation = 1
			a.MemberIndex = idx
			copy(a.Payload.Nonce[:], payloadNonce)
			a.Payload.Ciphertext = cloneBytes(payloadCT)
			copy(a.MemberShare.Salt[:], salt)
			copy(a.MemberShare.Nonce[:], snonce)
			copy(a.MemberShare.Wrapped[:], wrapped)
			return mustMarshalArtifact(t, a)
		}
		return [2][]byte{mk(1, salt1, nonce1, w1), mk(2, salt2, nonce2, w2)}
	}

	for _, tc := range []struct {
		name   string
		x1, x2 byte
	}{
		{"x tag mismatch first", 2, 2},
		{"zero x first", 0, 2},
		{"x tag mismatch second", 1, 1},
		{"zero x both", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crafted := buildCrafted(tc.x1, tc.x2)
			got, err := unlockWith(crafted, [2][]byte{passes[0], passes[1]}, fastKDF)
			assertErrIs(t, err, ErrAuthentication)
			if got != nil {
				t.Fatal("malformed share returned plaintext")
			}
			if err.Error() != ErrAuthentication.Error() {
				t.Fatalf("non-generic error: %q", err.Error())
			}
			// Prompter form: both shares unwrap then combine fails; one attempt
			// per member and generic error.
			var calls [][2]int
			got, err = unlockWithPrompter(crafted, func(memberIndex, attempt int) ([]byte, error) {
				calls = append(calls, [2]int{memberIndex, attempt})
				return cloneBytes(passes[memberIndex-1]), nil
			}, fastKDF)
			assertErrIs(t, err, ErrAuthentication)
			if got != nil || len(calls) != 2 || calls[0] != [2]int{1, 1} || calls[1] != [2]int{2, 1} {
				t.Fatalf("prompter malformed share: got=%v calls=%v", got, calls)
			}
		})
	}
}

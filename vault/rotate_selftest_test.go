package vault

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func fastArtifactsAtGen(t testing.TB, secret []byte, passes [3][]byte, vaultID [16]byte, gen uint64, rng []byte) [3][]byte {
	t.Helper()
	var norm [3][]byte
	defer func() {
		for i := range norm {
			zeroBytes(norm[i])
		}
	}()
	for i := 0; i < 3; i++ {
		n, err := NormalizePassphrase(passes[i], true)
		if err != nil {
			t.Fatalf("normalize pass %d: %v", i+1, err)
		}
		norm[i] = n
	}
	arts, err := buildArtifacts(secret, norm, vaultID, gen, bytes.NewReader(rng), fastKDF)
	if err != nil {
		t.Fatalf("buildArtifacts: %v", err)
	}
	return arts
}

func TestRotateDirectAndOwnership(t *testing.T) {
	secret := []byte("rotate secret\x00\xff")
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
	oldArts := fastArtifacts(t, secret, oldPasses)
	oldCopies := [3][]byte{cloneBytes(oldArts[0]), cloneBytes(oldArts[1]), cloneBytes(oldArts[2])}
	passCopies := [3][]byte{cloneBytes(newPasses[0]), cloneBytes(newPasses[1]), cloneBytes(newPasses[2])}
	oldPassCopies := [2][]byte{cloneBytes(oldPasses[1]), cloneBytes(oldPasses[0])}

	capture, kdf := newCapturingKDF(fastKDF)
	newArts, err := rotateWith([2][]byte{oldArts[1], oldArts[0]}, [2][]byte{oldPasses[1], oldPasses[0]}, newPasses, bytes.NewReader(shiftedPatternBytes(512, 37)), kdf)
	if err != nil {
		t.Fatalf("rotateWith: %v", err)
	}
	for i := 0; i < 3; i++ {
		if !bytes.Equal(oldArts[i], oldCopies[i]) {
			t.Fatalf("rotate modified old artifact %d", i+1)
		}
		if !bytes.Equal(newPasses[i], passCopies[i]) {
			t.Fatalf("rotate mutated caller new passphrase %d", i+1)
		}
	}
	if !bytes.Equal(oldPasses[1], oldPassCopies[0]) || !bytes.Equal(oldPasses[0], oldPassCopies[1]) {
		t.Fatal("rotate mutated caller old passphrase")
	}
	capture.assertAllZero(t)

	oldA := mustParseArtifact(t, oldArts[0])
	newA := mustParseArtifact(t, newArts[0])
	if newA.Generation != oldA.Generation+1 {
		t.Fatalf("generation %d, want %d", newA.Generation, oldA.Generation+1)
	}
	if newA.VaultID != oldA.VaultID {
		t.Fatal("rotate changed vault ID")
	}
	if bytes.Equal(newA.Payload.Nonce[:], oldA.Payload.Nonce[:]) ||
		bytes.Equal(newA.Payload.Ciphertext, oldA.Payload.Ciphertext) {
		t.Fatal("rotate did not generate fresh payload material")
	}
	// Old artifacts still unlock old secret; new artifacts unlock same secret
	// at generation+1 across all pairs.
	oldRecovered, err := unlockWith([2][]byte{oldArts[0], oldArts[2]}, [2][]byte{oldPasses[0], oldPasses[2]}, fastKDF)
	if err != nil || !bytes.Equal(oldRecovered, secret) {
		t.Fatalf("old artifacts failed after rotate: %v", err)
	}
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		i, j := pair[0], pair[1]
		got, err := unlockWith([2][]byte{newArts[i], newArts[j]}, [2][]byte{newPasses[i], newPasses[j]}, fastKDF)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("new pair %d-%d unlock failed: %v", i+1, j+1, err)
		}
		zeroBytes(got)
	}
}

func TestRotateWithPrompterRetryOrderingAndZeroing(t *testing.T) {
	secret := []byte("prompter rotate secret")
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
	oldArts := fastArtifacts(t, secret, oldPasses)

	t.Run("retry old then new", func(t *testing.T) {
		capture, kdf := newCapturingKDF(fastKDF)
		var rawSlices [][]byte
		var oldCalls [][2]int
		var newCalls []int
		newArts, err := rotatePrompterWith([2][]byte{oldArts[1], oldArts[0]}, func(memberIndex, attempt int) ([]byte, error) {
			oldCalls = append(oldCalls, [2]int{memberIndex, attempt})
			var raw []byte
			if memberIndex == 2 && attempt == 1 {
				raw = cloneBytes([]byte("wrong old passphrase phrase"))
			} else {
				raw = cloneBytes(oldPasses[memberIndex-1])
			}
			rawSlices = append(rawSlices, raw)
			return raw, nil
		}, func(memberIndex int) ([]byte, error) {
			newCalls = append(newCalls, memberIndex)
			raw := cloneBytes(newPasses[memberIndex-1])
			rawSlices = append(rawSlices, raw)
			return raw, nil
		}, bytes.NewReader(shiftedPatternBytes(512, 91)), kdf)
		if err != nil {
			t.Fatalf("rotatePrompterWith: %v", err)
		}
		wantOld := [][2]int{{1, 1}, {2, 1}, {2, 2}}
		if len(oldCalls) != len(wantOld) {
			t.Fatalf("oldCalls=%v", oldCalls)
		}
		for i := range wantOld {
			if oldCalls[i] != wantOld[i] {
				t.Fatalf("oldCalls=%v want=%v", oldCalls, wantOld)
			}
		}
		if len(newCalls) != 3 || newCalls[0] != 1 || newCalls[1] != 2 || newCalls[2] != 3 {
			t.Fatalf("newCalls=%v", newCalls)
		}
		for _, raw := range rawSlices {
			assertAllZeroSlice(t, raw)
		}
		capture.assertAllZero(t)
		got, err := unlockWith([2][]byte{newArts[0], newArts[2]}, [2][]byte{newPasses[0], newPasses[2]}, fastKDF)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("rotated artifacts unlock failed: %v", err)
		}
	})

	t.Run("old attempts exhausted", func(t *testing.T) {
		var raws [][]byte
		var calls [][2]int
		newCalled := false
		out, err := rotatePrompterWith(firstTwo(oldArts), func(memberIndex, attempt int) ([]byte, error) {
			calls = append(calls, [2]int{memberIndex, attempt})
			raw := cloneBytes([]byte("wrong old passphrase phrase"))
			raws = append(raws, raw)
			return raw, nil
		}, func(memberIndex int) ([]byte, error) {
			newCalled = true
			return nil, nil
		}, bytes.NewReader(patternBytes(512)), fastKDF)
		assertErrIs(t, err, ErrAuthentication)
		if !artifactsZero(out) || newCalled || len(calls) != 3 {
			t.Fatalf("exhausted old: newCalled=%v calls=%v", newCalled, calls)
		}
		for _, raw := range raws {
			assertAllZeroSlice(t, raw)
		}
	})

	t.Run("old prompt errors and policy", func(t *testing.T) {
		sentinel := errors.New("old prompt failure")
		raw := cloneBytes([]byte("held raw\x00"))
		calls := 0
		out, err := rotatePrompterWith(firstTwo(oldArts), func(memberIndex, attempt int) ([]byte, error) {
			calls++
			return raw, nil
		}, func(memberIndex int) ([]byte, error) { return nil, nil }, bytes.NewReader(patternBytes(512)), fastKDF)
		assertErrIs(t, err, ErrPolicy)
		if !artifactsZero(out) || calls != 1 {
			t.Fatalf("old control policy: calls=%d", calls)
		}
		assertAllZeroSlice(t, raw)

		raw = cloneBytes([]byte("old prompt buf"))
		calls = 0
		out, err = rotatePrompterWith(firstTwo(oldArts), func(memberIndex, attempt int) ([]byte, error) {
			calls++
			return raw, sentinel
		}, func(memberIndex int) ([]byte, error) { return nil, nil }, bytes.NewReader(patternBytes(512)), fastKDF)
		if !errors.Is(err, sentinel) {
			t.Fatalf("old prompt sentinel lost: %v", err)
		}
		assertErrIs(t, err, ErrIO)
		if !artifactsZero(out) || calls != 1 {
			t.Fatalf("old prompt error: calls=%d", calls)
		}
		assertAllZeroSlice(t, raw)

		// Old KDF error is not retried.
		calls = 0
		raw = cloneBytes(oldPasses[0])
		out, err = rotatePrompterWith(firstTwo(oldArts), func(memberIndex, attempt int) ([]byte, error) {
			calls++
			return raw, nil
		}, func(memberIndex int) ([]byte, error) { return nil, nil }, bytes.NewReader(patternBytes(512)), func(pass, salt []byte) ([]byte, error) {
			return nil, sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("old kdf sentinel lost: %v", err)
		}
		assertErrIs(t, err, ErrIO)
		if !artifactsZero(out) || calls != 1 {
			t.Fatalf("old kdf error: calls=%d", calls)
		}
		assertAllZeroSlice(t, raw)
	})

	t.Run("new policy and prompt failure cleanup", func(t *testing.T) {
		validNew := func() []byte { return cloneBytes(newPasses[0]) }
		cases := []struct {
			name    string
			newPass func(i int) []byte
		}{
			{"short", func(i int) []byte { return cloneBytes([]byte("too short")) }},
			{"control", func(i int) []byte { return cloneBytes([]byte("new phrase with\x00ctl")) }},
			{"pairwise duplicate", func(i int) []byte {
				if i == 0 {
					return cloneBytes(newPasses[0])
				}
				return cloneBytes(newPasses[0])
			}},
			{"reuse old", func(i int) []byte {
				if i == 1 {
					return cloneBytes(oldPasses[0])
				}
				return cloneBytes(newPasses[i])
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				capture, kdf := newCapturingKDF(fastKDF)
				var raws [][]byte
				out, err := rotatePrompterWith(firstTwo(oldArts), func(memberIndex, attempt int) ([]byte, error) {
					return cloneBytes(oldPasses[memberIndex-1]), nil
				}, func(memberIndex int) ([]byte, error) {
					raw := tc.newPass(memberIndex - 1)
					raws = append(raws, raw)
					return raw, nil
				}, bytes.NewReader(shiftedPatternBytes(512, 13)), kdf)
				assertErrIs(t, err, ErrPolicy)
				if !artifactsZero(out) {
					t.Fatal("policy failure returned artifacts")
				}
				for _, raw := range raws {
					assertAllZeroSlice(t, raw)
				}
				capture.assertAllZero(t)
				_ = validNew
			})
		}

		sentinel := errors.New("new prompt failure")
		raw := cloneBytes(newPasses[0])
		calls := 0
		out, err := rotatePrompterWith(firstTwo(oldArts), func(memberIndex, attempt int) ([]byte, error) {
			return cloneBytes(oldPasses[memberIndex-1]), nil
		}, func(memberIndex int) ([]byte, error) {
			calls++
			if memberIndex == 1 {
				return raw, sentinel
			}
			return nil, nil
		}, bytes.NewReader(patternBytes(512)), fastKDF)
		if !errors.Is(err, sentinel) {
			t.Fatalf("new prompt sentinel lost: %v", err)
		}
		assertErrIs(t, err, ErrIO)
		if !artifactsZero(out) || calls != 1 {
			t.Fatalf("new prompt error: calls=%d", calls)
		}
		assertAllZeroSlice(t, raw)
	})

	t.Run("new reuse of normalized old from NFD input", func(t *testing.T) {
		nfdOld := []byte("Cafe\u0301-passphrase-old")
		nfdOld3 := [3][]byte{nfdOld, []byte("old correct horse battery 2"), []byte("old correct horse battery 3")}
		arts := fastArtifacts(t, secret, nfdOld3)
		nfcEquivalent := []byte("Caf\u00e9-passphrase-old")
		rawNew := cloneBytes(nfcEquivalent)
		var served bool
		out, err := rotatePrompterWith(firstTwo(arts), func(memberIndex, attempt int) ([]byte, error) {
			return cloneBytes(nfdOld3[memberIndex-1]), nil
		}, func(memberIndex int) ([]byte, error) {
			if memberIndex == 2 && !served {
				served = true
				return rawNew, nil
			}
			return cloneBytes(newPasses[memberIndex-1]), nil
		}, bytes.NewReader(shiftedPatternBytes(512, 55)), fastKDF)
		assertErrIs(t, err, ErrPolicy)
		if !artifactsZero(out) {
			t.Fatal("normalized reuse returned artifacts")
		}
		assertAllZeroSlice(t, rawNew)
	})
}

func TestRotateGenerationBoundsAndVerificationFailure(t *testing.T) {
	secret := []byte("generation bounds")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	newPasses := [3][]byte{
		[]byte("fresh correct horse battery 1"),
		[]byte("fresh correct horse battery 2"),
		[]byte("fresh correct horse battery 3"),
	}
	vid := mustHexArray16(t, vecVaultIDHex)

	// Generation max artifacts must be rejected before prompt/derivation.
	artsMax := fastArtifactsAtGen(t, secret, passes, vid, MaxGeneration, patternBytes(512))
	capture, kdf := newCapturingKDF(fastKDF)
	out, err := rotateWith(firstTwo(artsMax), [2][]byte{passes[0], passes[1]}, newPasses, bytes.NewReader(patternBytes(512)), kdf)
	assertErrIs(t, err, ErrStructural)
	if !artifactsZero(out) {
		t.Fatal("generation max returned artifacts")
	}
	capture.assertNoCalls(t)
	oldCalls := 0
	out, err = rotatePrompterWith(firstTwo(artsMax), func(memberIndex, attempt int) ([]byte, error) {
		oldCalls++
		return cloneBytes(passes[memberIndex-1]), nil
	}, func(memberIndex int) ([]byte, error) {
		return cloneBytes(newPasses[memberIndex-1]), nil
	}, bytes.NewReader(patternBytes(512)), fastKDF)
	assertErrIs(t, err, ErrStructural)
	if !artifactsZero(out) || oldCalls != 0 {
		t.Fatalf("generation max prompter: oldCalls=%d", oldCalls)
	}

	// Generation max-1 rotates successfully to max.
	artsPrev := fastArtifactsAtGen(t, secret, passes, vid, MaxGeneration-1, patternBytes(512))
	newArts, err := rotateWith(firstTwo(artsPrev), [2][]byte{passes[0], passes[1]}, newPasses, bytes.NewReader(shiftedPatternBytes(512, 7)), fastKDF)
	if err != nil {
		t.Fatalf("rotate from max-1: %v", err)
	}
	a := mustParseArtifact(t, newArts[0])
	if a.Generation != MaxGeneration || a.VaultID != vid {
		t.Fatalf("generation max output fields: gen=%d", a.Generation)
	}
	got, err := unlockWith([2][]byte{newArts[1], newArts[2]}, [2][]byte{newPasses[1], newPasses[2]}, fastKDF)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("unlock max generation artifacts failed: %v", err)
	}

	// Verification failure in rotation returns ErrVerify and no artifacts.
	arts := fastArtifacts(t, secret, passes)
	calls := 0
	var captured [][]byte
	kdfBadVerify := func(pass, salt []byte) ([]byte, error) {
		calls++
		captured = append(captured, pass)
		if calls == 11 {
			return make([]byte, ScryptKeyLen), nil
		}
		return fastKDF(pass, salt)
	}
	out, err = rotateWith(firstTwo(arts), [2][]byte{passes[0], passes[1]}, newPasses, bytes.NewReader(shiftedPatternBytes(512, 3)), kdfBadVerify)
	assertErrIs(t, err, ErrVerify)
	if !artifactsZero(out) || calls != 11 {
		t.Fatalf("rotate verify failure: calls=%d outZero=%v", calls, artifactsZero(out))
	}
	for _, s := range captured {
		assertAllZeroSlice(t, s)
	}

	// RNG failure during new build returns ErrIO, zeroes artifacts and owned
	// phrases, and leaves old artifacts untouched.
	oldCopies := [3][]byte{cloneBytes(arts[0]), cloneBytes(arts[1]), cloneBytes(arts[2])}
	// Rotation build draws after old recovery: DEK(32), payload nonce(12),
	// coeff(32), then salt/nonce per member (28 each), total 160 bytes across
	// 9 draw sites. Exercise failure/short read at every byte boundary for both
	// the direct and prompter rotation paths.
	const totalRotateDrawBytes = 32 + 12 + 32 + 3*(16 + 12)
	for limit := 0; limit < totalRotateDrawBytes; limit++ {
		capture, kdf = newCapturingKDF(fastKDF)
		out, err = rotateWith(firstTwo(arts), [2][]byte{passes[0], passes[1]}, newPasses, &failAfterReader{limit: limit, err: errors.New("rotate rng")}, kdf)
		assertErrIs(t, err, ErrIO)
		if !artifactsZero(out) {
			t.Fatalf("rotate rng failure at %d returned artifacts", limit)
		}
		for i := 0; i < 3; i++ {
			if !bytes.Equal(arts[i], oldCopies[i]) {
				t.Fatalf("rotate rng failure at %d modified old artifact %d", limit, i+1)
			}
		}
		capture.assertAllZero(t)
	}
	for limit := 0; limit < totalRotateDrawBytes; limit++ {
		capture, kdf = newCapturingKDF(fastKDF)
		var raws [][]byte
		out, err = rotatePrompterWith(firstTwo(arts),
			func(memberIndex, attempt int) ([]byte, error) {
				raw := cloneBytes(passes[memberIndex-1])
				raws = append(raws, raw)
				return raw, nil
			},
			func(memberIndex int) ([]byte, error) {
				raw := cloneBytes(newPasses[memberIndex-1])
				raws = append(raws, raw)
				return raw, nil
			},
			&failAfterReader{limit: limit, err: io.ErrUnexpectedEOF}, kdf)
		assertErrIs(t, err, ErrIO)
		if !artifactsZero(out) {
			t.Fatalf("rotate prompter rng failure at %d returned artifacts", limit)
		}
		for i := 0; i < 3; i++ {
			if !bytes.Equal(arts[i], oldCopies[i]) {
				t.Fatalf("rotate prompter rng failure at %d modified old artifact %d", limit, i+1)
			}
		}
		for _, raw := range raws {
			assertAllZeroSlice(t, raw)
		}
		capture.assertAllZero(t)
	}
}

func TestRotateFaultInjectionAEADAndKDF(t *testing.T) {
	secret := []byte("rotation fault injection secret")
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
	oldPairPasses := [2][]byte{oldPasses[0], oldPasses[1]}

	checkClean := func(t *testing.T, out [3][]byte) {
		t.Helper()
		if !artifactsZero(out) {
			t.Fatal("fault injection returned artifacts")
		}
		for i := 0; i < 3; i++ {
			if !bytes.Equal(arts[i], oldCopies[i]) {
				t.Fatalf("fault injection modified old artifact %d", i+1)
			}
		}
	}

	t.Run("payload seal failure", func(t *testing.T) {
		sentinel := errors.New("payload seal failure")
		capture, kdf := newCapturingKDF(fastKDF)
		out, err := rotateWithHooks(firstTwo(arts), oldPairPasses, newPasses, bytes.NewReader(shiftedPatternBytes(512, 17)), kdf, &cryptoHooks{
			seal: func(key, nonce, plaintext, aad []byte) ([]byte, error) { return nil, sentinel },
		})
		if !errors.Is(err, ErrVerify) || !errors.Is(err, sentinel) {
			t.Fatalf("payload seal error: %v", err)
		}
		checkClean(t, out)
		capture.assertAllZero(t)
	})

	t.Run("share wrap seal failure", func(t *testing.T) {
		sentinel := errors.New("share seal failure")
		sealCalls := 0
		capture, kdf := newCapturingKDF(fastKDF)
		out, err := rotateWithHooks(firstTwo(arts), oldPairPasses, newPasses, bytes.NewReader(shiftedPatternBytes(512, 19)), kdf, &cryptoHooks{
			seal: func(key, nonce, plaintext, aad []byte) ([]byte, error) {
				sealCalls++
				if sealCalls == 2 {
					return nil, sentinel
				}
				return sealAESGCM(key, nonce, plaintext, aad)
			},
		})
		if !errors.Is(err, ErrVerify) || !errors.Is(err, sentinel) {
			t.Fatalf("share seal error: %v", err)
		}
		if sealCalls != 2 {
			t.Fatalf("seal calls=%d, want 2", sealCalls)
		}
		checkClean(t, out)
		capture.assertAllZero(t)
	})

	t.Run("pre-write open failure", func(t *testing.T) {
		sentinel := errors.New("verification open failure")
		openCalls := 0
		capture, kdf := newCapturingKDF(fastKDF)
		out, err := rotateWithHooks(firstTwo(arts), oldPairPasses, newPasses, bytes.NewReader(shiftedPatternBytes(512, 23)), kdf, &cryptoHooks{
			open: func(key, nonce, ciphertext, aad []byte) ([]byte, error) {
				openCalls++
				// Calls 1..3 are old-secret share/share/payload recovery; fail
				// the first pre-write verification open.
				if openCalls > 3 {
					return nil, sentinel
				}
				return openAESGCM(key, nonce, ciphertext, aad)
			},
		})
		assertErrIs(t, err, ErrVerify)
		if openCalls != 4 {
			t.Fatalf("openCalls=%d, want 4 (old recovery + first verify open)", openCalls)
		}
		checkClean(t, out)
		capture.assertAllZero(t)
	})

	t.Run("new-build KDF failure", func(t *testing.T) {
		sentinel := errors.New("new build kdf failure")
		kdfCalls := 0
		capture, kdf := newCapturingKDF(func(pass, salt []byte) ([]byte, error) {
			kdfCalls++
			if kdfCalls == 3 {
				return nil, sentinel
			}
			return fastKDF(pass, salt)
		})
		out, err := rotateWithHooks(firstTwo(arts), oldPairPasses, newPasses, bytes.NewReader(shiftedPatternBytes(512, 29)), kdf, nil)
		if !errors.Is(err, ErrIO) || !errors.Is(err, sentinel) {
			t.Fatalf("new build kdf error: %v", err)
		}
		if capture.calls != 3 {
			t.Fatalf("kdf calls=%d, want 3", capture.calls)
		}
		checkClean(t, out)
		capture.assertAllZero(t)
	})

	t.Run("prompter seal failure cleans callback buffers", func(t *testing.T) {
		sentinel := errors.New("prompter seal failure")
		var raws [][]byte
		capture, kdf := newCapturingKDF(fastKDF)
		out, err := rotatePrompterWithHooks(firstTwo(arts), func(memberIndex, attempt int) ([]byte, error) {
			raw := cloneBytes(oldPasses[memberIndex-1])
			raws = append(raws, raw)
			return raw, nil
		}, func(memberIndex int) ([]byte, error) {
			raw := cloneBytes(newPasses[memberIndex-1])
			raws = append(raws, raw)
			return raw, nil
		}, bytes.NewReader(shiftedPatternBytes(512, 31)), kdf, &cryptoHooks{
			seal: func(key, nonce, plaintext, aad []byte) ([]byte, error) { return nil, sentinel },
		})
		if !errors.Is(err, ErrVerify) || !errors.Is(err, sentinel) {
			t.Fatalf("prompter seal error: %v", err)
		}
		checkClean(t, out)
		capture.assertAllZero(t)
		for _, raw := range raws {
			assertAllZeroSlice(t, raw)
		}
	})
}

func TestSelfTestPairsAndErrors(t *testing.T) {
	secret := []byte("selftest secret")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	arts := fastArtifacts(t, secret, passes)

	t.Run("all pairs pass shuffled input", func(t *testing.T) {
		passCopies := [3][]byte{cloneBytes(passes[0]), cloneBytes(passes[1]), cloneBytes(passes[2])}
		res, err := selfTestWith([3][]byte{arts[2], arts[0], arts[1]}, [3][]byte{passes[2], passes[0], passes[1]}, fastKDF)
		if err != nil {
			t.Fatalf("selftest: %v", err)
		}
		if !res.AllPass {
			t.Fatalf("all pass expected: %+v", res)
		}
		wantPairs := [3][2]int{{1, 2}, {1, 3}, {2, 3}}
		for i, p := range res.Pairs {
			if p.A != wantPairs[i][0] || p.B != wantPairs[i][1] || !p.Pass {
				t.Fatalf("pair %d = %+v", i, p)
			}
		}
		for i := 0; i < 3; i++ {
			if !bytes.Equal(passes[i], passCopies[i]) {
				t.Fatalf("selftest mutated passphrase %d", i+1)
			}
		}
	})

	t.Run("wrong passphrase fails two pairs", func(t *testing.T) {
		bad := [3][]byte{passes[0], []byte("wrong passphrase phrase"), passes[2]}
		res, err := selfTestWith(arts, bad, fastKDF)
		if err != nil {
			t.Fatalf("selftest wrong phrase: %v", err)
		}
		if res.AllPass {
			t.Fatal("wrong passphrase reported all pass")
		}
		if res.Pairs[0].Pass || !res.Pairs[1].Pass || res.Pairs[2].Pass {
			t.Fatalf("unexpected pair results: %+v", res.Pairs)
		}
	})

	t.Run("all wrong fails all pairs", func(t *testing.T) {
		bad := [3][]byte{[]byte("wrong passphrase 1"), []byte("wrong passphrase 2"), []byte("wrong passphrase 3")}
		res, err := selfTestWith(arts, bad, fastKDF)
		if err != nil {
			t.Fatalf("selftest all wrong: %v", err)
		}
		if res.AllPass || res.Pairs[0].Pass || res.Pairs[1].Pass || res.Pairs[2].Pass {
			t.Fatalf("unexpected results: %+v", res)
		}
	})

	t.Run("structural and policy errors before derivation", func(t *testing.T) {
		a2 := mustParseArtifact(t, arts[1])
		a2DiffVault := a2
		a2DiffVault.VaultID[0] ^= 0x01
		a2DiffPayload := a2
		a2DiffPayload.Payload.Ciphertext = cloneBytes(a2.Payload.Ciphertext)
		a2DiffPayload.Payload.Ciphertext[0] ^= 0x01
		a2Dup := a2
		a2Dup.MemberIndex = 1
		cases := []struct {
			name string
			arts [3][]byte
		}{
			{"malformed", [3][]byte{arts[0], []byte("{"), arts[2]}},
			{"duplicate index", [3][]byte{arts[0], mustMarshalArtifact(t, a2Dup), arts[2]}},
			{"vault mismatch", [3][]byte{arts[0], mustMarshalArtifact(t, a2DiffVault), arts[2]}},
			{"payload mismatch", [3][]byte{arts[0], mustMarshalArtifact(t, a2DiffPayload), arts[2]}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				capture, kdf := newCapturingKDF(fastKDF)
				res, err := selfTestWith(tc.arts, passes, kdf)
				assertErrIs(t, err, ErrStructural)
				if res.AllPass {
					t.Fatal("structural error reported all pass")
				}
				capture.assertNoCalls(t)
			})
		}
		capture, kdf := newCapturingKDF(fastKDF)
		ctrl := [3][]byte{passes[0], append([]byte("correct horse\x00"), 'x'), passes[2]}
		_, err := selfTestWith(arts, ctrl, kdf)
		assertErrIs(t, err, ErrPolicy)
		capture.assertNoCalls(t)
	})

	t.Run("kdf error propagates", func(t *testing.T) {
		sentinel := errors.New("selftest kdf error")
		res, err := selfTestWith(arts, passes, func(pass, salt []byte) ([]byte, error) {
			return nil, sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("selftest kdf error lost: %v", err)
		}
		assertErrIs(t, err, ErrIO)
		if res.AllPass {
			t.Fatal("kdf error reported pass")
		}
	})
}

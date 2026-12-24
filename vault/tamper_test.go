package vault

import (
	"bytes"
	"errors"
	"testing"
)

func TestTamperMatrixAndPairMatching(t *testing.T) {
	secret := []byte("tamper matrix secret\x00")
	passes := [3][]byte{
		[]byte("correct horse battery one"),
		[]byte("correct horse battery two"),
		[]byte("correct horse battery three"),
	}
	arts := fastArtifacts(t, secret, passes)
	mutateArtifact := func(mod func(*Artifact)) [2][]byte {
		x := mustParseArtifact(t, arts[1])
		mod(&x)
		return [2][]byte{arts[0], mustMarshalArtifact(t, x)}
	}
	structuralCases := []struct {
		name string
		arts [2][]byte
	}{
		{
			"format unsupported one artifact",
			[2][]byte{arts[0], bytes.Replace(arts[1], []byte(FormatV1), []byte("family-vault-member/v2"), 1)},
		},
		{"vault_id one artifact", mutateArtifact(func(x *Artifact) { x.VaultID[0] ^= 1 })},
		{"generation one artifact", mutateArtifact(func(x *Artifact) { x.Generation = 2 })},
		{"member_index duplicate", mutateArtifact(func(x *Artifact) { x.MemberIndex = 1 })},
		{"payload nonce one artifact", mutateArtifact(func(x *Artifact) { x.Payload.Nonce[0] ^= 1 })},
		{"payload ciphertext one artifact", mutateArtifact(func(x *Artifact) {
			x.Payload.Ciphertext = cloneBytes(x.Payload.Ciphertext)
			x.Payload.Ciphertext[0] ^= 1
		})},
		{
			"malformed JSON",
			[2][]byte{arts[0], []byte(`{"format":"family-vault-member/v1"`)},
		},
		{"member_index out of range", [2][]byte{arts[0], bytes.Replace(arts[1], []byte(`"member_index":2`), []byte(`"member_index":4`), 1)}},
		{"truncated field boundary", [2][]byte{arts[0], arts[1][:len(arts[1])-20]}},
		{"empty file", [2][]byte{arts[0], {}}},
	}
	for _, tc := range structuralCases {
		t.Run("structural/"+tc.name, func(t *testing.T) {
			capture, kdf := newCapturingKDF(fastKDF)
			got, err := unlockWith(tc.arts, [2][]byte{passes[0], passes[1]}, kdf)
			assertErrIs(t, err, ErrStructural)
			if got != nil {
				t.Fatal("structural tamper returned plaintext")
			}
			capture.assertNoCalls(t)
			askCalls := 0
			got, err = unlockWithPrompter(tc.arts, func(memberIndex, attempt int) ([]byte, error) {
				askCalls++
				return cloneBytes(passes[memberIndex-1]), nil
			}, fastKDF)
			assertErrIs(t, err, ErrStructural)
			if got != nil || askCalls != 0 {
				t.Fatalf("structural tamper prompted: calls=%d", askCalls)
			}
		})
	}

	authCases := []struct {
		name string
		arts [2][]byte
	}{
		{"member_index changed distinct", mutateArtifact(func(x *Artifact) { x.MemberIndex = 3 })},
		{"salt one artifact", mutateArtifact(func(x *Artifact) { x.MemberShare.Salt[0] ^= 1 })},
		{"share nonce one artifact", mutateArtifact(func(x *Artifact) { x.MemberShare.Nonce[0] ^= 1 })},
		{"wrapped one artifact", mutateArtifact(func(x *Artifact) { x.MemberShare.Wrapped[0] ^= 1 })},
		{
			"vault_id both artifacts",
			func() [2][]byte {
				a := mustParseArtifact(t, arts[0])
				b := mustParseArtifact(t, arts[1])
				a.VaultID[0] ^= 1
				b.VaultID = a.VaultID
				return [2][]byte{mustMarshalArtifact(t, a), mustMarshalArtifact(t, b)}
			}(),
		},
		{
			"generation both artifacts",
			func() [2][]byte {
				a := mustParseArtifact(t, arts[0])
				b := mustParseArtifact(t, arts[1])
				a.Generation = 7
				b.Generation = 7
				return [2][]byte{mustMarshalArtifact(t, a), mustMarshalArtifact(t, b)}
			}(),
		},
		{
			"payload nonce both artifacts",
			func() [2][]byte {
				a := mustParseArtifact(t, arts[0])
				b := mustParseArtifact(t, arts[1])
				a.Payload.Nonce[0] ^= 1
				b.Payload.Nonce = a.Payload.Nonce
				return [2][]byte{mustMarshalArtifact(t, a), mustMarshalArtifact(t, b)}
			}(),
		},
		{
			"payload ciphertext both artifacts",
			func() [2][]byte {
				a := mustParseArtifact(t, arts[0])
				b := mustParseArtifact(t, arts[1])
				a.Payload.Ciphertext = cloneBytes(a.Payload.Ciphertext)
				a.Payload.Ciphertext[0] ^= 1
				b.Payload.Ciphertext = cloneBytes(a.Payload.Ciphertext)
				return [2][]byte{mustMarshalArtifact(t, a), mustMarshalArtifact(t, b)}
			}(),
		},
		{
			"swapped wrapped shares",
			func() [2][]byte {
				a := mustParseArtifact(t, arts[0])
				b := mustParseArtifact(t, arts[1])
				a.MemberShare.Wrapped = b.MemberShare.Wrapped
				b.MemberShare.Wrapped = mustParseArtifact(t, arts[0]).MemberShare.Wrapped
				return [2][]byte{mustMarshalArtifact(t, a), mustMarshalArtifact(t, b)}
			}(),
		},
		{
			"swapped salts",
			func() [2][]byte {
				a := mustParseArtifact(t, arts[0])
				b := mustParseArtifact(t, arts[1])
				a.MemberShare.Salt, b.MemberShare.Salt = b.MemberShare.Salt, a.MemberShare.Salt
				return [2][]byte{mustMarshalArtifact(t, a), mustMarshalArtifact(t, b)}
			}(),
		},
		{
			"swapped share nonces",
			func() [2][]byte {
				a := mustParseArtifact(t, arts[0])
				b := mustParseArtifact(t, arts[1])
				a.MemberShare.Nonce, b.MemberShare.Nonce = b.MemberShare.Nonce, a.MemberShare.Nonce
				return [2][]byte{mustMarshalArtifact(t, a), mustMarshalArtifact(t, b)}
			}(),
		},
		{
			"swapped full member_share",
			func() [2][]byte {
				a := mustParseArtifact(t, arts[0])
				b := mustParseArtifact(t, arts[1])
				a.MemberShare, b.MemberShare = b.MemberShare, a.MemberShare
				return [2][]byte{mustMarshalArtifact(t, a), mustMarshalArtifact(t, b)}
			}(),
		},
	}
	for _, tc := range authCases {
		t.Run("auth/"+tc.name, func(t *testing.T) {
			capture, kdf := newCapturingKDF(fastKDF)
			got, err := unlockWith(tc.arts, [2][]byte{passes[0], passes[1]}, kdf)
			assertErrIs(t, err, ErrAuthentication)
			if got != nil {
				t.Fatalf("auth tamper returned %d plaintext bytes", len(got))
			}
			if err.Error() != ErrAuthentication.Error() {
				t.Fatalf("non-generic auth error: %q", err.Error())
			}
			if capture.calls == 0 {
				t.Fatal("expected post-prompt KDF calls for auth case")
			}
		})
	}

	// Pair validation across different vaults and generations.
	vid := mustParseArtifact(t, arts[0]).VaultID
	gen2Arts := fastArtifactsAtGen(t, secret, passes, vid, 2, patternBytes(512))
	got, err := unlockWith([2][]byte{arts[0], gen2Arts[1]}, [2][]byte{passes[0], passes[1]}, fastKDF)
	assertErrIs(t, err, ErrStructural)
	if got != nil {
		t.Fatal("cross-generation pair returned plaintext")
	}
	otherSecret := []byte("other vault secret")
	otherArts := fastArtifacts(t, otherSecret, passes)
	got, err = unlockWith([2][]byte{arts[0], otherArts[1]}, [2][]byte{passes[0], passes[1]}, fastKDF)
	assertErrIs(t, err, ErrStructural)
	if got != nil {
		t.Fatal("cross-vault pair returned plaintext")
	}

	// Sibling rotations/forks at the same generation sharing vault_id/indices
	// but with different fresh payload material must fail structurally when
	// mixed, both for unlock pairs and selftest triples.
	forkA := fastArtifactsAtGen(t, secret, passes, vid, 2, patternBytes(512))
	forkB := fastArtifactsAtGen(t, secret, passes, vid, 2, shiftedPatternBytes(512, 99))
	got, err = unlockWith([2][]byte{forkA[0], forkB[1]}, [2][]byte{passes[0], passes[1]}, fastKDF)
	assertErrIs(t, err, ErrStructural)
	if got != nil {
		t.Fatal("fork-mixed pair returned plaintext")
	}
	capture, kdf := newCapturingKDF(fastKDF)
	_, err = selfTestWith([3][]byte{forkA[0], forkB[1], forkB[2]}, passes, kdf)
	assertErrIs(t, err, ErrStructural)
	capture.assertNoCalls(t)
	got, err = unlockWith([2][]byte{forkA[0], forkA[1]}, [2][]byte{passes[0], passes[1]}, fastKDF)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("fork A pair failed: %v", err)
	}
	zeroBytes(got)

	// A single artifact yields one 33-byte share only; it cannot be combined
	// to a DEK without a second distinct valid share.
	share1, err := unwrapShareNorm(mustParseArtifact(t, arts[0]), []byte("correct horse battery one"), fastKDF)
	if err != nil {
		t.Fatalf("single share unwrap: %v", err)
	}
	if len(share1) != ShareBytes || share1[32] != 1 {
		t.Fatalf("single share malformed: len=%d x=%d", len(share1), share1[32])
	}
	if _, err := combineShares(1, share1, 1, share1); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("single share combined with itself: %v", err)
	}
	if _, err := combineShares(1, share1, 3, share1); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("single share combined at wrong index: %v", err)
	}
}

func TestAEADHelpersRejectInvalidParameters(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, err := sealAESGCM(key[:31], nonce, []byte("x"), nil); err == nil {
		t.Fatal("seal accepted 31-byte key")
	}
	if _, err := sealAESGCM(key, nonce[:11], []byte("x"), nil); err == nil {
		t.Fatal("seal accepted 11-byte nonce")
	}
	if _, err := sealAESGCM(key, nonce, []byte{}, nil); err != nil {
		t.Fatalf("seal empty plaintext: %v", err)
	}
	ct, err := sealAESGCM(key, nonce, []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openAESGCM(key[:31], nonce, ct, nil); err == nil {
		t.Fatal("open accepted 31-byte key")
	}
	if _, err := openAESGCM(key, nonce[:11], ct, nil); err == nil {
		t.Fatal("open accepted 11-byte nonce")
	}
	if _, err := openAESGCM(key, nonce, ct[:15], nil); err == nil {
		t.Fatal("open accepted short ciphertext")
	}
}

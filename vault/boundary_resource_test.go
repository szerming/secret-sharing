package vault

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const oneMiBArtifactTargetBytes = 3 << 19 // 1.5 MiB TGT-04 target
const oneMiBArtifactExactBytes = 1398436  // exact canonical 1 MiB secret artifact size

func oneMiBPattern() []byte {
	b := make([]byte, MaxSecretBytes)
	for i := range b {
		b[i] = byte((i*131 + 7) & 0xff)
	}
	return b
}

func forcedGCCount(t testing.TB) uint64 {
	t.Helper()
	s := []metrics.Sample{{Name: "/gc/cycles/forced:gc-cycles"}}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindUint64 {
		t.Fatalf("unexpected forced GC metric kind: %v", s[0].Value.Kind())
	}
	return s[0].Value.Uint64()
}

// TestMaxSecretBoundaryEndToEndRealScrypt exercises the exact 1 MiB boundary
// through every public operation with the real pinned scrypt suite: create,
// unlock all three pairs, selftest, rotate, and unlock of both old and new
// generations. It also checks the artifact size target, format cap, and exact
// ciphertext/secret length relation.
func TestMaxSecretBoundaryEndToEndRealScrypt(t *testing.T) {
	secret := oneMiBPattern()
	if len(secret) != MaxSecretBytes {
		t.Fatalf("fixture length %d", len(secret))
	}
	passes := [3][]byte{
		[]byte("boundary passphrase alpha one"),
		[]byte("boundary passphrase bravo two"),
		[]byte("boundary passphrase charlie three"),
	}

	arts, err := Create(secret, passes)
	if err != nil {
		t.Fatalf("Create(1 MiB): %v", err)
	}
	origArts := [3][]byte{cloneBytes(arts[0]), cloneBytes(arts[1]), cloneBytes(arts[2])}
	t.Logf("1 MiB artifact sizes: %d, %d, %d bytes", len(arts[0]), len(arts[1]), len(arts[2]))
	var parsed [3]Artifact
	for i := range arts {
		if len(arts[i]) != oneMiBArtifactExactBytes {
			t.Fatalf("artifact %d size %d, want exact %d bytes", i+1, len(arts[i]), oneMiBArtifactExactBytes)
		}
		if len(arts[i]) > oneMiBArtifactTargetBytes {
			t.Fatalf("artifact %d size %d exceeds 1.5 MiB target", i+1, len(arts[i]))
		}
		if len(arts[i]) > MaxArtifactBytes {
			t.Fatalf("artifact %d size %d exceeds 2 MiB format max", i+1, len(arts[i]))
		}
		a, err := ParseArtifact(arts[i])
		if err != nil {
			t.Fatalf("ParseArtifact(artifact %d): %v", i+1, err)
		}
		parsed[i] = a
		if len(a.Payload.Ciphertext) != MaxCiphertextBytes {
			t.Fatalf("artifact %d ciphertext len %d, want %d (secret+16)", i+1, len(a.Payload.Ciphertext), MaxCiphertextBytes)
		}
		if len(a.Payload.Ciphertext) != len(secret)+TagBytes {
			t.Fatalf("artifact %d ciphertext/secret length relation wrong", i+1)
		}
		if a.MemberIndex != i+1 || a.Generation != 1 || a.VaultID != parsed[0].VaultID {
			t.Fatalf("artifact %d metadata mismatch", i+1)
		}
	}
	if bytes.Equal(parsed[0].Payload.Ciphertext, secret) {
		t.Fatal("payload ciphertext equals plaintext")
	}

	// All three pairs unlock exact 1 MiB bytes with the real KDF.
	pairs := [3][2]int{{0, 1}, {0, 2}, {1, 2}}
	for _, pair := range pairs {
		pt, err := Unlock(pairOf(arts, pair[0], pair[1]), [2][]byte{passes[pair[0]], passes[pair[1]]})
		if err != nil {
			t.Fatalf("Unlock pair %d-%d: %v", pair[0]+1, pair[1]+1, err)
		}
		if len(pt) != len(secret) || !bytes.Equal(pt, secret) {
			t.Fatalf("Unlock pair %d-%d mismatch (len=%d)", pair[0]+1, pair[1]+1, len(pt))
		}
		zeroBytes(pt) // returned secret is caller-owned
	}

	// Selftest uses three real derivations and reports all pairs pass.
	res, err := SelfTest(arts, passes)
	if err != nil {
		t.Fatalf("SelfTest: %v", err)
	}
	if !res.AllPass || !res.Pairs[0].Pass || !res.Pairs[1].Pass || !res.Pairs[2].Pass {
		t.Fatalf("SelfTest result: %+v", res)
	}

	// Rotation at the 1 MiB boundary preserves the exact secret and vault ID,
	// increments generation, and leaves old artifacts untouched.
	newPasses := [3][]byte{
		[]byte("rotated boundary phrase alpha"),
		[]byte("rotated boundary phrase bravo"),
		[]byte("rotated boundary phrase charlie"),
	}
	rotated, err := Rotate(pairOf(arts, 0, 1), [2][]byte{passes[0], passes[1]}, newPasses)
	if err != nil {
		t.Fatalf("Rotate(1 MiB): %v", err)
	}
	for i := range arts {
		if !bytes.Equal(arts[i], origArts[i]) {
			t.Fatalf("old artifact %d mutated by Rotate", i+1)
		}
	}
	for i := range rotated {
		if len(rotated[i]) != oneMiBArtifactExactBytes {
			t.Fatalf("rotated artifact %d size %d, want exact %d bytes", i+1, len(rotated[i]), oneMiBArtifactExactBytes)
		}
		if len(rotated[i]) > oneMiBArtifactTargetBytes || len(rotated[i]) > MaxArtifactBytes {
			t.Fatalf("rotated artifact %d size %d out of bounds", i+1, len(rotated[i]))
		}
		a, err := ParseArtifact(rotated[i])
		if err != nil {
			t.Fatalf("ParseArtifact(rotated %d): %v", i+1, err)
		}
		if len(a.Payload.Ciphertext) != MaxCiphertextBytes || a.Generation != 2 || a.VaultID != parsed[0].VaultID || a.MemberIndex != i+1 {
			t.Fatalf("rotated artifact %d metadata/length wrong: gen=%d idx=%d ct=%d", i+1, a.Generation, a.MemberIndex, len(a.Payload.Ciphertext))
		}
	}
	// New pair unlocks exact bytes; old pair still unlocks old secret.
	pt, err := Unlock(pairOf(rotated, 1, 2), [2][]byte{newPasses[1], newPasses[2]})
	if err != nil || !bytes.Equal(pt, secret) {
		t.Fatalf("new rotated pair unlock failed or mismatch: err=%v len=%d", err, len(pt))
	}
	oldPT, err := Unlock(pairOf(arts, 0, 2), [2][]byte{passes[0], passes[2]})
	if err != nil || !bytes.Equal(oldPT, secret) {
		t.Fatalf("old pair unlock failed or mismatch: err=%v len=%d", err, len(oldPT))
	}
}

// TestGrowthBoundsRejectedBeforeKDFAndPublication checks the 1 MiB + 1 growth
// limit at core entry points: rejected before any KDF call, encryption, or
// artifact return. Oversized ciphertext artifacts are also rejected before KDF
// in unlock, rotate, and selftest.
func TestGrowthBoundsRejectedBeforeKDFAndPublication(t *testing.T) {
	passes := [3][]byte{
		[]byte("growth passphrase alpha one"),
		[]byte("growth passphrase bravo two"),
		[]byte("growth passphrase charlie three"),
	}
	for _, n := range []int{0, MaxSecretBytes + 1} {
		capture, kdf := newCapturingKDF(fastKDF)
		out, err := createWith(make([]byte, n), passes, &failAfterReader{limit: 0, err: fmt.Errorf("must not read")}, kdf)
		assertErrIs(t, err, ErrUsage)
		capture.assertNoCalls(t)
		if !artifactsZero(out) {
			t.Fatalf("secret size %d returned artifacts", n)
		}
	}

	// Max accepted secret with the fast KDF proves exact ciphertext maximum.
	artsMax, err := createWith(make([]byte, MaxSecretBytes), passes, bytes.NewReader(patternBytes(512)), fastKDF)
	if err != nil {
		t.Fatalf("max secret fast create: %v", err)
	}
	for i := range artsMax {
		a := mustParseArtifact(t, artsMax[i])
		if len(a.Payload.Ciphertext) != MaxCiphertextBytes {
			t.Fatalf("max artifact %d ciphertext len %d", i+1, len(a.Payload.Ciphertext))
		}
	}

	validArts, err := createWith([]byte("growth small secret"), passes, bytes.NewReader(patternBytes(512)), fastKDF)
	if err != nil {
		t.Fatal(err)
	}

	badCT := base64.RawURLEncoding.EncodeToString(make([]byte, MaxCiphertextBytes+1))
	base := vecArtifact1JSON
	if !strings.Contains(base, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`) {
		t.Fatal("fixture changed")
	}
	tooLong := []byte(strings.Replace(base, `ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG`, badCT, 1))
	if _, err := ParseArtifact(tooLong); err == nil {
		t.Fatal("ParseArtifact accepted ciphertext max+1")
	} else {
		assertErrIs(t, err, ErrStructural)
	}

	capture, kdf := newCapturingKDF(fastKDF)
	_, err = unlockWith([2][]byte{validArts[1], tooLong}, [2][]byte{passes[0], passes[1]}, kdf)
	assertErrIs(t, err, ErrStructural)
	capture.assertNoCalls(t)

	capture, kdf = newCapturingKDF(fastKDF)
	_, err = rotateWith([2][]byte{validArts[0], tooLong}, [2][]byte{passes[0], passes[1]}, passes, bytes.NewReader(patternBytes(1024)), kdf)
	assertErrIs(t, err, ErrStructural)
	capture.assertNoCalls(t)

	capture, kdf = newCapturingKDF(fastKDF)
	_, err = selfTestWith([3][]byte{validArts[0], tooLong, validArts[2]}, passes, kdf)
	assertErrIs(t, err, ErrStructural)
	capture.assertNoCalls(t)
}

// TestSequentialKDFGCAndBoundedReclamation verifies every core operation runs
// derivations strictly sequentially, calls runtime.GC after each derived key
// release (releaseDerivedKey), and zeroes every derived key.
func TestSequentialKDFGCAndBoundedReclamation(t *testing.T) {
	secret := []byte("sequential kdf test secret")
	passes := [3][]byte{
		[]byte("sequential passphrase alpha one"),
		[]byte("sequential passphrase bravo two"),
		[]byte("sequential passphrase charlie three"),
	}
	newPasses := [3][]byte{
		[]byte("sequential new phrase alpha one"),
		[]byte("sequential new phrase bravo two"),
		[]byte("sequential new phrase charlie three"),
	}

	baseArts, err := createWith(secret, passes, bytes.NewReader(patternBytes(512)), fastKDF)
	if err != nil {
		t.Fatal(err)
	}

	type tracker struct {
		active    int32
		maxActive int32
		calls     int32
		overlap   int32
		keys      [][]byte
		passes    [][]byte
	}
	newTracked := func() (*tracker, kdfFunc) {
		tr := &tracker{}
		return tr, func(pass, salt []byte) ([]byte, error) {
			cur := atomic.AddInt32(&tr.active, 1)
			for {
				old := atomic.LoadInt32(&tr.maxActive)
				if cur <= old || atomic.CompareAndSwapInt32(&tr.maxActive, old, cur) {
					break
				}
			}
			if cur != 1 {
				atomic.StoreInt32(&tr.overlap, 1)
			}
			atomic.AddInt32(&tr.calls, 1)
			tr.passes = append(tr.passes, pass)
			// Yield/sleep so any concurrent derivation would overlap visibly.
			runtime.Gosched()
			time.Sleep(time.Millisecond)
			key, err := fastKDF(pass, salt)
			atomic.AddInt32(&tr.active, -1)
			if key != nil {
				tr.keys = append(tr.keys, key)
			}
			return key, err
		}
	}
	check := func(name string, tr *tracker, wantCalls int, gcBefore, gcAfter uint64) {
		t.Helper()
		if got := atomic.LoadInt32(&tr.calls); got != int32(wantCalls) {
			t.Fatalf("%s: KDF calls=%d want %d", name, got, wantCalls)
		}
		if atomic.LoadInt32(&tr.overlap) != 0 || atomic.LoadInt32(&tr.maxActive) != 1 {
			t.Fatalf("%s: concurrent KDF detected maxActive=%d overlap=%d", name, tr.maxActive, tr.overlap)
		}
		if atomic.LoadInt32(&tr.active) != 0 {
			t.Fatalf("%s: KDF still active after operation", name)
		}
		if delta := gcAfter - gcBefore; delta < uint64(wantCalls) {
			t.Fatalf("%s: forced GC cycles delta=%d, want >= %d derivation calls", name, delta, wantCalls)
		}
		for i, key := range tr.keys {
			for j, b := range key {
				if b != 0 {
					t.Fatalf("%s: derived key %d byte %d was not zeroed", name, i, j)
				}
			}
		}
		for i, p := range tr.passes {
			for j, b := range p {
				if b != 0 {
					t.Fatalf("%s: normalized passphrase %d byte %d was not zeroed", name, i, j)
				}
			}
		}
	}

	// create: 3 wraps + 6 pre-write pair derivations = 9.
	tr, derive := newTracked()
	g0 := forcedGCCount(t)
	_, err = createWith(secret, passes, bytes.NewReader(patternBytes(512)), derive)
	if err != nil {
		t.Fatalf("createWith: %v", err)
	}
	check("create", tr, 9, g0, forcedGCCount(t))

	// unlock: 2 member unwraps = 2.
	tr, derive = newTracked()
	g0 = forcedGCCount(t)
	pt, err := unlockWith(firstTwo(baseArts), [2][]byte{passes[0], passes[1]}, derive)
	if err != nil || !bytes.Equal(pt, secret) {
		t.Fatalf("unlockWith: %v", err)
	}
	check("unlock", tr, 2, g0, forcedGCCount(t))

	// selftest: 3 member unwraps = 3.
	tr, derive = newTracked()
	g0 = forcedGCCount(t)
	res, err := selfTestWith(baseArts, passes, derive)
	if err != nil || !res.AllPass {
		t.Fatalf("selfTestWith: %v %+v", err, res)
	}
	check("selftest", tr, 3, g0, forcedGCCount(t))

	// rotate: 2 old unwraps + 3 new wraps + 6 pre-write = 11.
	tr, derive = newTracked()
	g0 = forcedGCCount(t)
	_, err = rotateWith(firstTwo(baseArts), [2][]byte{passes[0], passes[1]}, newPasses, bytes.NewReader(patternBytes(1024)), derive)
	if err != nil {
		t.Fatalf("rotateWith: %v", err)
	}
	check("rotate", tr, 11, g0, forcedGCCount(t))
}

// TestProductionOperationsUsePinnedKDFOnly statically verifies that every
// public core operation obtains its KDF from deriveWrappingKey, that the only
// scrypt.Key call is in kdf.go with the four pinned constants, that
// releaseDerivedKey calls runtime.GC, and that core production code starts no
// goroutines (so derivations cannot overlap).
func TestProductionOperationsUsePinnedKDFOnly(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	wantPublic := map[string]string{
		"Create":             "createWith",
		"Unlock":             "unlockWith",
		"UnlockWithPrompter": "unlockWithPrompter",
		"Rotate":             "rotateWith",
		"RotateWithPrompter": "rotatePrompterWith",
		"SelfTest":           "selfTestWith",
	}
	foundPublic := map[string]bool{}
	scryptCalls := 0
	fset := token.NewFileSet()
	hasGC := false
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := goparser.ParseFile(fset, filepath.Join(".", name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.GoStmt:
				t.Errorf("%s starts a goroutine; derivations must remain sequential", name)
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok || pkg.Name != "scrypt" || sel.Sel.Name != "Key" {
					return true
				}
				scryptCalls++
				if name != "kdf.go" {
					t.Errorf("scrypt.Key called outside kdf.go in %s", name)
				}
				if len(x.Args) != 6 {
					t.Errorf("scrypt.Key has %d args, want 6 pinned arguments", len(x.Args))
					return true
				}
				for i, want := range []string{"", "", "ScryptN", "ScryptR", "ScryptP", "ScryptKeyLen"} {
					if want == "" {
						continue
					}
					id, ok := x.Args[i].(*ast.Ident)
					if !ok || id.Name != want {
						t.Errorf("scrypt.Key arg %d is not pinned %s", i, want)
					}
				}
			}
			return true
		})
		// Public operation entry points must pass deriveWrappingKey.
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !fn.Name.IsExported() || fn.Body == nil {
				continue
			}
			wantCallee, isOp := wantPublic[fn.Name.Name]
			if !isOp {
				continue
			}
			foundPublic[fn.Name.Name] = true
			okPass := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok || id.Name != wantCallee || len(call.Args) < 2 {
					return true
				}
				last, ok := call.Args[len(call.Args)-1].(*ast.Ident)
				if ok && last.Name == "deriveWrappingKey" {
					okPass = true
				}
				return true
			})
			if !okPass {
				t.Errorf("%s does not call %s with deriveWrappingKey", fn.Name.Name, wantCallee)
			}
		}
		if name == "kdf.go" {
			raw, err := os.ReadFile(filepath.Join(".", name))
			if err != nil {
				t.Fatal(err)
			}
			hasGC = strings.Contains(string(raw), "runtime.GC()") && strings.Contains(string(raw), "debug.FreeOSMemory()")
		}
	}
	if scryptCalls != 1 {
		t.Fatalf("expected exactly 1 scrypt.Key call in production core, found %d", scryptCalls)
	}
	for name := range wantPublic {
		if !foundPublic[name] {
			t.Errorf("public operation %s not found", name)
		}
	}
	if !hasGC {
		t.Fatal("releaseDerivedKey does not call runtime.GC() and debug.FreeOSMemory()")
	}
}

package vault

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGF256KATs(t *testing.T) {
	if got := gfMul(0x57, 0x83); got != 0xC1 {
		t.Fatalf("gfMul(0x57,0x83) = %#x, want 0xC1", got)
	}
	if got := gfInv(0x53); got != 0xCA {
		t.Fatalf("gfInv(0x53) = %#x, want 0xCA", got)
	}
	if got := gfMul(0x53, 0xCA); got != 0x01 {
		t.Fatalf("gfMul(0x53,0xCA) = %#x, want 1", got)
	}
	if got := gfDiv(0x83, 0x57); got != 0xF2 {
		t.Fatalf("gfDiv(0x83,0x57) = %#x, want 0xF2", got)
	}
	if got := gfMul(0xF2, 0x57); got != 0x83 {
		t.Fatalf("gfMul(0xF2,0x57) = %#x, want 0x83", got)
	}
	if gfMul(0, 0x57) != 0 {
		t.Fatal("gfMul(0, x) != 0")
	}
	for a := 1; a <= 255; a++ {
		if got := gfMul(byte(a), gfInv(byte(a))); got != 1 {
			t.Fatalf("a=%#x inverse product = %#x", a, got)
		}
	}
}

func TestShamirFixedCoefficientKAT(t *testing.T) {
	dek := mustHex(t, vecDEKHex)
	coeff := mustHex(t, vecCoeffHex)
	shares, err := splitDEKWithCoefficients(dek, coeff)
	if err != nil {
		t.Fatalf("splitDEKWithCoefficients: %v", err)
	}
	want := [3]string{vecShare1Hex, vecShare2Hex, vecShare3Hex}
	for i := 0; i < 3; i++ {
		if hex.EncodeToString(shares[i][:]) != want[i] {
			t.Fatalf("share %d mismatch:\n got: %x\nwant: %s", i+1, shares[i][:], want[i])
		}
		if shares[i][32] != byte(i+1) {
			t.Fatalf("share %d x tag = %d", i+1, shares[i][32])
		}
		if len(shares[i]) != ShareBytes {
			t.Fatalf("share %d length %d", i+1, len(shares[i]))
		}
	}
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		i, j := pair[0], pair[1]
		got, err := combineShares(i+1, shares[i][:], j+1, shares[j][:])
		if err != nil {
			t.Fatalf("combine (%d,%d): %v", i+1, j+1, err)
		}
		if !bytes.Equal(got, dek) {
			t.Fatalf("combine (%d,%d) mismatch: %x", i+1, j+1, got)
		}
	}
}

func TestShamirRoundTripKnownDEKs(t *testing.T) {
	deks := [][]byte{
		make([]byte, 32),
		bytes.Repeat([]byte{0xFF}, 32),
		patternBytes(32),
	}
	deks[1][0] = 0xFF
	for idx, dek := range deks {
		shares, err := SplitDEK(dek)
		if err != nil {
			t.Fatalf("case %d SplitDEK: %v", idx, err)
		}
		for i := 0; i < 3; i++ {
			if len(shares[i]) != 33 || shares[i][32] != byte(i+1) {
				t.Fatalf("case %d bad share %d: len=%d x=%d", idx, i+1, len(shares[i]), shares[i][32])
			}
		}
		for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
			i, j := pair[0], pair[1]
			got, err := CombineShares(i+1, shares[i][:], j+1, shares[j][:])
			if err != nil {
				t.Fatalf("case %d combine: %v", idx, err)
			}
			if !bytes.Equal(got, dek) {
				t.Fatalf("case %d combine (%d,%d) mismatch", idx, i+1, j+1)
			}
		}
	}
}

func TestShamirRejectsMalformed(t *testing.T) {
	dek := mustHex(t, vecDEKHex)
	coeff := mustHex(t, vecCoeffHex)
	shares, err := splitDEKWithCoefficients(dek, coeff)
	if err != nil {
		t.Fatal(err)
	}
	share1 := append([]byte(nil), shares[0][:]...)
	share2 := append([]byte(nil), shares[1][:]...)
	zeroX := append([]byte(nil), share1...)
	zeroX[32] = 0
	wrongX := append([]byte(nil), share1...)
	wrongX[32] = 2
	short := append([]byte(nil), share1[:32]...)
	long := append(append([]byte(nil), share1...), 0)
	dupA := append([]byte(nil), share1...)
	dupB := append([]byte(nil), share1...)
	dupB[32] = 1

	cases := []struct {
		name string
		idx1 int
		s1   []byte
		idx2 int
		s2   []byte
	}{
		{"duplicate indices", 1, share1, 1, share2},
		{"index zero first", 0, share1, 2, share2},
		{"index zero second", 1, share1, 0, share2},
		{"index four", 1, share1, 4, share2},
		{"index negative", -1, share1, 2, share2},
		{"zero x", 1, zeroX, 2, share2},
		{"x index mismatch", 1, wrongX, 2, share2},
		{"short share", 1, short, 2, share2},
		{"long share", 1, long, 2, share2},
		{"nil share", 1, nil, 2, share2},
		{"both wrong x same", 1, dupA, 2, dupB},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CombineShares(tc.idx1, tc.s1, tc.idx2, tc.s2)
			assertErrIs(t, err, ErrAuthentication)
			if err.Error() != ErrAuthentication.Error() {
				t.Fatalf("non-generic error: %q", err.Error())
			}
		})
	}
	// Split rejects wrong input lengths.
	if _, err := SplitDEK(make([]byte, 31)); err == nil {
		t.Fatal("SplitDEK accepted 31-byte DEK")
	} else {
		assertErrIs(t, err, ErrUsage)
	}
	if _, err := splitDEKWithCoefficients(make([]byte, 33), coeff); err == nil {
		t.Fatal("splitDEKWithCoefficients accepted 33-byte DEK")
	} else {
		assertErrIs(t, err, ErrUsage)
	}
	if _, err := splitDEKWithCoefficients(dek, make([]byte, 31)); err == nil {
		t.Fatal("splitDEKWithCoefficients accepted 31-byte coefficients")
	} else {
		assertErrIs(t, err, ErrUsage)
	}
	// Fail-closed RNG error and short read in splitDEK.
	for _, limit := range []int{0, 1, 16, 31} {
		r := &failAfterReader{data: make([]byte, 32), limit: limit, err: errors.New("rng boom")}
		_, err := splitDEK(dek, r)
		assertErrIs(t, err, ErrIO)
	}
	r := &failAfterReader{data: make([]byte, 32), limit: 32, err: io.EOF}
	if _, err := splitDEK(dek, r); err != nil {
		t.Fatalf("splitDEK with exact 32 bytes failed: %v", err)
	}
}

func TestShamirDifferential1000Vectors(t *testing.T) {
	refPath := findReferenceScript(t)
	python := `import importlib.util, random, sys
spec = importlib.util.spec_from_file_location("reference_v1", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
rng = random.Random(20261224)
for _ in range(1000):
    dek = bytes(rng.randrange(256) for _ in range(32))
    coeff = bytes(rng.randrange(256) for _ in range(32))
    shares = mod.split_dek(dek, coeff)
    c12 = mod.combine_shares(1, shares[0], 2, shares[1])
    c13 = mod.combine_shares(1, shares[0], 3, shares[2])
    c23 = mod.combine_shares(2, shares[1], 3, shares[2])
    print(dek.hex(), coeff.hex(), shares[0].hex(), shares[1].hex(), shares[2].hex(), c12.hex(), c13.hex(), c23.hex())
`
	pythonBin := ""
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			pythonBin = p
			break
		}
	}
	if pythonBin == "" {
		t.Fatal("python3/python not found; independent 1,000-vector Shamir differential test requires Python (install python3 or python; fail-closed in release verification)")
	}
	cmd := exec.Command(pythonBin, "-B", "-c", python, refPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("python reference failed (%s): %v\n%s", pythonBin, err, stderr.String())
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 1024), 1<<20)
	count := 0
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 8 {
			t.Fatalf("line %d: got %d fields", count+1, len(fields))
		}
		dec := make([][]byte, 8)
		for i, f := range fields {
			b, err := hex.DecodeString(f)
			if err != nil {
				t.Fatalf("line %d field %d bad hex: %v", count+1, i, err)
			}
			dec[i] = b
		}
		dek, coeff := dec[0], dec[1]
		gotShares, err := splitDEKWithCoefficients(dek, coeff)
		if err != nil {
			t.Fatalf("vector %d split: %v", count+1, err)
		}
		for i := 0; i < 3; i++ {
			if !bytes.Equal(gotShares[i][:], dec[2+i]) {
				t.Fatalf("vector %d share %d mismatch:\n got: %x\nwant: %x", count+1, i+1, gotShares[i][:], dec[2+i])
			}
		}
		pairs := [][2]int{{0, 1}, {0, 2}, {1, 2}}
		for pi, pair := range pairs {
			i, j := pair[0], pair[1]
			got, err := combineShares(i+1, gotShares[i][:], j+1, gotShares[j][:])
			if err != nil {
				t.Fatalf("vector %d combine: %v", count+1, err)
			}
			want := dec[5+pi]
			if !bytes.Equal(got, want) {
				t.Fatalf("vector %d pair %d-%d combine mismatch:\n got: %x\nwant: %x", count+1, i+1, j+1, got, want)
			}
			if !bytes.Equal(want, dek) {
				t.Fatalf("vector %d reference combine mismatch", count+1)
			}
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan reference output: %v", err)
	}
	if count != 1000 {
		t.Fatalf("compared %d vectors, want 1000", count)
	}
}

func findReferenceScript(t *testing.T) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "tools", "reference_v1.py"),
		filepath.Join("tools", "reference_v1.py"),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
			return c
		}
	}
	t.Fatalf("tools/reference_v1.py not found from working directory")
	return ""
}

package interop

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"familyvault/vault"
)

var passphrases = [3]string{
	"correct horse battery staple one",
	"correct horse battery staple two",
	"correct horse battery staple three",
}

func repoRoot(t *testing.T) string {
	t.Helper()
	for _, cand := range []string{filepath.Join("..", ".."), "."} {
		if st, err := os.Stat(filepath.Join(cand, "testdata", "frozen-v1", "artifact1.json")); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(cand)
			if err != nil {
				t.Fatal(err)
			}
			return abs
		}
	}
	t.Fatal("could not locate repository testdata directory")
	return ""
}

func patternSecret(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte((i*37 + 11) & 0xff)
	}
	return b
}

func loadArtifacts(t *testing.T, dir string) [3][]byte {
	t.Helper()
	var out [3][]byte
	for i := range out {
		path := filepath.Join(dir, fmt.Sprintf("artifact%d.json", i+1))
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		out[i] = b
	}
	return out
}

func clearAll(slices ...[]byte) {
	for _, b := range slices {
		for i := range b {
			b[i] = 0
		}
	}
}

func unlockAllPairsExact(t *testing.T, artifacts [3][]byte, expected []byte, label string) {
	t.Helper()
	// Verify parsed indices and pair unlock for all three pairs; artifact order
	// is intentionally varied (reverse order for one pair) to prove index-based
	// matching and prompt-order independence.
	pairs := [][2]int{{0, 1}, {0, 2}, {1, 2}}
	for _, pair := range pairs {
		i, j := pair[0], pair[1]
		args := [2][]byte{artifacts[i], artifacts[j]}
		passes := [2][]byte{[]byte(passphrases[i]), []byte(passphrases[j])}
		if i == 1 && j == 2 {
			// Reverse member order in the API input; core sorts by member index.
			args = [2][]byte{artifacts[j], artifacts[i]}
			passes = [2][]byte{[]byte(passphrases[j]), []byte(passphrases[i])}
		}
		secret, err := vault.Unlock(args, passes)
		clearAll(passes[0], passes[1])
		if err != nil {
			t.Fatalf("%s: pair %d-%d unlock: %v", label, i+1, j+1, err)
		}
		ok := bytes.Equal(secret, expected)
		clearAll(secret)
		if !ok {
			t.Fatalf("%s: pair %d-%d recovered bytes differ from expected secret", label, i+1, j+1)
		}
	}
}

func TestFrozenSmallArtifactsAllPairs(t *testing.T) {
	root := repoRoot(t)
	artifacts := loadArtifacts(t, filepath.Join(root, "testdata", "frozen-v1"))
	defer clearAll(artifacts[0], artifacts[1], artifacts[2])
	for i, data := range artifacts {
		a, err := vault.ParseArtifact(data)
		if err != nil {
			t.Fatalf("parse frozen artifact %d: %v", i+1, err)
		}
		if a.MemberIndex != i+1 || a.Generation != 1 {
			t.Fatalf("frozen artifact %d index/gen = %d/%d", i+1, a.MemberIndex, a.Generation)
		}
	}
	expected := []byte{0x00, 0x01, 0x02, 'A', 'B', 0x00, 0x0a, 0xff}
	unlockAllPairsExact(t, artifacts, expected, "frozen-v1 small")
}

func TestPythonOneMiBFixtureAllPairs(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "testdata", "interop", "python-v1-1mib")
	manifestData, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var manifest struct {
		SecretSize     int      `json:"secret_size"`
		SecretSHA256   string   `json:"secret_sha256"`
		ArtifactSHA256 []string `json:"artifact_sha256"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if manifest.SecretSize != 1<<20 {
		t.Fatalf("manifest secret_size = %d, want %d", manifest.SecretSize, 1<<20)
	}
	expected := patternSecret(manifest.SecretSize)
	defer clearAll(expected)
	sum := sha256.Sum256(expected)
	if hex.EncodeToString(sum[:]) != manifest.SecretSHA256 {
		t.Fatalf("secret pattern sha256 mismatch: got %s want %s", hex.EncodeToString(sum[:]), manifest.SecretSHA256)
	}
	artifacts := loadArtifacts(t, dir)
	defer clearAll(artifacts[0], artifacts[1], artifacts[2])
	if len(manifest.ArtifactSHA256) != 3 {
		t.Fatalf("manifest artifact_sha256 count = %d, want 3", len(manifest.ArtifactSHA256))
	}
	for i, data := range artifacts {
		h := sha256.Sum256(data)
		if hex.EncodeToString(h[:]) != manifest.ArtifactSHA256[i] {
			t.Fatalf("artifact %d sha256 mismatch", i+1)
		}
		a, err := vault.ParseArtifact(data)
		if err != nil {
			t.Fatalf("parse fixture artifact %d: %v", i+1, err)
		}
		if a.MemberIndex != i+1 || a.Generation != 1 {
			t.Fatalf("fixture artifact %d index/gen = %d/%d", i+1, a.MemberIndex, a.Generation)
		}
	}
	unlockAllPairsExact(t, artifacts, expected, "python-v1-1mib")
}

func findPython() (string, error) {
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", errors.New("python3/python not found")
}

func pythonHasCryptography(python string) bool {
	cmd := exec.Command(python, "-B", "-c", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM")
	return cmd.Run() == nil
}

// TestPythonReferenceUnlocksGoArtifacts verifies the independent Python
// reference reader can unlock artifacts created by the Go core. On hosts
// without Python/cryptography it skips with an explicit message; the Linux
// reference-host run executes it.
func TestPythonReferenceUnlocksGoArtifacts(t *testing.T) {
	python, err := findPython()
	if err != nil {
		t.Skipf("python not available: %v", err)
	}
	if !pythonHasCryptography(python) {
		t.Skip("Python 'cryptography' package not installed; independent reference unlock skipped on this host")
	}
	root := repoRoot(t)
	refPath := filepath.Join(root, "tools", "reference_v1.py")
	if _, err := os.Stat(refPath); err != nil {
		t.Fatalf("reference script missing: %v", err)
	}
	secret := patternSecret(4096)
	defer clearAll(secret)
	passes := [3][]byte{[]byte(passphrases[0]), []byte(passphrases[1]), []byte(passphrases[2])}
	defer clearAll(passes[0], passes[1], passes[2])
	artifacts, err := vault.Create(secret, passes)
	if err != nil {
		t.Fatalf("Go Create: %v", err)
	}
	defer clearAll(artifacts[0], artifacts[1], artifacts[2])
	dir := t.TempDir()
	var paths [3]string
	for i := range artifacts {
		paths[i] = filepath.Join(dir, fmt.Sprintf("a%d.json", i+1))
		if err := os.WriteFile(paths[i], artifacts[i], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := `import importlib.util, sys
spec = importlib.util.spec_from_file_location("reference_v1", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
a1 = mod.parse_artifact(open(sys.argv[2], "rb").read())
a2 = mod.parse_artifact(open(sys.argv[3], "rb").read())
pt = mod.unlock_pair(a1, a2, sys.argv[4].encode(), sys.argv[5].encode())
sys.stdout.buffer.write(pt)
sys.stdout.buffer.flush()
`
	cmd := exec.Command(python, "-B", "-c", script, refPath, paths[0], paths[1], passphrases[0], passphrases[1])
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("Python reference unlock failed: %v\n%s", err, stderr.String())
	}
	defer clearAll(out)
	if !bytes.Equal(out, secret) {
		t.Fatalf("Python reference recovered %d bytes, expected exact %d-byte secret", len(out), len(secret))
	}
}

// Command familyvault-interop is non-product cross-platform interoperability
// and fixture-verification tooling for the Family Recovery Vault. It has no
// terminal prompts and uses the public pure-Go vault core for headless
// create/unlock across operating systems. It is not part of the familyvault
// product CLI and must not be shipped as a product binary.
//
// Test-only dummy passphrases are built in; no real secret or real passphrase
// is accepted or recorded. Secret files written by "create" are CI/test data.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"familyvault/internal/storage"
	"familyvault/vault"
)

func passphraseFor(memberIndex int) []byte {
	switch memberIndex {
	case 1:
		return []byte("correct horse battery staple one")
	case 2:
		return []byte("correct horse battery staple two")
	case 3:
		return []byte("correct horse battery staple three")
	default:
		return nil
	}
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func patternSecret(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte((i*37 + 11) & 0xff)
	}
	return b
}

func repoRoot(flagRoot string) (string, error) {
	candidates := []string{flagRoot}
	if flagRoot == "" || flagRoot == "." {
		candidates = append(candidates, ".", filepath.Join("..", ".."))
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		check := filepath.Join(cand, "testdata", "frozen-v1", "artifact1.json")
		if st, err := os.Stat(check); err == nil && !st.IsDir() {
			abs, err := filepath.Abs(cand)
			if err == nil {
				return abs, nil
			}
			return cand, nil
		}
	}
	return "", fmt.Errorf("testdata/frozen-v1 not found (pass --root pointing at the repository root)")
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func createDir(dir string, size int) error {
	if dir == "" {
		return fmt.Errorf("--dir is required")
	}
	if size < 1 || size > vault.MaxSecretBytes {
		return fmt.Errorf("--size must be 1..%d", vault.MaxSecretBytes)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	secret := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, secret); err != nil {
		return fmt.Errorf("generate random secret: %w", err)
	}
	secretOwned := true
	defer func() {
		if secretOwned {
			clearBytes(secret)
		}
	}()
	passes := [3][]byte{passphraseFor(1), passphraseFor(2), passphraseFor(3)}
	artifacts, err := vault.Create(secret, passes)
	for i := range passes {
		clearBytes(passes[i])
	}
	if err != nil {
		return fmt.Errorf("create artifacts: %w", err)
	}
	defer func() {
		for i := range artifacts {
			clearBytes(artifacts[i])
		}
	}()
	sum := sha256.Sum256(secret)
	secretPath := filepath.Join(dir, "secret.bin")
	sf, err := os.OpenFile(secretPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create secret.bin: %w", err)
	}
	if werr := writeAll(sf, secret); werr != nil {
		_ = sf.Close()
		return fmt.Errorf("write secret.bin: %w", werr)
	}
	if err := sf.Close(); err != nil {
		return fmt.Errorf("close secret.bin: %w", err)
	}
	clearBytes(secret)
	secretOwned = false

	paths := [3]string{
		filepath.Join(dir, "member1.json"),
		filepath.Join(dir, "member2.json"),
		filepath.Join(dir, "member3.json"),
	}
	if err := storage.Publish(paths, artifacts); err != nil {
		return fmt.Errorf("publish artifacts: %w", err)
	}
	manifest := struct {
		Format       string `json:"format"`
		SecretSize   int    `json:"secret_size"`
		SecretSHA256 string `json:"secret_sha256"`
		Tool         string `json:"tool"`
	}{
		Format:       vault.FormatV1,
		SecretSize:   size,
		SecretSHA256: hex.EncodeToString(sum[:]),
		Tool:         "familyvault-interop",
	}
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	mb = append(mb, '\n')
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), mb, 0o600); err != nil {
		return fmt.Errorf("write manifest.json: %w", err)
	}
	fmt.Fprintf(os.Stderr, "created %d-byte secret and 3 member artifacts in %s\n", size, dir)
	return nil
}

func unlockArtifactsAndCompare(artifactData [3][]byte, expected []byte, label string) error {
	var byIndex [4][]byte
	for i := range artifactData {
		a, err := vault.ParseArtifact(artifactData[i])
		if err != nil {
			return fmt.Errorf("%s: parse artifact %d: %w", label, i+1, err)
		}
		if a.MemberIndex < 1 || a.MemberIndex > 3 {
			return fmt.Errorf("%s: artifact %d member_index invalid", label, i+1)
		}
		if byIndex[a.MemberIndex] != nil {
			return fmt.Errorf("%s: duplicate member_index %d", label, a.MemberIndex)
		}
		byIndex[a.MemberIndex] = artifactData[i]
	}
	if byIndex[1] == nil || byIndex[2] == nil || byIndex[3] == nil {
		return fmt.Errorf("%s: artifacts must have member indices 1, 2, 3", label)
	}
	for _, pair := range [][2]int{{1, 2}, {1, 3}, {2, 3}} {
		i, j := pair[0], pair[1]
		passes := [2][]byte{passphraseFor(i), passphraseFor(j)}
		secret, err := vault.Unlock([2][]byte{byIndex[i], byIndex[j]}, passes)
		clearBytes(passes[0])
		clearBytes(passes[1])
		if err != nil {
			return fmt.Errorf("%s: pair %d-%d unlock failed: %w", label, i, j, err)
		}
		ok := len(secret) == len(expected) && subtle.ConstantTimeCompare(secret, expected) == 1
		clearBytes(secret)
		if !ok {
			return fmt.Errorf("%s: pair %d-%d recovered bytes differ from expected secret", label, i, j)
		}
	}
	return nil
}

func unlockDir(dir string) error {
	secretPath := filepath.Join(dir, "secret.bin")
	expected, err := storage.ReadSecret(secretPath, nil)
	if err != nil {
		return fmt.Errorf("read expected secret %s: %w", secretPath, err)
	}
	defer clearBytes(expected)
	var data [3][]byte
	for i := range data {
		p := filepath.Join(dir, fmt.Sprintf("member%d.json", i+1))
		b, err := storage.ReadArtifact(p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		data[i] = b
		defer clearBytes(b)
	}
	if err := unlockArtifactsAndCompare(data, expected, dir); err != nil {
		return err
	}
	fmt.Printf("unlocked %s all 3 pairs exact (%d bytes)\n", dir, len(expected))
	return nil
}

func loadFixtures(root string) error {
	// Frozen deterministic small (8-byte) v1 artifacts from docs/test-vectors.md.
	var frozen [3][]byte
	for i := range frozen {
		p := filepath.Join(root, "testdata", "frozen-v1", fmt.Sprintf("artifact%d.json", i+1))
		b, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		frozen[i] = b
		defer clearBytes(b)
	}
	vecSecret := []byte{0x00, 0x01, 0x02, 'A', 'B', 0x00, 0x0a, 0xff}
	if err := unlockArtifactsAndCompare(frozen, vecSecret, "frozen-v1 small"); err != nil {
		return err
	}
	fmt.Println("fixture frozen-v1 small: all 3 pairs exact (8 bytes)")

	// Independent Python-created random 1 MiB artifact fixture.
	var py [3][]byte
	for i := range py {
		p := filepath.Join(root, "testdata", "interop", "python-v1-1mib", fmt.Sprintf("artifact%d.json", i+1))
		b, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		py[i] = b
		defer clearBytes(b)
	}
	expected := patternSecret(1 << 20)
	defer clearBytes(expected)
	if err := unlockArtifactsAndCompare(py, expected, "python-v1-1mib"); err != nil {
		return err
	}
	fmt.Println("fixture python-v1-1mib: all 3 pairs exact (1048576 bytes)")
	return nil
}

func unlockOthers(root, self string) error {
	if root == "" || self == "" {
		return fmt.Errorf("--root and --self are required")
	}
	type candidate struct {
		dir   string
		label string
	}
	var found []candidate
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		needed := []string{"secret.bin", "member1.json", "member2.json", "member3.json"}
		for _, name := range needed {
			if _, statErr := os.Stat(filepath.Join(path, name)); statErr != nil {
				return nil
			}
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if slash == "." {
			return nil
		}
		top := strings.Split(slash, "/")[0]
		found = append(found, candidate{dir: path, label: top})
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(found, func(i, j int) bool { return found[i].dir < found[j].dir })
	var unlocks []candidate
	seenLabels := make(map[string]bool)
	for _, c := range found {
		if c.label == self {
			continue
		}
		if seenLabels[c.label] {
			continue
		}
		seenLabels[c.label] = true
		unlocks = append(unlocks, c)
	}
	if len(unlocks) != 2 {
		return fmt.Errorf("expected exactly 2 other-OS artifact sets under %s excluding %q, found %d", root, self, len(unlocks))
	}
	for _, c := range unlocks {
		if err := unlockDir(c.dir); err != nil {
			return fmt.Errorf("%s -> %s: %w", c.label, self, err)
		}
		fmt.Printf("pair %s -> %s: exact\n", c.label, self)
	}
	return nil
}

func usage() {
	fmt.Fprint(os.Stderr, `Usage:
  familyvault-interop create --dir DIR --size BYTES
  familyvault-interop unlock --dir DIR
  familyvault-interop fixtures [--root REPO_ROOT]
  familyvault-interop unlock-others --root DOWNLOAD_ROOT --self LABEL

Non-product cross-platform interop tooling using test-only dummy passphrases.
`)
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dir := fs.String("dir", "", "output directory (must not exist)")
		size := fs.Int("size", 0, "secret size in bytes (1..1048576)")
		if err := fs.Parse(args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n", fs.Arg(0))
			return 2
		}
		if err := createDir(*dir, *size); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "unlock":
		fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dir := fs.String("dir", "", "artifact directory containing secret.bin and member{1,2,3}.json")
		if err := fs.Parse(args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		if fs.NArg() != 0 || *dir == "" {
			fmt.Fprintln(os.Stderr, "error: usage: familyvault-interop unlock --dir DIR")
			return 2
		}
		if err := unlockDir(*dir); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "fixtures":
		fs := flag.NewFlagSet("fixtures", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		rootFlag := fs.String("root", "", "repository root (default: auto-detect . or ../..)")
		if err := fs.Parse(args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n", fs.Arg(0))
			return 2
		}
		root, err := repoRoot(*rootFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if err := loadFixtures(root); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "unlock-others":
		fs := flag.NewFlagSet("unlock-others", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		root := fs.String("root", "", "downloaded artifact root directory")
		self := fs.String("self", "", "this OS artifact label to skip")
		if err := fs.Parse(args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		if fs.NArg() != 0 {
			fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n", fs.Arg(0))
			return 2
		}
		if err := unlockOthers(*root, *self); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n", args[0])
		usage()
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:]))
}

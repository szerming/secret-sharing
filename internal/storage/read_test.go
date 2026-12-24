package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"familyvault/vault"
)

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadSecretFileValid(t *testing.T) {
	dir := t.TempDir()
	cases := [][]byte{
		{0x41},
		[]byte("small text with trailing newline\n"),
		{0x00, 0x01, 0x02, 'A', 'B', 0x00, 0x0a, 0xff},
		bytes.Repeat([]byte{0xab}, vault.MaxSecretBytes),
	}
	for i, want := range cases {
		path := filepath.Join(dir, "secret-"+string(rune('a'+i)))
		writeTestFile(t, path, want)
		got, err := ReadSecret(path, nil)
		if err != nil {
			t.Fatalf("case %d: ReadSecret: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("case %d: secret bytes changed (len got=%d want=%d)", i, len(got), len(want))
		}
		clearBytes(got)
	}
}

func TestReadSecretFileRejects(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	writeTestFile(t, empty, nil)
	if _, err := ReadSecret(empty, nil); err == nil {
		t.Fatal("empty secret accepted")
	}

	tooBig := filepath.Join(dir, "toobig")
	writeTestFile(t, tooBig, bytes.Repeat([]byte{'x'}, vault.MaxSecretBytes+1))
	if _, err := ReadSecret(tooBig, nil); err == nil {
		t.Fatal("over-limit secret accepted")
	}

	if _, err := ReadSecret(dir, nil); err == nil {
		t.Fatal("directory accepted as secret")
	}

	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(fifo, nil); err == nil {
		t.Fatal("FIFO accepted as secret")
	}

	target := filepath.Join(dir, "target")
	writeTestFile(t, target, []byte("via-symlink"))
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSecret(link, nil)
	if err != nil || string(got) != "via-symlink" {
		t.Fatalf("symlink to regular secret: got %q err=%v", got, err)
	}

	if _, err := ReadSecret(filepath.Join(dir, "missing"), nil); err == nil {
		t.Fatal("missing secret accepted")
	}
	if _, err := ReadSecret("", nil); err == nil {
		t.Fatal("empty secret path accepted")
	}
}

func TestReadSecretStdin(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("piped secret\x00bytes")
	if _, err := w.Write(want); err != nil {
		t.Fatal(err)
	}
	w.Close()
	got, err := ReadSecret("-", r)
	if err != nil {
		t.Fatalf("ReadSecret(-): %v", err)
	}
	r.Close()
	if !bytes.Equal(got, want) {
		t.Fatalf("stdin secret mismatch: got %q want %q", got, want)
	}

	if _, err := ReadSecret("-", nil); err == nil {
		t.Fatal("stdin with nil file accepted")
	}
	emptyR, emptyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	emptyW.Close()
	if _, err := ReadSecret("-", emptyR); err == nil {
		t.Fatal("empty stdin accepted")
	}
	emptyR.Close()

	bigR, bigW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = bigW.Write(bytes.Repeat([]byte{'z'}, vault.MaxSecretBytes+1))
		bigW.Close()
	}()
	if _, err := ReadSecret("-", bigR); err == nil {
		t.Fatal("over-limit stdin accepted")
	}
	bigR.Close()
}

func TestReadArtifact(t *testing.T) {
	dir := t.TempDir()
	want := []byte(`{"format":"family-vault-member/v1"}`)
	path := filepath.Join(dir, "a.json")
	writeTestFile(t, path, want)
	got, err := ReadArtifact(path)
	if err != nil {
		t.Fatalf("ReadArtifact: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("artifact bytes changed")
	}

	empty := filepath.Join(dir, "empty")
	writeTestFile(t, empty, nil)
	got, err = ReadArtifact(empty)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty artifact read: len=%d err=%v", len(got), err)
	}

	exact := filepath.Join(dir, "exact")
	writeTestFile(t, exact, bytes.Repeat([]byte{'a'}, vault.MaxArtifactBytes))
	got, err = ReadArtifact(exact)
	if err != nil || len(got) != vault.MaxArtifactBytes {
		t.Fatalf("exact 2 MiB artifact: len=%d err=%v", len(got), err)
	}

	tooBig := filepath.Join(dir, "toobig")
	writeTestFile(t, tooBig, bytes.Repeat([]byte{'a'}, vault.MaxArtifactBytes+1))
	if _, err := ReadArtifact(tooBig); err == nil {
		t.Fatal("over-limit artifact accepted")
	}
	if _, err := ReadArtifact(dir); err == nil {
		t.Fatal("directory accepted as artifact")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadArtifact(fifo); err == nil {
		t.Fatal("FIFO accepted as artifact")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	got, err = ReadArtifact(link)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("artifact symlink read: got %q err=%v", got, err)
	}
	if _, err := ReadArtifact(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing artifact accepted")
	}
	if _, err := ReadArtifact(""); err == nil {
		t.Fatal("empty artifact path accepted")
	}
}

func TestIsTerminal(t *testing.T) {
	if IsTerminal(nil) {
		t.Fatal("nil is terminal")
	}
	f, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if IsTerminal(f) {
		t.Fatal("regular file reported as terminal")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if IsTerminal(r) {
		t.Fatal("pipe reported as terminal")
	}
}

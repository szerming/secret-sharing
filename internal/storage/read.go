// Package storage handles bounded input reads, output precondition checks, and
// atomic no-clobber publication for familyvault member artifacts. It never
// reads or writes passphrases and never writes secret plaintext to a file.
package storage

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/term"

	"familyvault/vault"
)

// IsTerminal reports whether f refers to a terminal/console. A nil file is not
// a terminal.
func IsTerminal(f *os.File) bool {
	return f != nil && term.IsTerminal(int(f.Fd()))
}

// readBounded reads at most max bytes from r. It reads max+1 bytes so an
// over-limit input is rejected rather than silently truncated. On error the
// partial buffer is best-effort cleared before returning.
func readBounded(r io.Reader, max int) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("input is nil")
	}
	if max < 0 {
		return nil, fmt.Errorf("invalid input limit")
	}
	buf, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil {
		clearBytes(buf)
		return nil, err
	}
	if len(buf) > max {
		clearBytes(buf)
		return nil, errTooLarge{max: max}
	}
	return buf, nil
}

type errTooLarge struct {
	max int
}

func (e errTooLarge) Error() string {
	return fmt.Sprintf("input exceeds %d bytes", e.max)
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ReadSecret reads the secret input for create. path "-" reads bounded stdin
// and refuses when stdin is a terminal (no echoed secret input). A named path
// must resolve to a readable regular file (symlinks to regular files are
// followed). The result is non-empty and at most vault.MaxSecretBytes bytes.
// On any error, partial buffers are cleared.
func ReadSecret(path string, stdin *os.File) ([]byte, error) {
	if path == "-" {
		if stdin == nil {
			return nil, fmt.Errorf("refusing to read secret from terminal stdin: stdin is unavailable; use a named file or redirected stdin")
		}
		if term.IsTerminal(int(stdin.Fd())) {
			return nil, fmt.Errorf("refusing to read secret from terminal stdin: use a named file or redirected stdin")
		}
		return readSecretStream(stdin, "stdin")
	}
	if path == "" {
		return nil, fmt.Errorf("secret path is empty")
	}
	// Pre-stat before opening so directories, FIFOs, and devices are rejected
	// without risking a blocking open on a special file. Symlinks to regular
	// files are followed; f.Stat below rechecks the opened descriptor.
	pre, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat secret file: %w", err)
	}
	if pre.IsDir() {
		return nil, fmt.Errorf("secret path is a directory")
	}
	if !pre.Mode().IsRegular() {
		return nil, fmt.Errorf("secret path is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open secret file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat secret file: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("secret path is a directory")
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secret path is not a regular file")
	}
	return readSecretStream(f, "secret file")
}

func readSecretStream(r io.Reader, label string) ([]byte, error) {
	data, err := readBounded(r, vault.MaxSecretBytes)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	if len(data) == 0 {
		clearBytes(data)
		return nil, fmt.Errorf("secret is empty")
	}
	return data, nil
}

// ReadArtifact reads one member artifact from a named file (never stdin).
// Symlinks to readable regular files are followed; directories and special
// files are rejected. The read is bounded to vault.MaxArtifactBytes; reading
// stops after max+1 bytes and rejects larger inputs before JSON parsing.
func ReadArtifact(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("artifact path is empty")
	}
	// Pre-stat before opening so directories and special files are rejected
	// without risking a blocking open on a FIFO/device. Symlinks to readable
	// regular files may be followed; f.Stat rechecks the opened descriptor.
	pre, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat artifact: %w", err)
	}
	if pre.IsDir() {
		return nil, fmt.Errorf("artifact path is a directory")
	}
	if !pre.Mode().IsRegular() {
		return nil, fmt.Errorf("artifact path is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open artifact: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat artifact: %w", err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("artifact path is a directory")
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("artifact path is not a regular file")
	}
	data, err := readBounded(f, vault.MaxArtifactBytes)
	if err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	return data, nil
}

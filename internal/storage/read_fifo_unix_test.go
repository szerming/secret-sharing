//go:build unix

package storage

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadRejectsFIFO(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	if _, err := ReadSecret(fifo, nil); err == nil {
		t.Fatal("FIFO accepted as secret")
	}
	if _, err := ReadArtifact(fifo); err == nil {
		t.Fatal("FIFO accepted as artifact")
	}
	// The pre-stat path must reject the FIFO without blocking; reaching here is
	// the assertion.
}

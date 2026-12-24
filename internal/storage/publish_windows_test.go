//go:build windows

package storage

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

// TestWindowsHardlinkPublicationAndNoClobber exercises the NTFS-like local
// filesystem path used by publication on Windows: same-directory temp file,
// hardlink no-clobber publish, identity-checked rollback, and inherited
// directory ACLs (Go mode bits do not create a POSIX 0600 ACL; see
// docs/cross-platform.md).
func TestWindowsHardlinkPublicationAndNoClobber(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	var hardlinkChecks int
	hooks := &publishHooks{
		afterLink: func(index int, tempPath, finalPath string) {
			tempInfo, err := os.Stat(tempPath)
			if err != nil {
				t.Fatal(err)
			}
			finalInfo, err := os.Stat(finalPath)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(tempInfo, finalInfo) {
				t.Fatalf("final %d is not the same NTFS file identity as its temp", index+1)
			}
			hardlinkChecks++
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err != nil {
		t.Fatalf("Windows hardlink publish failed: %v", err)
	}
	if hardlinkChecks != 3 {
		t.Fatalf("hardlink identity checks = %d, want 3", hardlinkChecks)
	}
	for i, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		assertOwnerOnlyMode(t, info)
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, testArtifacts[i]) {
			t.Fatalf("published artifact %d bytes mismatch: %v", i+1, err)
		}
	}
	assertNoTemps(t, dir)

	// Existing files are never overwritten by the Windows publish path.
	oldBytes := []byte("pre-existing-windows-artifact")
	writeTestFile(t, paths[1], oldBytes)
	oldInfo, err := os.Stat(paths[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := Publish(paths, testArtifacts); err == nil {
		t.Fatal("Publish overwrote/prechecked existing Windows path")
	}
	afterInfo, err := os.Stat(paths[1])
	if err != nil || !os.SameFile(oldInfo, afterInfo) {
		t.Fatalf("pre-existing Windows artifact identity changed: %v", err)
	}
	got, err := os.ReadFile(paths[1])
	if err != nil || !bytes.Equal(got, oldBytes) {
		t.Fatalf("pre-existing Windows artifact bytes changed: %q err=%v", got, err)
	}
	assertNoTemps(t, dir)
}

// TestWindowsHardlinkUnsupportedFailsClosed documents that filesystems/volumes
// without hardlink support (FAT/exFAT/restricted network mounts) fail closed
// without creating final artifacts or leaving temps.
func TestWindowsHardlinkUnsupportedFailsClosed(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	err := publishWith(paths, testArtifacts, &publishHooks{
		link: func(oldname, newname string) error { return errors.New("hard links not supported on this volume") },
	})
	if err == nil {
		t.Fatal("Publish succeeded without hardlink support")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("hard link")) && !bytes.Contains([]byte(err.Error()), []byte("hard-link")) {
		t.Fatalf("error does not explain hardlink requirement: %v", err)
	}
	for _, p := range paths {
		if _, statErr := os.Lstat(p); !os.IsNotExist(statErr) {
			t.Fatalf("final path exists after hardlink failure: %s", p)
		}
	}
	assertNoTemps(t, dir)
}

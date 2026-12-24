//go:build darwin

package storage

import (
	"bytes"
	"os"
	"testing"
)

// TestDarwinHardlinkPublicationAndNoClobber exercises APFS/local temp-dir
// hardlink publication, no overwrite, and 0600 permissions on macOS. Compile
// checked on darwin/arm64 here; executed by the macOS CI job.
func TestDarwinHardlinkPublicationAndNoClobber(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	var links int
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
				t.Fatalf("final %d is not a hardlink to its temp", index+1)
			}
			links++
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err != nil {
		t.Fatalf("APFS/local hardlink publish failed: %v", err)
	}
	if links != 3 {
		t.Fatalf("hardlink checks = %d, want 3", links)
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

	oldBytes := []byte("pre-existing-macos-artifact")
	writeTestFile(t, paths[0], oldBytes)
	oldInfo, err := os.Stat(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := Publish(paths, testArtifacts); err == nil {
		t.Fatal("Publish overwrote existing macOS path")
	}
	afterInfo, err := os.Stat(paths[0])
	if err != nil || !os.SameFile(oldInfo, afterInfo) {
		t.Fatalf("pre-existing macOS artifact identity changed: %v", err)
	}
	got, err := os.ReadFile(paths[0])
	if err != nil || !bytes.Equal(got, oldBytes) {
		t.Fatalf("pre-existing macOS artifact bytes changed: %q err=%v", got, err)
	}
	assertNoTemps(t, dir)
}

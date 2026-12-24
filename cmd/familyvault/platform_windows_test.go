//go:build windows

package main

import (
	"os"
	"testing"
)

func createSymlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation not permitted on this Windows host: %v", err)
	}
}

func requireReadOnlyDirMode(t *testing.T, dir string) {
	t.Helper()
	t.Skip("Windows directory ACLs/read-only attributes are not POSIX directory modes; publish failure is covered with injected/Unix tests")
}

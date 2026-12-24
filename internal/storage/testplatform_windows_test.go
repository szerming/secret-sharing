//go:build windows

package storage

import (
	"os"
	"os/exec"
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
	t.Skip("Windows directory ACLs/read-only attributes are not POSIX directory modes; read-only-directory failure is covered on Unix")
}

// assertOwnerOnlyMode on Windows cannot assert a POSIX 0600 owner-only ACL:
// Go's mode bits only toggle the read-only attribute; access is governed by the
// inherited directory ACL. The publication tests verify the file is created
// successfully and is writable (not left read-only); docs/cross-platform.md
// records the ACL limitation and the per-user restricted-directory requirement.
func assertOwnerOnlyMode(t *testing.T, info os.FileInfo) {
	t.Helper()
	if !info.Mode().IsRegular() {
		t.Fatalf("published path is not a regular file: mode=%v", info.Mode())
	}
	if info.Mode().Perm()&0o200 == 0 {
		t.Fatalf("published file is unexpectedly read-only: mode=%o", info.Mode().Perm())
	}
}

// crashTestProcess exits immediately without running deferred cleanup, producing
// the same observable partial-publish state as a crash on Windows (Windows has
// no POSIX SIGKILL observable through os.ProcessState.Sys().(WaitStatus)).
func crashTestProcess() {
	os.Exit(137)
}

func assertCrashTerminated(t *testing.T, cmd *exec.Cmd, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("crash helper exited successfully")
	}
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() == 0 {
		t.Fatalf("crash helper did not exit nonzero: err=%v state=%v", err, cmd.ProcessState)
	}
}

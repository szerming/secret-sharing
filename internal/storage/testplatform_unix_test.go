//go:build unix

package storage

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func createSymlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation not available on this host: %v", err)
	}
}

func requireReadOnlyDirMode(t *testing.T, dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory mode bits")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

func assertOwnerOnlyMode(t *testing.T, info os.FileInfo) {
	t.Helper()
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
}

func crashTestProcess() {
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	time.Sleep(time.Second)
	os.Exit(137)
}

func assertCrashTerminated(t *testing.T, cmd *exec.Cmd, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("helper exited successfully")
	}
	ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Fatalf("helper not killed by SIGKILL: err=%v state=%v", err, cmd.ProcessState)
	}
}

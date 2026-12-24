//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func interopPatternSecret(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte((i*37 + 11) & 0xff)
	}
	return b
}

func interopRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "testdata", "interop", "python-v1-1mib", "artifact1.json")); err != nil {
		t.Fatalf("interop fixture not found from %s: %v", root, err)
	}
	return root
}

func TestCLIInteropUnlockPythonOneMiBFixtureAllPairs(t *testing.T) {
	root := interopRepoRoot(t)
	dir := filepath.Join(root, "testdata", "interop", "python-v1-1mib")
	paths := [3]string{
		filepath.Join(dir, "artifact1.json"),
		filepath.Join(dir, "artifact2.json"),
		filepath.Join(dir, "artifact3.json"),
	}
	expected := interopPatternSecret(1 << 20)
	defer clearSlice(expected)
	specs := []struct {
		i, j     int
		reversed bool
		passes   []string
	}{
		{0, 1, false, []string{vecPass1, vecPass2}},
		{0, 2, false, []string{vecPass1, vecPass3}},
		{1, 2, true, []string{vecPass2, vecPass3}},
	}
	for _, spec := range specs {
		args := []string{"unlock"}
		if spec.reversed {
			args = append(args, "--artifact", paths[spec.j], "--artifact", paths[spec.i])
		} else {
			args = append(args, "--artifact", paths[spec.i], "--artifact", paths[spec.j])
		}
		p := unlockWithPasses(t, args, procOpts{}, []int{spec.i + 1, spec.j + 1}, spec.passes)
		code := p.waitExit(20 * time.Second)
		if code != 0 {
			t.Fatalf("python 1MiB fixture pair %d-%d exit=%d stderr=%q ctl=%q", spec.i+1, spec.j+1, code, p.stderr.String(), p.ctlString())
		}
		if !bytes.Equal(p.stdout.Bytes(), expected) {
			t.Fatalf("python 1MiB fixture pair %d-%d stdout len=%d want exact %d-byte secret", spec.i+1, spec.j+1, p.stdout.Len(), len(expected))
		}
		if p.stderr.String() != advisoryLine+"\n" {
			t.Fatalf("python 1MiB fixture pair %d-%d stderr=%q", spec.i+1, spec.j+1, p.stderr.String())
		}
		p.assertEchoRestored()
	}
}

func findInteropPython(t *testing.T) (string, string) {
	t.Helper()
	var python string
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			python = p
			break
		}
	}
	if python == "" {
		t.Skip("python3/python not found; independent Python reference unlock skipped")
	}
	check := exec.Command(python, "-B", "-c", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM")
	if err := check.Run(); err != nil {
		t.Skip("Python cryptography package not installed; independent Python reference unlock skipped")
	}
	root := interopRepoRoot(t)
	ref := filepath.Join(root, "tools", "reference_v1.py")
	if _, err := os.Stat(ref); err != nil {
		t.Fatalf("reference tool missing: %v", err)
	}
	return python, ref
}

type referenceProc struct {
	cmd       *exec.Cmd
	ctl       *ptyOutput
	stdout    bytes.Buffer
	stderr    bytes.Buffer
	waitCh    chan error
	exited    bool
	waitErr   error
	slavePath string
}

func startPythonReferenceUnlock(t *testing.T, python, refScript string, artifacts [2]string) *referenceProc {
	t.Helper()
	master, slavePath := openPTY(t)
	p := &referenceProc{ctl: newPtyOutput(master), slavePath: slavePath}
	ctlSlave := openSlave(t, slavePath)
	cmd := exec.Command(python, "-B", refScript, "unlock", artifacts[0], artifacts[1])
	cmd.ExtraFiles = []*os.File{ctlSlave} // child fd 3
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	cmd.Stdout = &p.stdout
	cmd.Stderr = &p.stderr
	if err := cmd.Start(); err != nil {
		_ = ctlSlave.Close()
		_ = master.Close()
		t.Fatalf("start python reference: %v", err)
	}
	_ = ctlSlave.Close()
	p.cmd = cmd
	p.waitCh = make(chan error, 1)
	go func() { p.waitCh <- cmd.Wait() }()
	t.Cleanup(func() {
		if !p.exited {
			_ = p.cmd.Process.Kill()
			<-p.waitCh
		}
		_ = master.Close()
	})
	return p
}

func (p *referenceProc) waitExit(t *testing.T, timeout time.Duration) int {
	t.Helper()
	if !p.exited {
		select {
		case err := <-p.waitCh:
			p.waitErr = err
			p.exited = true
		case <-time.After(timeout):
			_ = p.cmd.Process.Kill()
			<-p.waitCh
			p.exited = true
			t.Fatalf("python reference timed out; ctl=%q stdout_len=%d stderr=%q", string(p.ctl.bytes()), p.stdout.Len(), p.stderr.String())
		}
	}
	p.ctl.waitDone(t, 5*time.Second)
	if p.waitErr == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(p.waitErr, &ee) {
		return ee.ExitCode()
	}
	t.Fatalf("python reference wait error: %v", p.waitErr)
	return -1
}

func TestCLIInteropLinuxCreatedArtifactsUnlockedByPythonReference(t *testing.T) {
	python, refScript := findInteropPython(t)
	dir := t.TempDir()
	secret := interopPatternSecret(1 << 20)
	defer clearSlice(secret)
	secretPath := filepath.Join(dir, "secret.bin")
	if err := os.WriteFile(secretPath, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	outputs := threePathsFor(dir)
	passes := []string{vecPass1, vecPass2, vecPass3}
	cp := createWithPasses(t,
		[]string{"create", "--secret", secretPath, "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]},
		procOpts{}, passes, nil)
	if code := cp.waitExit(30 * time.Second); code != 0 {
		t.Fatalf("create exit=%d stderr=%q ctl=%q", code, cp.stderr.String(), cp.ctlString())
	}
	cp.assertEchoRestored()

	rp := startPythonReferenceUnlock(t, python, refScript, [2]string{outputs[0], outputs[1]})
	rp.ctl.waitFor(t, "Passphrase for member 1: ", 10*time.Second)
	rp.ctl.write(t, vecPass1+"\n")
	rp.ctl.waitFor(t, "Passphrase for member 2: ", 10*time.Second)
	rp.ctl.write(t, vecPass2+"\n")
	if code := rp.waitExit(t, 30*time.Second); code != 0 {
		t.Fatalf("python reference unlock exit=%d stderr=%q", code, rp.stderr.String())
	}
	if !bytes.Equal(rp.stdout.Bytes(), secret) {
		t.Fatalf("python reference recovered %d bytes, want exact %d-byte secret", rp.stdout.Len(), len(secret))
	}
	if !strings.Contains(rp.stderr.String(), "Advisory:") {
		t.Fatalf("python reference stderr missing advisory: %q", rp.stderr.String())
	}
	if strings.Contains(string(rp.ctl.bytes()), vecPass1) || strings.Contains(string(rp.ctl.bytes()), vecPass2) {
		t.Fatalf("python reference echoed passphrase on terminal: %q", string(rp.ctl.bytes()))
	}
	// Ensure terminal echo is restored after getpass exits.
	if !slaveEchoEnabled(t, rp.slavePath) {
		t.Fatal("terminal ECHO was not restored after python reference unlock")
	}
}

//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"familyvault/internal/termui"
	"familyvault/vault"
)

var cliBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "familyvault-cli-bin-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp: %v\n", err)
		os.Exit(1)
	}
	cliBin = filepath.Join(dir, "familyvault")
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		goBin = "go"
	}
	cmd := exec.Command(goBin, "build", "-o", cliBin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build CLI: %v\n%s", err, out)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func openPTY(t *testing.T) (*os.File, string) {
	t.Helper()
	fd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("cannot open /dev/ptmx: %v", err)
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCSPTLCK), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		syscall.Close(fd)
		t.Fatalf("TIOCSPTLCK: %v", errno)
	}
	var ptn uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCGPTN), uintptr(unsafe.Pointer(&ptn))); errno != 0 {
		syscall.Close(fd)
		t.Fatalf("TIOCGPTN: %v", errno)
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptn)
	return os.NewFile(uintptr(fd), "ptmx"), slavePath
}

func openSlave(t *testing.T, path string) *os.File {
	t.Helper()
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open slave %s: %v", path, err)
	}
	return os.NewFile(uintptr(fd), path)
}

func disableOutputProcessing(t *testing.T, f *os.File) {
	t.Helper()
	var tio syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&tio))); errno != 0 {
		t.Fatalf("TCGETS: %v", errno)
	}
	tio.Oflag &^= 0x1 // OPOST
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&tio))); errno != 0 {
		t.Fatalf("TCSETS: %v", errno)
	}
}

func slaveEchoEnabled(t *testing.T, slavePath string) bool {
	t.Helper()
	f := openSlave(t, slavePath)
	defer f.Close()
	var tio syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&tio))); errno != 0 {
		t.Fatalf("TCGETS: %v", errno)
	}
	const linuxECHO = 0x8
	return tio.Lflag&linuxECHO != 0
}

type ptyOutput struct {
	master *os.File
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
	done   chan struct{}
}

func newPtyOutput(master *os.File) *ptyOutput {
	o := &ptyOutput{
		master: master,
		notify: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	go func() {
		defer close(o.done)
		tmp := make([]byte, 4096)
		for {
			n, err := master.Read(tmp)
			if n > 0 {
				o.mu.Lock()
				o.buf.Write(tmp[:n])
				o.mu.Unlock()
				select {
				case o.notify <- struct{}{}:
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return o
}

func (o *ptyOutput) bytes() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]byte(nil), o.buf.Bytes()...)
}

func (o *ptyOutput) waitFor(t *testing.T, substr string, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		got := o.bytes()
		if bytes.Contains(got, []byte(substr)) {
			return got
		}
		select {
		case <-o.notify:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %q on terminal; got %q", substr, got)
		}
	}
}

func (o *ptyOutput) waitDone(t *testing.T, timeout time.Duration) {
	t.Helper()
	select {
	case <-o.done:
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for terminal reader to finish")
	}
}

func (o *ptyOutput) write(t *testing.T, s string) {
	t.Helper()
	if _, err := io.WriteString(o.master, s); err != nil {
		t.Fatalf("write to terminal: %v", err)
	}
}

type procOpts struct {
	stdinData []byte
	stdinTTY  bool
	noTTY     bool
	stdoutTTY bool
}

type cliProc struct {
	t         *testing.T
	cmd       *exec.Cmd
	ctl       *ptyOutput
	stdoutPTY *ptyOutput
	stdout    bytes.Buffer
	stderr    bytes.Buffer
	slavePath string
	waitCh    chan error
	waitErr   error
	exited    bool
}

func startCLI(t *testing.T, args []string, opt procOpts) *cliProc {
	t.Helper()
	p := &cliProc{t: t}
	cmd := exec.Command(cliBin, args...)
	var extra []*os.File
	var toClose []*os.File

	if !opt.noTTY {
		master, slavePath := openPTY(t)
		p.slavePath = slavePath
		p.ctl = newPtyOutput(master)
		ctlSlave := openSlave(t, slavePath)
		extra = append(extra, ctlSlave) // child fd 3
		toClose = append(toClose, ctlSlave)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
		cmd.ExtraFiles = extra
		if opt.stdinTTY {
			stdinSlave := openSlave(t, slavePath)
			cmd.Stdin = stdinSlave
			toClose = append(toClose, stdinSlave)
		}
	} else {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	if !opt.stdinTTY && opt.stdinData != nil {
		cmd.Stdin = bytes.NewReader(opt.stdinData)
	}
	if opt.stdoutTTY {
		master, slavePath := openPTY(t)
		slave := openSlave(t, slavePath)
		disableOutputProcessing(t, slave)
		p.stdoutPTY = newPtyOutput(master)
		cmd.Stdout = slave
		toClose = append(toClose, slave)
	} else {
		cmd.Stdout = &p.stdout
	}
	cmd.Stderr = &p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start CLI: %v", err)
	}
	for _, f := range toClose {
		_ = f.Close()
	}
	p.cmd = cmd
	p.waitCh = make(chan error, 1)
	go func() { p.waitCh <- cmd.Wait() }()
	t.Cleanup(func() {
		if !p.exited {
			_ = p.cmd.Process.Kill()
			<-p.waitCh
		}
		if p.ctl != nil {
			_ = p.ctl.master.Close()
		}
		if p.stdoutPTY != nil {
			_ = p.stdoutPTY.master.Close()
		}
	})
	return p
}

func (p *cliProc) waitExit(timeout time.Duration) int {
	p.t.Helper()
	if !p.exited {
		select {
		case err := <-p.waitCh:
			p.waitErr = err
			p.exited = true
		case <-time.After(timeout):
			_ = p.cmd.Process.Kill()
			<-p.waitCh
			p.exited = true
			p.t.Fatalf("CLI timed out; ctl=%q stdout=%q stderr=%q", p.ctlString(), p.stdoutString(), p.stderr.String())
		}
	}
	if p.ctl != nil {
		p.ctl.waitDone(p.t, 5*time.Second)
	}
	if p.stdoutPTY != nil {
		p.stdoutPTY.waitDone(p.t, 5*time.Second)
	}
	if p.waitErr == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(p.waitErr, &ee) {
		return ee.ExitCode()
	}
	p.t.Fatalf("wait error: %v", p.waitErr)
	return -1
}

func (p *cliProc) ctlString() string {
	if p.ctl == nil {
		return ""
	}
	return string(p.ctl.bytes())
}

func (p *cliProc) stdoutString() string {
	if p.stdoutPTY != nil {
		return string(p.stdoutPTY.bytes())
	}
	return p.stdout.String()
}

func (p *cliProc) expectPrompt(substr string) {
	p.t.Helper()
	if p.ctl == nil {
		p.t.Fatalf("no controlling terminal for prompt %q", substr)
	}
	p.ctl.waitFor(p.t, substr, 10*time.Second)
}

func (p *cliProc) sendLine(line string) {
	p.t.Helper()
	p.ctl.write(p.t, line+"\n")
}

func (p *cliProc) assertEchoRestored() {
	p.t.Helper()
	if p.slavePath == "" {
		return
	}
	if !slaveEchoEnabled(p.t, p.slavePath) {
		p.t.Fatal("terminal ECHO was not restored after CLI exit")
	}
}

func (p *cliProc) assertNoPassInTerminalOutput(secret string) {
	p.t.Helper()
	if strings.Contains(p.ctlString(), secret) {
		p.t.Fatalf("terminal output echoed secret %q", secret)
	}
}

func tempThreeOutputs(t *testing.T) [3]string {
	t.Helper()
	dir := t.TempDir()
	return [3]string{
		filepath.Join(dir, "member1.json"),
		filepath.Join(dir, "member2.json"),
		filepath.Join(dir, "member3.json"),
	}
}

func createWithPasses(t *testing.T, args []string, opt procOpts, pass []string, check func(*cliProc)) *cliProc {
	t.Helper()
	p := startCLI(t, args, opt)
	for i, passphrase := range pass {
		member := i + 1
		p.expectPrompt(fmt.Sprintf(newPassphrasePrompt, member))
		p.sendLine(passphrase)
		p.expectPrompt(fmt.Sprintf(confirmPassphrasePrompt, member))
		p.assertNoPassInTerminalOutput(passphrase)
		p.sendLine(passphrase)
		if check != nil {
			check(p)
		}
	}
	return p
}

func unlockWithPasses(t *testing.T, args []string, opt procOpts, members []int, pass []string) *cliProc {
	t.Helper()
	if len(members) != len(pass) {
		t.Fatalf("members/passes length mismatch")
	}
	p := startCLI(t, args, opt)
	for i, passphrase := range pass {
		p.expectPrompt(fmt.Sprintf("Passphrase for member %d (attempt 1 of 3): ", members[i]))
		p.sendLine(passphrase)
	}
	return p
}

var (
	vecPass1 = "correct horse battery staple one"
	vecPass2 = "correct horse battery staple two"
	vecPass3 = "correct horse battery staple three"
	vecBin   = []byte{0x00, 0x01, 0x02, 'A', 'B', 0x00, 0x0a, 0xff}
)

func writeVecArtifacts(t *testing.T) [3]string {
	t.Helper()
	dir := t.TempDir()
	paths := [3]string{
		filepath.Join(dir, "a1.json"),
		filepath.Join(dir, "a2.json"),
		filepath.Join(dir, "a3.json"),
	}
	for i, content := range []string{testVecArtifact1, testVecArtifact2, testVecArtifact3} {
		if err := os.WriteFile(paths[i], []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

func TestCLICreatePipedSecretAndUnlockAllPairs(t *testing.T) {
	secretText := []byte("small text secret\nsecond line, preserved exactly\n")
	longPass := strings.Repeat("a", 512)
	// Member 2 uses 248 raw bytes that NFC-normalize to exactly 512 bytes
	// (U+0344 expands to two combining marks), exercising the NFC boundary
	// without a second expensive create.
	longPassNFC := strings.Repeat(string([]byte{0xcd, 0x84}), 124)
	normNFC, err := vault.NormalizePassphrase([]byte(longPassNFC), true)
	if err != nil || len(normNFC) != 512 {
		t.Fatalf("NFC 512 fixture: len=%d err=%v", len(normNFC), err)
	}
	defer clearSlice(normNFC)
	normPass2 := string(normNFC)
	passes := []string{longPass, longPassNFC, vecPass3}
	outputs := tempThreeOutputs(t)

	// Secret arrives on piped stdin while prompts use the controlling TTY; the
	// first member passphrase is exactly 512 raw bytes and the second is 248
	// raw bytes normalizing to 512 bytes (no truncation/alteration).
	p := createWithPasses(t,
		[]string{"create", "--secret", "-", "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]},
		procOpts{stdinData: secretText},
		passes,
		func(p *cliProc) {
			if strings.Contains(p.ctlString(), longPass) || strings.Contains(p.ctlString(), longPassNFC) {
				t.Fatal("512-byte passphrase appeared in terminal output")
			}
		},
	)
	code := p.waitExit(20 * time.Second)
	if code != 0 {
		t.Fatalf("create exit=%d stderr=%q ctl=%q", code, p.stderr.String(), p.ctlString())
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("create wrote stdout: %q", p.stdout.String())
	}
	if !strings.Contains(p.stderr.String(), "Created vault generation 1") || !strings.Contains(p.stderr.String(), "3 member artifacts") {
		t.Fatalf("create success line: %q", p.stderr.String())
	}
	if strings.Contains(p.stderr.String(), "secret") || strings.Contains(p.stderr.String(), "second line") {
		t.Fatalf("create stderr contains secret: %q", p.stderr.String())
	}
	for i, path := range outputs {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("output %d: %v", i, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("output %d mode %o, want 600", i, info.Mode().Perm())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		a, err := vault.ParseArtifact(raw)
		if err != nil {
			t.Fatalf("parse output %d: %v", i, err)
		}
		if a.MemberIndex != i+1 || a.Generation != 1 {
			t.Fatalf("output %d index/gen = %d/%d", i, a.MemberIndex, a.Generation)
		}
	}
	p.assertEchoRestored()

	// Unlock all three pairs; one pair supplies artifacts in reverse order and
	// verifies prompts are sorted by member index.
	pairSpecs := []struct {
		i, j     int
		reversed bool
		passes   []string
	}{
		{0, 1, false, []string{longPass, normPass2}},
		{0, 2, false, []string{longPass, vecPass3}},
		{1, 2, true, []string{normPass2, vecPass3}},
	}
	for _, spec := range pairSpecs {
		args := []string{"unlock"}
		if spec.reversed {
			args = append(args, "--artifact", outputs[spec.j], "--artifact", outputs[spec.i])
		} else {
			args = append(args, "--artifact", outputs[spec.i], "--artifact", outputs[spec.j])
		}
		up := unlockWithPasses(t, args, procOpts{}, []int{spec.i + 1, spec.j + 1}, spec.passes)
		code := up.waitExit(15 * time.Second)
		if code != 0 {
			t.Fatalf("unlock pair %d-%d exit=%d stderr=%q ctl=%q", spec.i+1, spec.j+1, code, up.stderr.String(), up.ctlString())
		}
		if !bytes.Equal(up.stdout.Bytes(), secretText) {
			t.Fatalf("unlock pair %d-%d stdout=%q want %q", spec.i+1, spec.j+1, up.stdout.Bytes(), secretText)
		}
		if up.stderr.String() != advisoryLine+"\n" {
			t.Fatalf("unlock pair %d-%d stderr=%q", spec.i+1, spec.j+1, up.stderr.String())
		}
		if strings.Contains(up.ctlString(), longPass) || strings.Contains(up.ctlString(), longPassNFC) || strings.Contains(up.ctlString(), normPass2) || strings.Contains(up.ctlString(), vecPass3) {
			t.Fatalf("unlock echoed passphrase on terminal: %q", up.ctlString())
		}
		up.assertEchoRestored()
	}
}

func TestCLICreateFromSecretFileBinaryRetryWrongAndUnlock(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret.bin")
	secretBin := []byte{0x00, 0x01, 0x02, 0x41, 0x42, 0x00, 0x0a, 0xff, 0x7f}
	if err := os.WriteFile(secretPath, secretBin, 0o600); err != nil {
		t.Fatal(err)
	}
	outputs := threePathsFor(dir)
	passes := []string{"alpha passphrase one", "bravo passphrase two", "charlie passphrase three"}
	p := createWithPasses(t,
		[]string{"create", "--secret", secretPath, "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]},
		procOpts{}, passes, nil)
	if code := p.waitExit(20 * time.Second); code != 0 {
		t.Fatalf("create binary exit=%d stderr=%q", code, p.stderr.String())
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("create wrote stdout: %q", p.stdout.String())
	}

	// Wrong passphrase on attempt 1 for member 1, then correct on attempt 2;
	// member 2 correct on attempt 1. Stdout must contain exact binary bytes and
	// no trailing newline.
	up := startCLI(t, []string{"unlock", "--artifact", outputs[0], "--artifact", outputs[1]}, procOpts{})
	up.expectPrompt("Passphrase for member 1 (attempt 1 of 3): ")
	up.sendLine("wrong passphrase attempt one")
	up.expectPrompt("Passphrase for member 1 (attempt 2 of 3): ")
	up.sendLine(passes[0])
	up.expectPrompt("Passphrase for member 2 (attempt 1 of 3): ")
	up.sendLine(passes[1])
	code := up.waitExit(15 * time.Second)
	if code != 0 {
		t.Fatalf("unlock binary exit=%d stderr=%q ctl=%q", code, up.stderr.String(), up.ctlString())
	}
	if !bytes.Equal(up.stdout.Bytes(), secretBin) {
		t.Fatalf("unlock binary stdout=%x want %x", up.stdout.Bytes(), secretBin)
	}
	if up.stderr.String() != advisoryLine+"\n" {
		t.Fatalf("unlock binary stderr=%q", up.stderr.String())
	}
	up.assertEchoRestored()
}

func threePathsFor(dir string) [3]string {
	return [3]string{
		filepath.Join(dir, "m1.json"),
		filepath.Join(dir, "m2.json"),
		filepath.Join(dir, "m3.json"),
	}
}

func TestCLIUnlockFrozenBinaryAllPairs(t *testing.T) {
	paths := writeVecArtifacts(t)
	specs := []struct {
		a, b int
		pass []string
	}{
		{0, 1, []string{vecPass1, vecPass2}},
		{0, 2, []string{vecPass1, vecPass3}},
		{1, 2, []string{vecPass2, vecPass3}},
	}
	for _, spec := range specs {
		p := unlockWithPasses(t, []string{"unlock", "--artifact", paths[spec.a], "--artifact", paths[spec.b]}, procOpts{}, []int{spec.a + 1, spec.b + 1}, spec.pass)
		if code := p.waitExit(15 * time.Second); code != 0 {
			t.Fatalf("pair %d-%d exit=%d stderr=%q", spec.a+1, spec.b+1, code, p.stderr.String())
		}
		if !bytes.Equal(p.stdout.Bytes(), vecBin) {
			t.Fatalf("pair %d-%d stdout=%x want %x", spec.a+1, spec.b+1, p.stdout.Bytes(), vecBin)
		}
		if p.stderr.String() != advisoryLine+"\n" {
			t.Fatalf("pair %d-%d stderr=%q", spec.a+1, spec.b+1, p.stderr.String())
		}
		p.assertEchoRestored()
	}
}

func readProcCmdlineEnv(t *testing.T, pid int) (string, string) {
	t.Helper()
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		t.Fatalf("read proc cmdline: %v", err)
	}
	environ, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		t.Fatalf("read proc environ: %v", err)
	}
	return string(cmdline), string(environ)
}

func TestCLIUnlockWrongPassphraseThreeAttempts(t *testing.T) {
	paths := writeVecArtifacts(t)
	p := startCLI(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]}, procOpts{})
	wrong := "definitely wrong passphrase"
	for attempt := 1; attempt <= 3; attempt++ {
		p.expectPrompt(fmt.Sprintf("Passphrase for member 1 (attempt %d of 3): ", attempt))
		if attempt == 1 {
			cmdline, environ := readProcCmdlineEnv(t, p.cmd.Process.Pid)
			if strings.Contains(cmdline, "passphrase") || strings.Contains(environ, "passphrase") {
				t.Fatalf("passphrase flag/env present in process metadata")
			}
		}
		p.sendLine(wrong)
		p.assertNoPassInTerminalOutput(wrong)
		if attempt == 1 {
			// Wait for the retry prompt, then confirm the entered passphrase is
			// not present in argv/environ.
			p.expectPrompt("Passphrase for member 1 (attempt 2 of 3): ")
			cmdline, environ := readProcCmdlineEnv(t, p.cmd.Process.Pid)
			if strings.Contains(cmdline, wrong) || strings.Contains(environ, wrong) {
				t.Fatal("entered passphrase appeared in argv/environ")
			}
		}
	}
	code := p.waitExit(15 * time.Second)
	if code != 1 {
		t.Fatalf("wrong passphrase exit=%d want 1", code)
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("stdout non-empty on auth failure: %x", p.stdout.Bytes())
	}
	if p.stderr.String() != genericAuthText+"\n" {
		t.Fatalf("stderr=%q want %q", p.stderr.String(), genericAuthText+"\n")
	}
	ctl := p.ctlString()
	if strings.Contains(ctl, "Passphrase for member 2") || strings.Contains(ctl, "attempt 4 of 3") {
		t.Fatalf("unexpected extra prompt after 3 failures: %q", ctl)
	}
	p.assertEchoRestored()
}

func TestCLIUnlockTTYRefusalAndOptIn(t *testing.T) {
	paths := writeVecArtifacts(t)

	// Default: stdout is a TTY -> refuse before prompting.
	p := startCLI(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]}, procOpts{stdoutTTY: true})
	code := p.waitExit(10 * time.Second)
	if code != 1 {
		t.Fatalf("TTY refusal exit=%d want 1", code)
	}
	if len(p.stdoutPTY.bytes()) != 0 {
		t.Fatalf("TTY refusal wrote stdout: %q", p.stdoutPTY.bytes())
	}
	if len(p.ctl.bytes()) != 0 {
		t.Fatalf("TTY refusal prompted on controlling terminal: %q", p.ctl.bytes())
	}
	if !strings.Contains(p.stderr.String(), "terminal") || !strings.Contains(p.stderr.String(), "--allow-terminal-output") {
		t.Fatalf("TTY refusal stderr=%q", p.stderr.String())
	}

	// Explicit opt-in writes exact bytes (no added newline) to TTY stdout and
	// emits the advisory on stderr.
	ap := unlockWithPasses(t,
		[]string{"unlock", "--artifact", paths[0], "--artifact", paths[1], "--allow-terminal-output"},
		procOpts{stdoutTTY: true},
		[]int{1, 2},
		[]string{vecPass1, vecPass2})
	code = ap.waitExit(15 * time.Second)
	if code != 0 {
		t.Fatalf("allow-terminal-output exit=%d stderr=%q", code, ap.stderr.String())
	}
	if !bytes.Equal(ap.stdoutPTY.bytes(), vecBin) {
		t.Fatalf("allow-terminal-output stdout=%x want %x", ap.stdoutPTY.bytes(), vecBin)
	}
	if ap.stderr.String() != advisoryLine+"\n" {
		t.Fatalf("allow-terminal-output stderr=%q", ap.stderr.String())
	}
	ap.assertEchoRestored()
}

func TestCLIUnlockPTY513RejectedNotTruncated(t *testing.T) {
	paths := writeVecArtifacts(t)
	p := startCLI(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]}, procOpts{})
	p.expectPrompt("Passphrase for member 1 (attempt 1 of 3): ")
	long := strings.Repeat("b", 513)
	p.sendLine(long)
	code := p.waitExit(10 * time.Second)
	if code != 1 {
		t.Fatalf("513-byte passphrase exit=%d want 1", code)
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("stdout non-empty on overlong passphrase: %x", p.stdout.Bytes())
	}
	stderr := p.stderr.String()
	if !strings.Contains(stderr, "policy") && !strings.Contains(stderr, "512") {
		t.Fatalf("513-byte error not policy/512: %q", stderr)
	}
	if strings.Contains(stderr, genericAuthText) {
		t.Fatalf("513-byte passphrase was truncated and treated as auth failure: %q", stderr)
	}
	if strings.Contains(p.ctlString(), "attempt 2") {
		t.Fatalf("overlong passphrase retried instead of rejecting: %q", p.ctlString())
	}
	if strings.Contains(p.ctlString(), long) {
		t.Fatal("overlong passphrase echoed on terminal")
	}
	p.assertEchoRestored()
}

func TestCLIUnlockControlCharacterRejected(t *testing.T) {
	paths := writeVecArtifacts(t)
	p := startCLI(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]}, procOpts{})
	p.expectPrompt("Passphrase for member 1 (attempt 1 of 3): ")
	pass := "correct horse\tbattery staple one"
	p.sendLine(pass)
	code := p.waitExit(10 * time.Second)
	if code != 1 {
		t.Fatalf("control-char passphrase exit=%d want 1", code)
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("stdout non-empty on control-char failure: %x", p.stdout.Bytes())
	}
	if !strings.Contains(p.stderr.String(), "control character") {
		t.Fatalf("control-char stderr=%q", p.stderr.String())
	}
	if strings.Contains(p.ctlString(), "attempt 2") {
		t.Fatalf("control-char passphrase retried: %q", p.ctlString())
	}
	if strings.Contains(p.ctlString(), pass) {
		t.Fatal("control-char passphrase echoed on terminal")
	}
	p.assertEchoRestored()
}

func TestCLINoControllingTTYFailsClosed(t *testing.T) {
	paths := writeVecArtifacts(t)
	p := startCLI(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]},
		procOpts{noTTY: true, stdinData: []byte(vecPass1 + "\n" + vecPass2 + "\n")})
	code := p.waitExit(10 * time.Second)
	if code != 1 {
		t.Fatalf("no controlling TTY exit=%d want 1", code)
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("no controlling TTY wrote stdout: %x", p.stdout.Bytes())
	}
	if !strings.Contains(p.stderr.String(), "controlling terminal") {
		t.Fatalf("no controlling TTY stderr=%q", p.stderr.String())
	}

	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretPath, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputs := threePathsFor(dir)
	cp := startCLI(t, []string{"create", "--secret", secretPath, "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]}, procOpts{noTTY: true})
	if c := cp.waitExit(10 * time.Second); c != 1 {
		t.Fatalf("create no controlling TTY exit=%d want 1", c)
	}
	if cp.stdout.Len() != 0 || !strings.Contains(cp.stderr.String(), "controlling terminal") {
		t.Fatalf("create no TTY stdout=%q stderr=%q", cp.stdout.String(), cp.stderr.String())
	}
	for _, path := range outputs {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("create no TTY produced output %s", path)
		}
	}
}

func TestCLICreateTerminalStdinRefused(t *testing.T) {
	dir := t.TempDir()
	outputs := threePathsFor(dir)
	p := startCLI(t, []string{"create", "--secret", "-", "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]},
		procOpts{stdinTTY: true})
	code := p.waitExit(10 * time.Second)
	if code != 1 {
		t.Fatalf("terminal stdin exit=%d want 1", code)
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("terminal stdin wrote stdout: %q", p.stdout.String())
	}
	if !strings.Contains(p.stderr.String(), "terminal stdin") {
		t.Fatalf("terminal stdin stderr=%q", p.stderr.String())
	}
	if len(p.ctl.bytes()) != 0 {
		t.Fatalf("terminal stdin refusal prompted: %q", p.ctl.bytes())
	}
	for _, path := range outputs {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("terminal stdin refusal created %s", path)
		}
	}
}

func TestCLICreatePTYConfirmationMismatchAndPolicy(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretPath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputs := threePathsFor(dir)
	args := []string{"create", "--secret", secretPath, "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]}

	// Confirmation mismatch aborts without prompting for member 2 and writes
	// no files.
	p := startCLI(t, args, procOpts{})
	p.expectPrompt("New passphrase for member 1: ")
	p.sendLine("correct horse battery staple one")
	p.expectPrompt("Confirm passphrase for member 1: ")
	p.sendLine("correct horse battery staple two")
	code := p.waitExit(10 * time.Second)
	if code != 1 {
		t.Fatalf("confirmation mismatch exit=%d want 1", code)
	}
	if p.stdout.Len() != 0 || !strings.Contains(p.stderr.String(), "confirmation does not match") {
		t.Fatalf("confirmation mismatch stdout=%q stderr=%q", p.stdout.String(), p.stderr.String())
	}
	if strings.Contains(p.ctlString(), "member 2") {
		t.Fatalf("confirmation mismatch continued prompting: %q", p.ctlString())
	}
	for _, path := range outputs {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("confirmation mismatch created %s", path)
		}
	}
	p.assertEchoRestored()

	// Control character rejected at create prompt; terminal restored.
	cp := startCLI(t, args, procOpts{})
	cp.expectPrompt("New passphrase for member 1: ")
	bad := "correct horse\tbattery staple"
	cp.sendLine(bad)
	cp.expectPrompt("Confirm passphrase for member 1: ")
	cp.sendLine(bad)
	code = cp.waitExit(10 * time.Second)
	if code != 1 || cp.stdout.Len() != 0 || !strings.Contains(cp.stderr.String(), "control character") {
		t.Fatalf("create control char exit=%d stdout=%q stderr=%q", code, cp.stdout.String(), cp.stderr.String())
	}
	if strings.Contains(cp.ctlString(), bad) {
		t.Fatal("create passphrase echoed")
	}
	cp.assertEchoRestored()

	// 513-byte create passphrase is rejected, never truncated and accepted.
	lp := startCLI(t, args, procOpts{})
	lp.expectPrompt("New passphrase for member 1: ")
	tooLong := strings.Repeat("c", 513)
	lp.sendLine(tooLong)
	lp.expectPrompt("Confirm passphrase for member 1: ")
	lp.sendLine(tooLong)
	code = lp.waitExit(10 * time.Second)
	if code != 1 || lp.stdout.Len() != 0 {
		t.Fatalf("create 513 exit=%d stdout=%q stderr=%q", code, lp.stdout.String(), lp.stderr.String())
	}
	if !strings.Contains(lp.stderr.String(), "512") {
		t.Fatalf("create 513 stderr=%q", lp.stderr.String())
	}
	if strings.Contains(lp.ctlString(), "member 2") || strings.Contains(lp.ctlString(), tooLong) {
		t.Fatalf("create 513 truncated/continued/echoed: %q", lp.ctlString())
	}
	lp.assertEchoRestored()

	// 249 raw bytes whose NFC normalization is exactly 513 bytes must be
	// rejected as over the 512-byte normalized cap, never truncated.
	nfcOver := strings.Repeat(string([]byte{0xcd, 0x84}), 124) + "a"
	np := startCLI(t, args, procOpts{})
	np.expectPrompt("New passphrase for member 1: ")
	np.sendLine(nfcOver)
	np.expectPrompt("Confirm passphrase for member 1: ")
	np.sendLine(nfcOver)
	code = np.waitExit(10 * time.Second)
	if code != 1 || np.stdout.Len() != 0 || !strings.Contains(np.stderr.String(), "512") {
		t.Fatalf("create NFC 513 exit=%d stdout=%q stderr=%q", code, np.stdout.String(), np.stderr.String())
	}
	if strings.Contains(np.ctlString(), "member 2") || strings.Contains(np.ctlString(), nfcOver) {
		t.Fatalf("create NFC 513 truncated/continued/echoed: %q", np.ctlString())
	}
	np.assertEchoRestored()
}

func TestCLIBinaryVersionHelpUsageAndExistingOutput(t *testing.T) {
	p := startCLI(t, []string{"version"}, procOpts{noTTY: true})
	if code := p.waitExit(5 * time.Second); code != 0 {
		t.Fatalf("version exit=%d stderr=%q", code, p.stderr.String())
	}
	if p.stdout.String() != "familyvault v1.0.0 format family-vault-member/v1\n" || p.stderr.Len() != 0 {
		t.Fatalf("version stdout=%q stderr=%q", p.stdout.String(), p.stderr.String())
	}

	h := startCLI(t, []string{"help"}, procOpts{noTTY: true})
	if code := h.waitExit(5 * time.Second); code != 0 || !strings.Contains(h.stdout.String(), "Usage:") {
		t.Fatalf("help exit=%d stdout=%q stderr=%q", code, h.stdout.String(), h.stderr.String())
	}

	u := startCLI(t, []string{"create", "--force"}, procOpts{noTTY: true})
	if code := u.waitExit(5 * time.Second); code != 2 || u.stdout.Len() != 0 || u.stderr.Len() == 0 {
		t.Fatalf("unknown flag exit=%d stdout=%q stderr=%q", code, u.stdout.String(), u.stderr.String())
	}

	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("secret text"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputs := threePathsFor(dir)
	if err := os.WriteFile(outputs[0], []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldInfo, err := os.Stat(outputs[0])
	if err != nil {
		t.Fatal(err)
	}
	c := startCLI(t, []string{"create", "--secret", secret, "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]}, procOpts{noTTY: true})
	if code := c.waitExit(5 * time.Second); code != 1 {
		t.Fatalf("existing output exit=%d want 1", code)
	}
	if c.stdout.Len() != 0 || !strings.Contains(c.stderr.String(), "already exists") {
		t.Fatalf("existing output stdout=%q stderr=%q", c.stdout.String(), c.stderr.String())
	}
	after, err := os.Stat(outputs[0])
	if err != nil || !os.SameFile(oldInfo, after) {
		t.Fatalf("existing output identity changed: %v", err)
	}
	if b, err := os.ReadFile(outputs[0]); err != nil || string(b) != "old" {
		t.Fatalf("existing output bytes changed: %q err=%v", b, err)
	}
	for _, idx := range []int{1, 2} {
		if _, err := os.Lstat(outputs[idx]); !os.IsNotExist(err) {
			t.Fatalf("unexpected output %d", idx)
		}
	}
}

func TestCLIRotatePTYSuccessFreshGenerationAndOldStillUnlocks(t *testing.T) {
	oldPaths := writeVecArtifacts(t)
	var oldBytes [3][]byte
	var oldInfos [3]os.FileInfo
	var oldParsed [3]vault.Artifact
	for i := range oldPaths {
		b, err := os.ReadFile(oldPaths[i])
		if err != nil {
			t.Fatal(err)
		}
		oldBytes[i] = b
		info, err := os.Stat(oldPaths[i])
		if err != nil {
			t.Fatal(err)
		}
		oldInfos[i] = info
		a, err := vault.ParseArtifact(b)
		if err != nil {
			t.Fatal(err)
		}
		oldParsed[i] = a
	}

	dir := t.TempDir()
	outputs := threePathsFor(dir)
	// Supply the old pair out of index order to verify prompt sorting.
	args := []string{
		"rotate",
		"--artifact", oldPaths[1],
		"--artifact", oldPaths[0],
		"--out", outputs[0], "--out", outputs[1], "--out", outputs[2],
	}
	newPasses := []string{
		"fresh rotation alpha phrase one",
		"fresh rotation bravo phrase two",
		"fresh rotation charlie phrase three",
	}
	p := startCLI(t, args, procOpts{})
	p.expectPrompt("Passphrase for member 1 (attempt 1 of 3): ")
	p.sendLine(string(vecPass1))
	p.expectPrompt("Passphrase for member 2 (attempt 1 of 3): ")
	p.sendLine(string(vecPass2))
	for i, np := range newPasses {
		member := i + 1
		p.expectPrompt(fmt.Sprintf(newPassphrasePrompt, member))
		p.sendLine(np)
		p.expectPrompt(fmt.Sprintf(confirmPassphrasePrompt, member))
		p.sendLine(np)
	}
	code := p.waitExit(60 * time.Second)
	if code != 0 {
		t.Fatalf("rotate exit=%d stderr=%q ctl=%q", code, p.stderr.String(), p.ctlString())
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("rotate wrote stdout: %q", p.stdout.String())
	}
	stderr := p.stderr.String()
	if !strings.Contains(stderr, rotateReminderLine) || !strings.Contains(stderr, "fresh passphrases") || !strings.Contains(stderr, "all three") {
		t.Fatalf("rotate stderr missing fresh-passphrase reminder: %q", stderr)
	}
	if !strings.Contains(stderr, fmt.Sprintf(rotateSuccessFmt, 2)) {
		t.Fatalf("rotate stderr missing success line: %q", stderr)
	}
	if !strings.Contains(stderr, advisoryLine+"\n") {
		t.Fatalf("rotate stderr missing advisory: %q", stderr)
	}
	if strings.Contains(stderr, string(vecBin)) {
		t.Fatalf("rotate stderr leaked secret: %q", stderr)
	}
	for _, pw := range append([]string{string(vecPass1), string(vecPass2)}, newPasses...) {
		if strings.Contains(stderr, pw) || strings.Contains(p.ctlString(), pw) {
			t.Fatalf("rotate leaked passphrase %q in output", pw)
		}
	}
	ctl := p.ctlString()
	// Prompt order: old member 1, member 2, then new/confirm 1,2,3.
	order := []string{
		"Passphrase for member 1 (attempt 1 of 3): ",
		"Passphrase for member 2 (attempt 1 of 3): ",
		fmt.Sprintf(newPassphrasePrompt, 1),
		fmt.Sprintf(confirmPassphrasePrompt, 1),
		fmt.Sprintf(newPassphrasePrompt, 2),
		fmt.Sprintf(confirmPassphrasePrompt, 2),
		fmt.Sprintf(newPassphrasePrompt, 3),
		fmt.Sprintf(confirmPassphrasePrompt, 3),
	}
	last := -1
	for _, want := range order {
		idx := strings.Index(ctl, want)
		if idx < 0 || idx <= last {
			t.Fatalf("prompt order wrong for %q in %q", want, ctl)
		}
		last = idx
	}
	p.assertEchoRestored()

	// Old artifacts were never modified or deleted.
	for i := range oldPaths {
		info, err := os.Stat(oldPaths[i])
		if err != nil || !os.SameFile(oldInfos[i], info) {
			t.Fatalf("old artifact %d identity changed: %v", i+1, err)
		}
		got, err := os.ReadFile(oldPaths[i])
		if err != nil || !bytes.Equal(got, oldBytes[i]) {
			t.Fatalf("old artifact %d bytes changed", i+1)
		}
	}
	assertNoFamilyvaultTemps(t, dir)

	// New artifacts: generation+1, same vault ID, fresh payload and wraps.
	var newParsed [3]vault.Artifact
	for i, path := range outputs {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("new artifact %d: %v", i+1, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("new artifact %d mode=%o want 600", i+1, info.Mode().Perm())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		a, err := vault.ParseArtifact(raw)
		if err != nil {
			t.Fatalf("parse new artifact %d: %v", i+1, err)
		}
		newParsed[i] = a
		if a.Generation != oldParsed[0].Generation+1 {
			t.Fatalf("new artifact %d generation=%d want %d", i+1, a.Generation, oldParsed[0].Generation+1)
		}
		if a.VaultID != oldParsed[0].VaultID {
			t.Fatalf("new artifact %d vault ID changed", i+1)
		}
		if a.MemberIndex != i+1 {
			t.Fatalf("new artifact %d index=%d", i+1, a.MemberIndex)
		}
		if bytes.Equal(a.Payload.Nonce[:], oldParsed[i].Payload.Nonce[:]) ||
			bytes.Equal(a.Payload.Ciphertext, oldParsed[i].Payload.Ciphertext) {
			t.Fatalf("new artifact %d reused payload material", i+1)
		}
		if a.Payload.Nonce != newParsed[0].Payload.Nonce || !bytes.Equal(a.Payload.Ciphertext, newParsed[0].Payload.Ciphertext) {
			t.Fatalf("new artifact %d payload mismatch", i+1)
		}
		if a.MemberShare.Salt == oldParsed[i].MemberShare.Salt ||
			a.MemberShare.Nonce == oldParsed[i].MemberShare.Nonce ||
			a.MemberShare.Wrapped == oldParsed[i].MemberShare.Wrapped {
			t.Fatalf("new artifact %d reused member wrap material", i+1)
		}
		for j := 0; j < i; j++ {
			if a.MemberShare.Salt == newParsed[j].MemberShare.Salt ||
				a.MemberShare.Nonce == newParsed[j].MemberShare.Nonce ||
				a.MemberShare.Wrapped == newParsed[j].MemberShare.Wrapped {
				t.Fatalf("new artifacts %d and %d share member material", j+1, i+1)
			}
		}
	}

	// All three new artifacts selftest 3/3 in a permuted flag order.
	sp := newFakePrompter(newPasses[0], newPasses[1], newPasses[2])
	selftestArgs := []string{"selftest", "--artifact", outputs[2], "--artifact", outputs[0], "--artifact", outputs[1]}
	scode, sout, serr := runInProcess(t, selftestArgs, func() (termui.Prompter, error) { return sp, nil }, false)
	if scode != 0 || sout != "" || !strings.Contains(serr, "pair 1-2: pass") || !strings.Contains(serr, "pair 1-3: pass") || !strings.Contains(serr, "pair 2-3: pass") {
		t.Fatalf("new selftest: code=%d stdout=%q stderr=%q", scode, sout, serr)
	}
	if fmt.Sprint(sp.prompts) != fmt.Sprint([]string{"Passphrase for member 1: ", "Passphrase for member 2: ", "Passphrase for member 3: "}) {
		t.Fatalf("selftest prompts=%q", sp.prompts)
	}

	// A new pair unlocks the exact binary secret.
	up := newFakePrompter(newPasses[0], newPasses[1])
	ucode, uout, uerr := runInProcess(t, []string{"unlock", "--artifact", outputs[0], "--artifact", outputs[1]}, func() (termui.Prompter, error) { return up, nil }, false)
	if ucode != 0 || !bytes.Equal([]byte(uout), vecBin) || uerr != advisoryLine+"\n" {
		t.Fatalf("new unlock: code=%d stdout=%x stderr=%q", ucode, []byte(uout), uerr)
	}

	// Old-generation artifacts still unlock the old secret after rotation.
	op := newFakePrompter(string(vecPass1), string(vecPass2))
	ocode, oout, oerr := runInProcess(t, []string{"unlock", "--artifact", oldPaths[0], "--artifact", oldPaths[1]}, func() (termui.Prompter, error) { return op, nil }, false)
	if ocode != 0 || !bytes.Equal([]byte(oout), vecBin) || oerr != advisoryLine+"\n" {
		t.Fatalf("old unlock after rotate: code=%d stdout=%x stderr=%q", ocode, []byte(oout), oerr)
	}
}

func TestCLISelfTestPTYPassAndFailReporting(t *testing.T) {
	paths := writeVecArtifacts(t)

	// All three pairs pass; artifact flags are supplied out of index order and
	// prompts still occur in member index order 1,2,3 with hidden input.
	p := startCLI(t, []string{"selftest", "--artifact", paths[1], "--artifact", paths[0], "--artifact", paths[2]}, procOpts{})
	for i, pass := range []string{string(vecPass1), string(vecPass2), string(vecPass3)} {
		p.expectPrompt(fmt.Sprintf(selfTestPassphrasePrompt, i+1))
		p.assertNoPassInTerminalOutput(pass)
		p.sendLine(pass)
	}
	code := p.waitExit(30 * time.Second)
	if code != 0 {
		t.Fatalf("selftest pass exit=%d stderr=%q ctl=%q", code, p.stderr.String(), p.ctlString())
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("selftest wrote stdout: %q", p.stdout.String())
	}
	for _, line := range []string{"pair 1-2: pass\n", "pair 1-3: pass\n", "pair 2-3: pass\n"} {
		if !strings.Contains(p.stderr.String(), line) {
			t.Fatalf("selftest stderr %q missing %q", p.stderr.String(), line)
		}
	}
	if strings.Contains(p.stderr.String(), string(vecBin)) || strings.Contains(p.ctlString(), string(vecBin)) {
		t.Fatal("selftest printed secret")
	}
	ctl := p.ctlString()
	last := -1
	for i := 1; i <= 3; i++ {
		want := fmt.Sprintf(selfTestPassphrasePrompt, i)
		idx := strings.Index(ctl, want)
		if idx < 0 || idx <= last {
			t.Fatalf("selftest prompt order wrong for %q in %q", want, ctl)
		}
		last = idx
	}
	if strings.Contains(ctl, "attempt 2") {
		t.Fatalf("selftest retried a prompt: %q", ctl)
	}
	p.assertEchoRestored()

	// Wrong member 2 phrase fails pairs 1-2 and 2-3 while 1-3 passes; exit 1,
	// zero stdout, instruction to check and rerun.
	wp := startCLI(t, []string{"selftest", "--artifact", paths[0], "--artifact", paths[1], "--artifact", paths[2]}, procOpts{})
	wrong := "wrong selftest passphrase"
	for i, pass := range []string{string(vecPass1), wrong, string(vecPass3)} {
		wp.expectPrompt(fmt.Sprintf(selfTestPassphrasePrompt, i+1))
		wp.sendLine(pass)
	}
	code = wp.waitExit(30 * time.Second)
	if code != 1 {
		t.Fatalf("selftest fail exit=%d want 1 stderr=%q", code, wp.stderr.String())
	}
	if wp.stdout.Len() != 0 {
		t.Fatalf("selftest fail wrote stdout: %q", wp.stdout.String())
	}
	stderr := wp.stderr.String()
	for _, line := range []string{"pair 1-2: fail\n", "pair 1-3: pass\n", "pair 2-3: fail\n"} {
		if !strings.Contains(stderr, line) {
			t.Fatalf("selftest fail stderr %q missing %q", stderr, line)
		}
	}
	if !strings.Contains(stderr, "rerun") || !strings.Contains(stderr, "passphrases") || !strings.Contains(stderr, "artifact") {
		t.Fatalf("selftest fail summary missing guidance: %q", stderr)
	}
	if strings.Contains(stderr, wrong) || strings.Contains(stderr, string(vecBin)) || strings.Contains(wp.ctlString(), wrong) {
		t.Fatal("selftest fail leaked passphrase or secret")
	}
	wp.assertEchoRestored()
}

func TestCLIUnlockPTYControlCharactersRejectedNotAltered(t *testing.T) {
	paths := writeVecArtifacts(t)
	cases := []struct {
		name string
		pass string
	}{
		{"nul", "correct horse\x00battery staple one"},
		{"backspace", "correct horse\x08battery staple one"},
		{"del", "correct horse\x7fbattery staple one"},
		{"tab", "correct horse\tbattery staple one"},
		{"c1", "correct horse\u0085battery staple one"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := startCLI(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]}, procOpts{})
			p.expectPrompt("Passphrase for member 1 (attempt 1 of 3): ")
			p.sendLine(tc.pass)
			code := p.waitExit(10 * time.Second)
			if code != 1 {
				t.Fatalf("control char exit=%d want 1 stderr=%q", code, p.stderr.String())
			}
			if p.stdout.Len() != 0 {
				t.Fatalf("stdout non-empty: %x", p.stdout.Bytes())
			}
			if !strings.Contains(p.stderr.String(), "control character") {
				t.Fatalf("control char stderr=%q", p.stderr.String())
			}
			if strings.Contains(p.ctlString(), "attempt 2") {
				t.Fatalf("control char passphrase retried: %q", p.ctlString())
			}
			p.assertEchoRestored()
		})
	}
}

func TestCLIUnlockNFC513RejectedNotTruncated(t *testing.T) {
	paths := writeVecArtifacts(t)
	p := startCLI(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]}, procOpts{})
	p.expectPrompt("Passphrase for member 1 (attempt 1 of 3): ")
	nfcOver := strings.Repeat(string([]byte{0xcd, 0x84}), 124) + "a"
	p.sendLine(nfcOver)
	code := p.waitExit(10 * time.Second)
	if code != 1 || p.stdout.Len() != 0 {
		t.Fatalf("NFC 513 exit=%d stdout=%x stderr=%q", code, p.stdout.Bytes(), p.stderr.String())
	}
	if !strings.Contains(p.stderr.String(), "512") || strings.Contains(p.stderr.String(), genericAuthText) {
		t.Fatalf("NFC 513 stderr=%q", p.stderr.String())
	}
	if strings.Contains(p.ctlString(), "attempt 2") {
		t.Fatalf("NFC 513 retried: %q", p.ctlString())
	}
	p.assertEchoRestored()
}

func TestCLIUnlockSIGINTRestoresTerminal(t *testing.T) {
	paths := writeVecArtifacts(t)
	p := startCLI(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]}, procOpts{})
	p.expectPrompt("Passphrase for member 1 (attempt 1 of 3): ")
	if err := syscall.Kill(p.cmd.Process.Pid, syscall.SIGINT); err != nil {
		t.Fatalf("SIGINT: %v", err)
	}
	code := p.waitExit(5 * time.Second)
	if code == 0 {
		t.Fatalf("SIGINT exit code = 0, want nonzero")
	}
	if p.stdout.Len() != 0 {
		t.Fatalf("SIGINT wrote stdout: %x", p.stdout.Bytes())
	}
	if strings.Contains(p.stderr.String(), "secret") || strings.Contains(p.stderr.String(), vecPass1) {
		t.Fatalf("SIGINT stderr=%q", p.stderr.String())
	}
	p.assertEchoRestored()
}

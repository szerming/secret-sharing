//go:build linux

package termui

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func openTestPTY(t *testing.T) (master *os.File, slave *os.File) {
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
	slaveFD, err := syscall.Open(fmt.Sprintf("/dev/pts/%d", ptn), syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		syscall.Close(fd)
		t.Fatalf("open pty slave: %v", err)
	}
	master = os.NewFile(uintptr(fd), "ptmx")
	slave = os.NewFile(uintptr(slaveFD), "pts")
	t.Cleanup(func() {
		_ = master.Close()
		_ = slave.Close()
	})
	return master, slave
}

func slaveEcho(t *testing.T, slave *os.File) bool {
	t.Helper()
	var tio syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&tio))); errno != 0 {
		t.Fatalf("TCGETS: %v", errno)
	}
	const linuxECHO = 0x8
	return tio.Lflag&linuxECHO != 0
}

type ptyCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
	ch  chan struct{}
}

func capturePTY(master *os.File) *ptyCapture {
	c := &ptyCapture{ch: make(chan struct{}, 1)}
	go func() {
		tmp := make([]byte, 1024)
		for {
			n, err := master.Read(tmp)
			if n > 0 {
				c.mu.Lock()
				c.buf.Write(tmp[:n])
				c.mu.Unlock()
				select {
				case c.ch <- struct{}{}:
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return c
}

func (c *ptyCapture) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func (c *ptyCapture) waitFor(t *testing.T, want []byte) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		if bytes.Contains(c.bytes(), want) {
			return
		}
		select {
		case <-c.ch:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %q; got %q", want, c.bytes())
		}
	}
}

func TestPromptRawModePreservesControlBytesAndRestoresEcho(t *testing.T) {
	master, slave := openTestPTY(t)
	cap := capturePTY(master)
	tty := &TTY{in: slave, out: slave, same: true}
	defer tty.Close()

	done := make(chan struct {
		line []byte
		err  error
	}, 1)
	go func() {
		line, err := tty.Prompt("P: ")
		done <- struct {
			line []byte
			err  error
		}{line, err}
	}()
	cap.waitFor(t, []byte("P: "))
	// Include NUL, backspace (0x08), DEL, tab, and a C1 control encoded in
	// UTF-8. Raw mode must deliver them unaltered without line editing.
	input := []byte{'a', 'b', 0x08, 0x7f, 0x00, '\t', 0xc2, 0x85, 'c', 'd', '\n'}
	if _, err := master.Write(input); err != nil {
		t.Fatalf("write input: %v", err)
	}
	res := <-done
	if res.err != nil {
		t.Fatalf("Prompt: %v", res.err)
	}
	want := append([]byte(nil), input[:len(input)-1]...)
	if !bytes.Equal(res.line, want) {
		t.Fatalf("raw line altered: got %x want %x", res.line, want)
	}
	clearBytes(res.line)
	out := cap.bytes()
	if bytes.Contains(out, []byte("abcd")) {
		t.Fatalf("passphrase echoed on terminal: %q", out)
	}
	if !slaveEcho(t, slave) {
		t.Fatal("ECHO was not restored after Prompt success")
	}
}

func TestPromptBoundsLongInputWithoutTruncatingToPolicyCap(t *testing.T) {
	master, slave := openTestPTY(t)
	cap := capturePTY(master)
	tty := &TTY{in: slave, out: slave, same: true}
	defer tty.Close()
	done := make(chan struct {
		line []byte
		err  error
	}, 1)
	go func() {
		line, err := tty.Prompt("P: ")
		done <- struct {
			line []byte
			err  error
		}{line, err}
	}()
	cap.waitFor(t, []byte("P: "))
	input := append(bytes.Repeat([]byte{'a'}, 600), '\n')
	if _, err := master.Write(input); err != nil {
		t.Fatal(err)
	}
	res := <-done
	if res.err != nil {
		t.Fatalf("Prompt: %v", res.err)
	}
	if len(res.line) != maxCapturedPromptBytes {
		t.Fatalf("long input returned len %d, want %d cap", len(res.line), maxCapturedPromptBytes)
	}
	if len(res.line) <= 512 {
		t.Fatal("overlong input was silently truncated to 512 bytes")
	}
	clearBytes(res.line)
	if !slaveEcho(t, slave) {
		t.Fatal("ECHO not restored after long input")
	}
}

func TestPromptCRTerminatesLine(t *testing.T) {
	master, slave := openTestPTY(t)
	cap := capturePTY(master)
	tty := &TTY{in: slave, out: slave, same: true}
	defer tty.Close()
	done := make(chan struct {
		line []byte
		err  error
	}, 1)
	go func() {
		line, err := tty.Prompt("P: ")
		done <- struct {
			line []byte
			err  error
		}{line, err}
	}()
	cap.waitFor(t, []byte("P: "))
	if _, err := master.Write([]byte("abc\r")); err != nil {
		t.Fatal(err)
	}
	res := <-done
	if res.err != nil {
		t.Fatalf("Prompt: %v", res.err)
	}
	if string(res.line) != "abc" {
		t.Fatalf("CR line = %q, want abc", res.line)
	}
	if !slaveEcho(t, slave) {
		t.Fatal("ECHO not restored after CR")
	}
}

func TestPromptReadErrorClearsAndRestores(t *testing.T) {
	_, slave := openTestPTY(t)
	tty := &TTY{in: slave, out: slave, same: true}
	readErr := errors.New("injected terminal read failure")
	calls := 0
	tty.read = func(p []byte) (int, error) {
		calls++
		if calls == 1 {
			p[0] = 'x'
			return 1, nil
		}
		return 0, readErr
	}
	line, err := tty.Prompt("P: ")
	if !errors.Is(err, readErr) {
		t.Fatalf("Prompt error = %v, want %v", err, readErr)
	}
	if line != nil {
		t.Fatalf("Prompt returned partial line %q on read error", line)
	}
	if !slaveEcho(t, slave) {
		t.Fatal("ECHO not restored after read error")
	}
	// EOF and no-progress paths also fail closed and restore echo.
	for name, readFn := range map[string]func([]byte) (int, error){
		"eof":         func([]byte) (int, error) { return 0, io.EOF },
		"no-progress": func([]byte) (int, error) { return 0, nil },
	} {
		t.Run(name, func(t *testing.T) {
			tty := &TTY{in: slave, out: slave, same: true, read: readFn}
			line, err := tty.Prompt("P: ")
			if err == nil || line != nil {
				t.Fatalf("Prompt: line=%q err=%v", line, err)
			}
			if !slaveEcho(t, slave) {
				t.Fatal("ECHO not restored after read error")
			}
		})
	}
}

func TestPromptRestoreFailureClearsLine(t *testing.T) {
	_, slave := openTestPTY(t)
	tty := &TTY{in: slave, out: slave, same: true}
	input := []byte("abc\n")
	pos := 0
	tty.read = func(p []byte) (int, error) {
		if pos >= len(input) {
			return 0, io.EOF
		}
		p[0] = input[pos]
		pos++
		if pos == len(input) {
			// Close the descriptor after delivering the terminator so the
			// deferred term.Restore fails with EBADF.
			_ = slave.Close()
		}
		return 1, nil
	}
	line, err := tty.Prompt("P: ")
	if err == nil {
		t.Fatal("restore failure not reported")
	}
	if line != nil {
		t.Fatalf("restore failure returned line %q", line)
	}
}

func TestPromptClosedTTYReturnsError(t *testing.T) {
	tty := &TTY{closed: true}
	if line, err := tty.Prompt("P: "); err == nil || line != nil {
		t.Fatalf("closed TTY: line=%q err=%v", line, err)
	}
	var nilTTY *TTY
	if line, err := nilTTY.Prompt("P: "); err == nil || line != nil {
		t.Fatalf("nil TTY: line=%q err=%v", line, err)
	}
}

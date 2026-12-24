//go:build unix

package termui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/term"
)

// ttyState holds the opaque saved terminal state for one prompt.
type ttyState struct {
	state *term.State
}

func makeRawState(fd int) (ttyState, error) {
	st, err := term.MakeRaw(fd)
	if err != nil {
		return ttyState{}, err
	}
	return ttyState{state: st}, nil
}

func restoreState(fd int, s ttyState) error {
	if s.state == nil {
		return errors.New("no saved terminal state")
	}
	return term.Restore(fd, s.state)
}

func interruptSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

// Open opens the controlling terminal (/dev/tty) read/write and rejects it when
// it is unavailable or not a terminal. It never falls back to stdin.
func Open() (*TTY, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open controlling terminal /dev/tty (interactive terminal required): %w", err)
	}
	if !term.IsTerminal(int(f.Fd())) {
		_ = f.Close()
		return nil, fmt.Errorf("controlling terminal /dev/tty is not a terminal")
	}
	return &TTY{in: f, out: f, same: true}, nil
}

func (t *TTY) readByte(p []byte) (int, error) {
	if t.read != nil {
		return t.read(p)
	}
	return t.in.Read(p)
}

// readRawLine reads bytes directly from the raw-mode terminal until CR or LF.
// It deliberately does not use term.ReadPassword because x/term's Unix
// implementation re-enables canonical mode and its line reader strips 0x08
// bytes and ignores CR, which can silently alter control characters. Here
// every non-terminator byte (including NUL, tab, backspace, DEL, and C1 bytes)
// is preserved for core passphrase policy validation. The line buffer is
// bounded to maxCapturedPromptBytes; input is never silently truncated to the
// 512-byte policy cap.
func (t *TTY) readRawLine() ([]byte, error) {
	line := make([]byte, 0, 64)
	var b [1]byte
	for {
		n, err := t.readByte(b[:])
		if n > 0 {
			c := b[0]
			if c == '\n' || c == '\r' {
				return line, nil
			}
			if len(line) < maxCapturedPromptBytes {
				line = append(line, c)
			}
			continue
		}
		if err != nil {
			clearBytes(line)
			return nil, err
		}
		// A terminal read returning (0, nil) forever would spin unboundedly;
		// fail closed instead of hanging or falling back to stdin.
		clearBytes(line)
		return nil, io.ErrNoProgress
	}
}

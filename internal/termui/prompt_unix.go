//go:build unix

package termui

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/term"
)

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

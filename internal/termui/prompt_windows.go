//go:build windows

package termui

import (
	"fmt"
	"os"

	"golang.org/x/term"
)

func interruptSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

// Open opens the Windows console input/output handles (CONIN$/CONOUT$) and
// rejects them when unavailable or not a console. It never falls back to stdin.
func Open() (*TTY, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open console input CONIN$ (interactive terminal required): %w", err)
	}
	out, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		_ = in.Close()
		return nil, fmt.Errorf("cannot open console output CONOUT$ (interactive terminal required): %w", err)
	}
	if !term.IsTerminal(int(in.Fd())) {
		_ = in.Close()
		_ = out.Close()
		return nil, fmt.Errorf("console input CONIN$ is not a terminal")
	}
	if !term.IsTerminal(int(out.Fd())) {
		_ = in.Close()
		_ = out.Close()
		return nil, fmt.Errorf("console output CONOUT$ is not a terminal")
	}
	return &TTY{in: in, out: out}, nil
}

//go:build windows

package termui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	enableProcessedInput       = 0x0001
	enableLineInput            = 0x0002
	enableEchoInput            = 0x0004
	enableVirtualTerminalInput = 0x0200
)

// ttyState holds the original Windows console input mode for one prompt.
type ttyState struct {
	mode uint32
}

func setConsoleMode(handle syscall.Handle, mode uint32) error {
	// Create the DLL/procedure lazily inside the call so the package has no
	// mutable package-level state (the static policy test forbids package vars).
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("SetConsoleMode")
	r1, _, e1 := proc.Call(uintptr(handle), uintptr(mode))
	if r1 == 0 {
		if e1 != nil && e1 != syscall.Errno(0) {
			return e1
		}
		return errors.New("SetConsoleMode failed")
	}
	return nil
}

// makeRawState disables echo, line input, processed input (Ctrl-C handling),
// and virtual-terminal input translation while preserving all other console
// input flags. The original mode is restored by restoreState on every path.
func makeRawState(fd int) (ttyState, error) {
	var st uint32
	handle := syscall.Handle(fd)
	if err := syscall.GetConsoleMode(handle, &st); err != nil {
		return ttyState{}, err
	}
	raw := st &^ (enableEchoInput | enableProcessedInput | enableLineInput | enableVirtualTerminalInput)
	if err := setConsoleMode(handle, raw); err != nil {
		return ttyState{}, err
	}
	return ttyState{mode: st}, nil
}

func restoreState(fd int, s ttyState) error {
	return setConsoleMode(syscall.Handle(fd), s.mode)
}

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

func appendRuneCapped(line []byte, r rune) []byte {
	if len(line) >= maxCapturedPromptBytes {
		return line
	}
	var buf [utf8.UTFMax]byte
	n := utf8.EncodeRune(buf[:], r)
	for i := 0; i < n && len(line) < maxCapturedPromptBytes; i++ {
		line = append(line, buf[i])
	}
	return line
}

// readRawLine reads UTF-16 console input through ReadConsoleW (one code unit
// at a time so a paste does not consume past a line terminator), decodes
// surrogate pairs to Unicode scalar values, and encodes to UTF-8. CR or LF
// terminates the line; all other control characters (NUL, tab, backspace, DEL,
// C1, etc.) are preserved unchanged for core policy validation. The UTF-8
// output is bounded to maxCapturedPromptBytes, so overlong input is returned as
// 513 bytes and rejected rather than silently truncated to the 512-byte policy
// cap. Invalid/unpaired UTF-16 surrogates and read errors fail closed.
func (t *TTY) readRawLine() ([]byte, error) {
	readWide := t.readWide
	if readWide == nil {
		handle := syscall.Handle(t.in.Fd())
		readWide = func(p []uint16) (int, error) {
			if len(p) == 0 {
				return 0, nil
			}
			var n uint32
			if err := syscall.ReadConsole(handle, &p[0], uint32(len(p)), &n, nil); err != nil {
				return 0, err
			}
			return int(n), nil
		}
	}
	line := make([]byte, 0, 64)
	var unit [1]uint16
	var high uint16
	haveHigh := false
	for {
		n, err := readWide(unit[:])
		if n > 0 {
			u := unit[0]
			if haveHigh {
				if u < 0xDC00 || u > 0xDFFF {
					clearBytes(line)
					return nil, fmt.Errorf("invalid UTF-16 console input: unpaired high surrogate")
				}
				r := 0x10000 + (rune(high-0xD800) << 10) + rune(u-0xDC00)
				high = 0
				haveHigh = false
				line = appendRuneCapped(line, r)
				continue
			}
			if u >= 0xD800 && u <= 0xDBFF {
				high = u
				haveHigh = true
				continue
			}
			if u >= 0xDC00 && u <= 0xDFFF {
				clearBytes(line)
				return nil, fmt.Errorf("invalid UTF-16 console input: unpaired low surrogate")
			}
			if u == '\r' || u == '\n' {
				return line, nil
			}
			line = appendRuneCapped(line, rune(u))
			continue
		}
		if err != nil {
			clearBytes(line)
			return nil, err
		}
		clearBytes(line)
		return nil, io.ErrNoProgress
	}
}

// Package termui implements hidden passphrase prompting on the controlling
// terminal. It never reads passphrases from stdin or any non-terminal source
// and has no fallback to echoed input.
package termui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"golang.org/x/term"
)

// maxCapturedPromptBytes is the largest raw input buffer returned by Prompt.
// It is one byte above the v1 512-byte raw passphrase cap (vault
// MaxRawPassphraseBytes), so an overlong line is returned as 513 bytes and
// rejected by core policy rather than silently truncated to 512. Bytes beyond
// this cap are discarded only until the line terminator so the next prompt
// starts on a clean line.
const maxCapturedPromptBytes = 513

// Prompter reads passphrases hidden from the controlling terminal.
type Prompter interface {
	// Prompt writes prompt to the controlling terminal, reads one line without
	// echo, restores terminal state, and returns a fresh mutable byte slice
	// containing the passphrase without its line terminator. Ownership of the
	// returned slice transfers to the caller, which must clear it when done.
	Prompt(prompt string) ([]byte, error)
	Close() error
}

// TTY is a controlling-terminal prompt adapter returned by Open.
type TTY struct {
	in     *os.File
	out    *os.File
	same   bool
	closed bool
	// read is an optional per-instance test seam for read-failure injection.
	// Production Open leaves it nil and reads from the terminal file directly;
	// there is no package-level mutable state.
	read func([]byte) (int, error)
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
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

// Prompt writes prompt, saves terminal state, reads a hidden line in raw mode,
// and restores the saved state on every return or panic. Any partial buffer is
// cleared on error. The returned buffer is newly allocated and must not be
// retained or cleared by this package after return.
func (t *TTY) Prompt(prompt string) (line []byte, retErr error) {
	if t == nil || t.closed || t.in == nil || t.out == nil {
		return nil, errors.New("controlling terminal is closed or unavailable")
	}
	fd := int(t.in.Fd())
	// Disable echo before writing the prompt so input cannot be echoed in the
	// interval between the prompt appearing and hidden read taking effect.
	// MakeRaw returns the original state, which is restored on every return.
	state, err := term.MakeRaw(fd)
	if err != nil {
		return nil, fmt.Errorf("controlling terminal unavailable: %w", err)
	}
	restored := false
	restore := func() error {
		if restored {
			return nil
		}
		restored = true
		return term.Restore(fd, state)
	}
	defer func() {
		if rerr := restore(); rerr != nil {
			if line != nil {
				clearBytes(line)
				line = nil
			}
			if retErr == nil {
				retErr = fmt.Errorf("restore terminal state: %w", rerr)
			}
		}
	}()
	if _, err := io.WriteString(t.out, prompt); err != nil {
		return nil, fmt.Errorf("write prompt to controlling terminal: %w", err)
	}
	// Restore the terminal state before exiting if an interrupt arrives while
	// hidden input is active (normal Go signal death would skip deferred
	// restore). The handler is only installed for the duration of this prompt.
	sigCh := make(chan os.Signal, 1)
	sigDone := make(chan struct{})
	signal.Notify(sigCh, interruptSignals()...)
	defer func() {
		signal.Stop(sigCh)
		close(sigDone)
	}()
	go func() {
		select {
		case <-sigCh:
			_ = term.Restore(fd, state)
			_, _ = io.WriteString(t.out, "\n")
			os.Exit(130)
		case <-sigDone:
		}
	}()
	line, err = t.readRawLine()
	if err != nil {
		if line != nil {
			clearBytes(line)
			line = nil
		}
		return nil, fmt.Errorf("read passphrase from controlling terminal: %w", err)
	}
	// Restore the original terminal state before emitting the cosmetic newline
	// so output processing (for example ONLCR) is back to its normal settings.
	if rerr := restore(); rerr != nil {
		clearBytes(line)
		return nil, fmt.Errorf("restore terminal state: %w", rerr)
	}
	// Raw mode does not echo the line terminator; emit it on the terminal after
	// a successful read. Failure to write the cosmetic newline does not alter
	// the captured passphrase.
	_, _ = io.WriteString(t.out, "\n")
	if line == nil {
		line = []byte{}
	}
	return line, nil
}

// Close releases the controlling-terminal handles. It is idempotent.
func (t *TTY) Close() error {
	if t == nil || t.closed {
		return nil
	}
	t.closed = true
	var errs []error
	if t.same {
		if t.in != nil {
			errs = append(errs, t.in.Close())
		}
	} else {
		if t.in != nil {
			errs = append(errs, t.in.Close())
		}
		if t.out != nil {
			errs = append(errs, t.out.Close())
		}
	}
	return errors.Join(errs...)
}

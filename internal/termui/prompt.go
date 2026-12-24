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
	"sync"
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

	// Optional per-instance test seams. Production Open leaves all of these nil
	// and uses the platform implementation; there is no package-level mutable
	// state.
	read     func([]byte) (int, error)   // Unix raw-byte reader seam
	readWide func([]uint16) (int, error) // Windows UTF-16 console reader seam
	readLine func() ([]byte, error)      // portable line reader seam
	makeRaw  func(int) (ttyState, error) // raw-mode entry seam
	restore  func(int, ttyState) error   // raw-mode restore seam
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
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
	makeRaw := t.makeRaw
	if makeRaw == nil {
		makeRaw = makeRawState
	}
	restoreFn := t.restore
	if restoreFn == nil {
		restoreFn = restoreState
	}
	// Disable echo before writing the prompt so input cannot be echoed in the
	// interval between the prompt appearing and hidden read taking effect.
	// makeRaw returns the original state, which is restored on every return.
	state, err := makeRaw(fd)
	if err != nil {
		return nil, fmt.Errorf("controlling terminal unavailable: %w", err)
	}
	var restoreMu sync.Mutex
	restored := false
	restoreOnce := func() error {
		restoreMu.Lock()
		defer restoreMu.Unlock()
		if restored {
			return nil
		}
		restored = true
		return restoreFn(fd, state)
	}
	defer func() {
		if rerr := restoreOnce(); rerr != nil {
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
			_ = restoreOnce()
			_, _ = io.WriteString(t.out, "\n")
			os.Exit(130)
		case <-sigDone:
		}
	}()
	if t.readLine != nil {
		line, err = t.readLine()
	} else {
		line, err = t.readRawLine()
	}
	if err != nil {
		if line != nil {
			clearBytes(line)
			line = nil
		}
		return nil, fmt.Errorf("read passphrase from controlling terminal: %w", err)
	}
	// Restore the original terminal state before emitting the cosmetic newline
	// so output processing (for example ONLCR on Unix) is back to its normal
	// settings.
	if rerr := restoreOnce(); rerr != nil {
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

package termui

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fakeTerminalState struct {
	rawCalls     int
	restoreCalls int
	restoreErr   error
	rawErr       error
}

func newPortableTTY(t *testing.T, fake *fakeTerminalState, readLine func() ([]byte, error)) (*TTY, string) {
	t.Helper()
	dir := t.TempDir()
	in, err := os.OpenFile(filepath.Join(dir, "in"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "out")
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = in.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		_ = out.Close()
	})
	tty := &TTY{
		in:       in,
		out:      out,
		same:     false,
		readLine: readLine,
		makeRaw: func(int) (ttyState, error) {
			fake.rawCalls++
			if fake.rawErr != nil {
				return ttyState{}, fake.rawErr
			}
			return ttyState{}, nil
		},
		restore: func(int, ttyState) error {
			fake.restoreCalls++
			return fake.restoreErr
		},
	}
	return tty, outPath
}

func TestPromptPortableStateSuccessAndBoundaries(t *testing.T) {
	for _, size := range []int{0, 1, 512, 513} {
		fake := &fakeTerminalState{}
		input := bytes.Repeat([]byte{'p'}, size)
		tty, outPath := newPortableTTY(t, fake, func() ([]byte, error) {
			return append([]byte(nil), input...), nil
		})
		got, err := tty.Prompt("Prompt: ")
		if err != nil {
			t.Fatalf("size %d: Prompt: %v", size, err)
		}
		if !bytes.Equal(got, input) {
			t.Fatalf("size %d: got %d bytes, want %d", size, len(got), len(input))
		}
		clearBytes(got)
		if fake.rawCalls != 1 || fake.restoreCalls != 1 {
			t.Fatalf("size %d: raw/restore calls = %d/%d, want 1/1", size, fake.rawCalls, fake.restoreCalls)
		}
		out, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != "Prompt: \n" {
			t.Fatalf("size %d: terminal output %q", size, out)
		}
	}
}

func TestPromptPortableRawStateError(t *testing.T) {
	fake := &fakeTerminalState{rawErr: errors.New("not a terminal")}
	calledRead := false
	tty, outPath := newPortableTTY(t, fake, func() ([]byte, error) {
		calledRead = true
		return nil, nil
	})
	line, err := tty.Prompt("Prompt: ")
	if err == nil || !errors.Is(err, fake.rawErr) {
		t.Fatalf("Prompt error = %v, want %v", err, fake.rawErr)
	}
	if line != nil || calledRead {
		t.Fatalf("line=%q calledRead=%v", line, calledRead)
	}
	if fake.restoreCalls != 0 {
		t.Fatalf("restore called %d times after makeRaw failure", fake.restoreCalls)
	}
	out, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Fatalf("prompt written despite raw-state failure: %q", out)
	}
}

func TestPromptPortableReadErrorClearsAndRestores(t *testing.T) {
	fake := &fakeTerminalState{}
	partial := []byte("partial-secret")
	tty, _ := newPortableTTY(t, fake, func() ([]byte, error) {
		return partial, errors.New("injected read failure")
	})
	line, err := tty.Prompt("Prompt: ")
	if err == nil || line != nil {
		t.Fatalf("Prompt: line=%q err=%v", line, err)
	}
	for i, b := range partial {
		if b != 0 {
			t.Fatalf("partial byte %d not cleared: %q", i, partial)
		}
	}
	if fake.restoreCalls != 1 {
		t.Fatalf("restore calls = %d, want 1", fake.restoreCalls)
	}
}

func TestPromptPortableRestoreFailureClearsLine(t *testing.T) {
	fake := &fakeTerminalState{restoreErr: errors.New("restore failed")}
	lineBuf := []byte("line-to-clear")
	tty, _ := newPortableTTY(t, fake, func() ([]byte, error) {
		return lineBuf, nil
	})
	line, err := tty.Prompt("Prompt: ")
	if err == nil || line != nil || !errors.Is(err, fake.restoreErr) {
		t.Fatalf("Prompt: line=%q err=%v", line, err)
	}
	for i, b := range lineBuf {
		if b != 0 {
			t.Fatalf("line byte %d not cleared: %q", i, lineBuf)
		}
	}
	if fake.restoreCalls != 1 {
		t.Fatalf("restore calls = %d, want 1", fake.restoreCalls)
	}
}

func TestPromptPortablePanicRestoresState(t *testing.T) {
	fake := &fakeTerminalState{}
	tty, _ := newPortableTTY(t, fake, func() ([]byte, error) {
		panic("injected panic")
	})
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("panic was not propagated")
			}
		}()
		_, _ = tty.Prompt("Prompt: ")
	}()
	if fake.restoreCalls != 1 {
		t.Fatalf("restore calls after panic = %d, want 1", fake.restoreCalls)
	}
}

func TestPromptPortableClosedNil(t *testing.T) {
	tty := &TTY{closed: true}
	if line, err := tty.Prompt("P: "); err == nil || line != nil {
		t.Fatalf("closed TTY: line=%q err=%v", line, err)
	}
	var nilTTY *TTY
	if line, err := nilTTY.Prompt("P: "); err == nil || line != nil {
		t.Fatalf("nil TTY: line=%q err=%v", line, err)
	}
	if err := tty.Close(); err != nil {
		t.Fatalf("Close closed TTY: %v", err)
	}
	if err := nilTTY.Close(); err != nil {
		t.Fatalf("Close nil TTY: %v", err)
	}
}

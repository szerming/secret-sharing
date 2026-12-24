//go:build windows

package termui

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"
)

type wideScript struct {
	units []uint16
	pos   int
	errAt int
	err   error
}

func (s *wideScript) read(p []uint16) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if s.errAt > 0 && s.pos == s.errAt {
		return 0, s.err
	}
	if s.pos >= len(s.units) {
		return 0, io.EOF
	}
	p[0] = s.units[s.pos]
	s.pos++
	return 1, nil
}

func scriptRunes(s string) *wideScript {
	units := utf16.Encode([]rune(s))
	return &wideScript{units: units}
}

func scriptedWindowsTTY(t *testing.T, readWide func([]uint16) (int, error)) (*TTY, string, *fakeTerminalState) {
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
	fake := &fakeTerminalState{}
	tty := &TTY{
		in:       in,
		out:      out,
		readWide: readWide,
		makeRaw: func(int) (ttyState, error) {
			fake.rawCalls++
			return ttyState{mode: 0x1f7}, nil
		},
		restore: func(_ int, state ttyState) error {
			fake.restoreCalls++
			if state.mode != 0x1f7 {
				return errors.New("unexpected saved console mode")
			}
			return fake.restoreErr
		},
	}
	return tty, outPath, fake
}

func TestWindowsReadRawLineUnicodeControlsAndCRLF(t *testing.T) {
	tty := &TTY{readWide: scriptRunes("Caf\u00e9-\U0001F600-\x00\t\b\x7f\u0085\r").read}
	line, err := tty.readRawLine()
	if err != nil {
		t.Fatalf("readRawLine: %v", err)
	}
	want := []byte("Caf\u00e9-\U0001F600-\x00\t\b\x7f\u0085")
	if !bytes.Equal(line, want) {
		t.Fatalf("line = %x, want %x", line, want)
	}
	clearBytes(line)

	for name, term := range map[string]string{"lf": "abc\n", "cr": "abc\r"} {
		tty := &TTY{readWide: scriptRunes(term).read}
		line, err := tty.readRawLine()
		if err != nil || string(line) != "abc" {
			t.Fatalf("%s: line=%q err=%v", name, line, err)
		}
	}
}

func TestWindowsReadRawLineByteCap512And513(t *testing.T) {
	// 512 ASCII bytes are accepted intact; 513 bytes are returned as 513 (not
	// silently truncated to 512) so core policy rejects them.
	for _, size := range []int{512, 513} {
		script := scriptRunes(string(bytes.Repeat([]byte{'a'}, size)) + "\r")
		tty := &TTY{readWide: script.read}
		line, err := tty.readRawLine()
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if len(line) != size {
			t.Fatalf("size %d: returned len %d", size, len(line))
		}
		clearBytes(line)
	}
	// UTF-8 bytes, not UTF-16 code units, govern the cap: 256 e-acute
	// characters are 512 UTF-8 bytes.
	units := make([]uint16, 0, 260)
	for i := 0; i < 256; i++ {
		units = append(units, 0x00E9)
	}
	units = append(units, '\r')
	tty := &TTY{readWide: (&wideScript{units: units}).read}
	line, err := tty.readRawLine()
	if err != nil {
		t.Fatal(err)
	}
	if len(line) != 512 {
		t.Fatalf("256 e-acute -> %d UTF-8 bytes, want 512", len(line))
	}
	clearBytes(line)

	// A 4-byte emoji crossing the 513-byte cap yields exactly the capped bytes.
	units = units[:0]
	for i := 0; i < 513; i++ {
		units = append(units, 'a')
	}
	units = append(units, 0xD83D, 0xDE00, '\r')
	tty = &TTY{readWide: (&wideScript{units: units}).read}
	line, err = tty.readRawLine()
	if err != nil {
		t.Fatal(err)
	}
	if len(line) != maxCapturedPromptBytes {
		t.Fatalf("overlong emoji line len = %d, want %d", len(line), maxCapturedPromptBytes)
	}
	clearBytes(line)
}

func TestWindowsReadRawLineInvalidUTF16AndReadErrorsFailClosed(t *testing.T) {
	cases := []struct {
		name  string
		units []uint16
	}{
		{"unpaired high", []uint16{0xD800, 'a'}},
		{"high then high", []uint16{0xD800, 0xD83D}},
		{"unpaired low", []uint16{0xDC00}},
		{"high then cr", []uint16{0xD800, '\r'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tty := &TTY{readWide: (&wideScript{units: tc.units}).read}
			line, err := tty.readRawLine()
			if err == nil || line != nil {
				t.Fatalf("line=%q err=%v", line, err)
			}
		})
	}

	readErr := errors.New("injected console read failure")
	for name, script := range map[string]*wideScript{
		"read error": {units: []uint16{'a'}, errAt: 1, err: readErr},
		"eof":        {units: []uint16{'a'}, errAt: 1, err: io.EOF},
		"no progress": func() *wideScript {
			return &wideScript{}
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			tty := &TTY{readWide: script.read}
			line, err := tty.readRawLine()
			if err == nil || line != nil {
				t.Fatalf("line=%q err=%v", line, err)
			}
		})
	}
	// A (0, nil) read must return io.ErrNoProgress, not spin.
	tty := &TTY{readWide: func([]uint16) (int, error) { return 0, nil }}
	line, err := tty.readRawLine()
	if line != nil || err != io.ErrNoProgress {
		t.Fatalf("no-progress: line=%q err=%v", line, err)
	}
}

func TestWindowsPromptFakeConsoleHiddenInputAndRestore(t *testing.T) {
	tty, outPath, fake := scriptedWindowsTTY(t, scriptRunes("correct horse \u00e9\U0001F600\r").read)
	line, err := tty.Prompt("P: ")
	if err != nil {
		t.Fatalf("Prompt: %v", err)
	}
	want := []byte("correct horse \u00e9\U0001F600")
	if !bytes.Equal(line, want) {
		t.Fatalf("line = %x, want %x", line, want)
	}
	clearBytes(line)
	if fake.rawCalls != 1 || fake.restoreCalls != 1 {
		t.Fatalf("raw/restore calls = %d/%d, want 1/1", fake.rawCalls, fake.restoreCalls)
	}
	out, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "P: \n" {
		t.Fatalf("terminal output = %q", out)
	}
	// Input must not be echoed anywhere on the prompt stream.
	if bytes.Contains(out, []byte("correct horse")) {
		t.Fatalf("passphrase echoed to terminal: %q", out)
	}

	// Read error and restore failure both clear partial input and restore once.
	fakeRead := &fakeTerminalState{}
	ttyRead, _, _ := scriptedWindowsTTY(t, (&wideScript{units: []uint16{'x'}, errAt: 1, err: errors.New("read failed")}).read)
	ttyRead.makeRaw = func(int) (ttyState, error) { fakeRead.rawCalls++; return ttyState{mode: 0x1f7}, nil }
	ttyRead.restore = func(int, ttyState) error { fakeRead.restoreCalls++; return nil }
	line, err = ttyRead.Prompt("P: ")
	if err == nil || line != nil || fakeRead.restoreCalls != 1 {
		t.Fatalf("read error: line=%q err=%v restore=%d", line, err, fakeRead.restoreCalls)
	}

	fakeRestore := &fakeTerminalState{restoreErr: errors.New("restore failed")}
	ttyRestore, _, _ := scriptedWindowsTTY(t, scriptRunes("abc\r").read)
	ttyRestore.restore = func(int, ttyState) error { fakeRestore.restoreCalls++; return fakeRestore.restoreErr }
	line, err = ttyRestore.Prompt("P: ")
	if err == nil || line != nil || fakeRestore.restoreCalls != 1 {
		t.Fatalf("restore error: line=%q err=%v restore=%d", line, err, fakeRestore.restoreCalls)
	}

	// Panic during read still restores the console mode.
	fakePanic := &fakeTerminalState{}
	ttyPanic, _, _ := scriptedWindowsTTY(t, scriptRunes("abc\r").read)
	ttyPanic.readLine = func() ([]byte, error) { panic("injected panic") }
	ttyPanic.restore = func(int, ttyState) error { fakePanic.restoreCalls++; return nil }
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("panic not propagated")
			}
		}()
		_, _ = ttyPanic.Prompt("P: ")
	}()
	if fakePanic.restoreCalls != 1 {
		t.Fatalf("panic restore calls = %d, want 1", fakePanic.restoreCalls)
	}
}

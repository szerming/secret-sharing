package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"familyvault/internal/termui"
)

const testVecArtifact1 = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":1,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}}`
const testVecArtifact2 = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":2,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"QEFCQ0RFRkdISUpLTE1OTw","nonce":"UFFSU1RVVldYWVpb","wrapped":"1ASsBpkPWpVd3Dd1EsJj7kugh5OYbEJ5lReb6kFuq1ne4G-j48z9dNnlm31sMyIAtQ"}}`
const testVecArtifact3 = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":3,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"YGFiY2RlZmdoaWprbG1ubw","nonce":"cHFyc3R1dnd4eXp7","wrapped":"CfUqh_bch33C5NB0-Al2b4WZiKHR7m0fjWupXpEy9eQ3ciGp7M5ECRkkoPrd9f3KMw"}}`

type fakePrompter struct {
	lines   [][]byte
	returns [][]byte
	closed  bool
}

func newFakePrompter(lines ...string) *fakePrompter {
	f := &fakePrompter{}
	for _, s := range lines {
		f.lines = append(f.lines, []byte(s))
	}
	return f
}

func (f *fakePrompter) Prompt(prompt string) ([]byte, error) {
	if len(f.lines) == 0 {
		return nil, errors.New("unexpected prompt: " + prompt)
	}
	b := f.lines[0]
	f.lines = f.lines[1:]
	f.returns = append(f.returns, b)
	return b, nil
}

func (f *fakePrompter) Close() error {
	f.closed = true
	return nil
}

func (f *fakePrompter) assertReturnedCleared(t *testing.T) {
	t.Helper()
	for i, b := range f.returns {
		for j, v := range b {
			if v != 0 {
				t.Fatalf("returned passphrase buffer %d byte %d not cleared", i, j)
			}
		}
	}
}

func noPromptOpener(called *bool) ttyOpener {
	return func() (termui.Prompter, error) {
		*called = true
		return nil, errors.New("test bug: prompt opened")
	}
}

func runInProcess(t *testing.T, args []string, openTTY ttyOpener, stdoutTTY bool) (code int, stdout, stderr string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code = run(args, os.Stdin, &out, &errBuf, stdoutTTY, openTTY)
	return code, out.String(), errBuf.String()
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVersionAndHelp(t *testing.T) {
	code, out, errOut := runInProcess(t, []string{"version"}, nil, false)
	if code != 0 || errOut != "" {
		t.Fatalf("version exit=%d stderr=%q", code, errOut)
	}
	want := "familyvault v1.0.0 format family-vault-member/v1\n"
	if out != want {
		t.Fatalf("version stdout=%q want %q", out, want)
	}

	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}, {"help", "create"}, {"help", "unlock"}, {"help", "rotate"}, {"help", "selftest"}, {"help", "version"}, {"help", "help"}, {"create", "--help"}, {"create", "-h"}, {"unlock", "--help"}, {"rotate", "--help"}, {"selftest", "--help"}} {
		code, out, errOut := runInProcess(t, args, nil, false)
		if code != 0 {
			t.Fatalf("%v exit=%d stderr=%q", args, code, errOut)
		}
		if out == "" {
			t.Fatalf("%v produced no help output", args)
		}
		if !strings.Contains(out, "Usage") && !strings.Contains(out, "usage") {
			t.Fatalf("%v help missing usage: %q", args, out)
		}
	}
	_, out, _ = runInProcess(t, []string{"help"}, nil, false)
	if !strings.Contains(out, "password manager") || !strings.Contains(out, "offline passphrase guesses") {
		t.Fatalf("help missing passphrase strength guidance: %q", out)
	}
	for _, args := range [][]string{{}, {"bogus"}, {"help", "bogus"}, {"version", "extra"}} {
		code, out, errOut := runInProcess(t, args, nil, false)
		if code != 2 {
			t.Fatalf("%v exit=%d want 2 (stdout=%q stderr=%q)", args, code, out, errOut)
		}
		if out != "" {
			t.Fatalf("%v wrote stdout on usage error: %q", args, out)
		}
	}
}

func TestUsageErrorsBeforePrompt(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	writeFile(t, secret, "hello")
	outPaths := []string{filepath.Join(dir, "o1"), filepath.Join(dir, "o2"), filepath.Join(dir, "o3")}
	createBase := []string{"create", "--secret", secret}
	for _, p := range outPaths {
		createBase = append(createBase, "--out", p)
	}

	cases := [][]string{
		{"create"},
		{"create", "--secret", secret, "--out", outPaths[0], "--out", outPaths[1]},
		{"create", "--secret", secret, "--out", outPaths[0], "--out", outPaths[1], "--out", outPaths[2], "--out", filepath.Join(dir, "o4")},
		{"create", "--secret", secret, "--secret", secret, "--out", outPaths[0], "--out", outPaths[1], "--out", outPaths[2]},
		append(append([]string{}, createBase...), "--force"),
		append(append([]string{}, createBase...), "extra"),
		{"create", "--secret", secret, "--out", outPaths[0], "--out", outPaths[0], "--out", outPaths[1]},
		{"create", "--secret", secret, "--out", outPaths[0], "--out", filepath.Join(dir, ".", filepath.Base(outPaths[0])), "--out", outPaths[1]},
		{"unlock"},
		{"unlock", "--artifact", "a"},
		{"unlock", "--artifact", "a", "--artifact", "b", "--artifact", "c"},
		{"unlock", "--artifact", "a", "--artifact", "b", "--bogus"},
		{"unlock", "--artifact", "a", "--artifact", "b", "--allow-terminal-output", "--allow-terminal-output"},
		{"rotate"},
		{"rotate", "--artifact", "a", "--artifact", "b", "--out", "x", "--out", "y"},
		{"selftest"},
		{"selftest", "--artifact", "a", "--artifact", "b"},
	}
	for _, args := range cases {
		called := false
		code, out, errOut := runInProcess(t, args, noPromptOpener(&called), false)
		if code != 2 {
			t.Fatalf("%v exit=%d want 2 (stdout=%q stderr=%q)", args, code, out, errOut)
		}
		if called {
			t.Fatalf("%v prompted before usage validation", args)
		}
		if out != "" {
			t.Fatalf("%v wrote stdout: %q", args, out)
		}
		if errOut == "" {
			t.Fatalf("%v wrote no error", args)
		}
	}
}

func TestCreateOutputPrecheckBeforePrompt(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	writeFile(t, secret, "hello")
	o1 := filepath.Join(dir, "o1")
	o2 := filepath.Join(dir, "o2")
	o3 := filepath.Join(dir, "o3")

	// Existing output path is an operational error before prompting.
	writeFile(t, o1, "existing")
	called := false
	code, out, errOut := runInProcess(t, []string{"create", "--secret", secret, "--out", o1, "--out", o2, "--out", o3}, noPromptOpener(&called), false)
	if code != 1 || called || out != "" || !strings.Contains(errOut, "already exists") {
		t.Fatalf("existing output: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
	}
	os.Remove(o1)

	// Missing parent is an operational error before prompting.
	missing := filepath.Join(dir, "missing", "o3")
	code, out, errOut = runInProcess(t, []string{"create", "--secret", secret, "--out", o1, "--out", o2, "--out", missing}, noPromptOpener(&called), false)
	if code != 1 || called || out != "" || !strings.Contains(errOut, "parent") {
		t.Fatalf("missing parent: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
	}

	// Secret read failure also happens before prompting.
	code, out, errOut = runInProcess(t, []string{"create", "--secret", filepath.Join(dir, "nope"), "--out", o1, "--out", o2, "--out", o3}, noPromptOpener(&called), false)
	if code != 1 || called || out != "" {
		t.Fatalf("missing secret: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
	}
}

func TestCreatePromptPolicyAndZeroing(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	writeFile(t, secret, "hello")
	o1 := filepath.Join(dir, "o1")
	o2 := filepath.Join(dir, "o2")
	o3 := filepath.Join(dir, "o3")
	args := []string{"create", "--secret", secret, "--out", o1, "--out", o2, "--out", o3}

	t.Run("confirmation mismatch", func(t *testing.T) {
		fp := newFakePrompter(
			"correct horse battery staple one",
			"correct horse battery staple TWO",
		)
		code, out, errOut := runInProcess(t, args, func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 1 || out != "" {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if !strings.Contains(errOut, "confirmation does not match") || strings.Contains(errOut, "TWO") || strings.Contains(errOut, "one") {
			t.Fatalf("unexpected mismatch error: %q", errOut)
		}
		if len(fp.returns) != 2 {
			t.Fatalf("prompted %d times, want 2 (no retry loop)", len(fp.returns))
		}
		fp.assertReturnedCleared(t)
		for _, p := range []string{o1, o2, o3} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("file created on mismatch: %s", p)
			}
		}
		if !fp.closed {
			t.Fatal("prompter not closed")
		}
	})

	for name, tc := range map[string]struct {
		pair []string
		want string
	}{
		"too short":       {[]string{"short", "short"}, "at least 14"},
		"control tab":     {[]string{"correct horse\tbattery staple", "correct horse\tbattery staple"}, "control character"},
		"invalid utf8":    {[]string{"abc\xffdefghijklmnop", "abc\xffdefghijklmnop"}, "valid UTF-8"},
		"raw 513 bytes":   {[]string{strings.Repeat("a", 513), strings.Repeat("a", 513)}, "512"},
		"empty pass":      {[]string{"", ""}, "at least 14"},
		"newline control": {[]string{"correct horse\nbattery staple", "correct horse\nbattery staple"}, "control character"},
	} {
		t.Run(name, func(t *testing.T) {
			fp := newFakePrompter(tc.pair[0], tc.pair[1])
			code, out, errOut := runInProcess(t, args, func() (termui.Prompter, error) { return fp, nil }, false)
			if code != 1 || out != "" {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errOut)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr %q missing %q", errOut, tc.want)
			}
			if strings.Contains(errOut, "correct horse") {
				t.Fatalf("stderr leaked passphrase: %q", errOut)
			}
			fp.assertReturnedCleared(t)
			for _, p := range []string{o1, o2, o3} {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("file created on policy error: %s", p)
				}
			}
		})
	}
}

func TestUnlockStructuralErrorsBeforePrompt(t *testing.T) {
	dir := t.TempDir()
	a1 := filepath.Join(dir, "a1.json")
	a2 := filepath.Join(dir, "a2.json")
	writeFile(t, a1, testVecArtifact1)
	writeFile(t, a2, testVecArtifact2)

	malformed := filepath.Join(dir, "bad.json")
	writeFile(t, malformed, `{"format":`)
	dupIdx := filepath.Join(dir, "dup.json")
	writeFile(t, dupIdx, testVecArtifact1)
	mismatchVault := filepath.Join(dir, "mismatch.json")
	writeFile(t, mismatchVault, strings.Replace(testVecArtifact2, `"AAECAwQFBgcICQoLDA0ODw"`, `"AQIDBAUGBwgJCgsMDQ4PEA"`, 1))
	mismatchPayload := filepath.Join(dir, "mismatchPayload.json")
	writeFile(t, mismatchPayload, strings.Replace(testVecArtifact2, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"gf-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, 1))

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"malformed", []string{"unlock", "--artifact", a1, "--artifact", malformed}, "artifact 2"},
		{"duplicate index same file", []string{"unlock", "--artifact", a1, "--artifact", a1}, "duplicate member_index"},
		{"duplicate index different path", []string{"unlock", "--artifact", a1, "--artifact", dupIdx}, "duplicate member_index"},
		{"vault mismatch", []string{"unlock", "--artifact", a1, "--artifact", mismatchVault}, "vault_id mismatch"},
		{"payload mismatch", []string{"unlock", "--artifact", a1, "--artifact", mismatchPayload}, "payload ciphertext mismatch"},
		{"missing file", []string{"unlock", "--artifact", a1, "--artifact", filepath.Join(dir, "missing")}, "artifact 2"},
		{"directory artifact", []string{"unlock", "--artifact", a1, "--artifact", dir}, "artifact 2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			code, out, errOut := runInProcess(t, tc.args, noPromptOpener(&called), false)
			if code != 1 {
				t.Fatalf("code=%d want 1 (stdout=%q stderr=%q)", code, out, errOut)
			}
			if called {
				t.Fatal("prompted despite structural error")
			}
			if out != "" {
				t.Fatalf("stdout nonempty on structural failure: %q", out)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr %q missing %q", errOut, tc.want)
			}
		})
	}
}

func TestUnlockTTYRefusalBeforePrompt(t *testing.T) {
	dir := t.TempDir()
	a1 := filepath.Join(dir, "a1.json")
	a2 := filepath.Join(dir, "a2.json")
	writeFile(t, a1, testVecArtifact1)
	writeFile(t, a2, testVecArtifact2)
	called := false
	code, out, errOut := runInProcess(t, []string{"unlock", "--artifact", a1, "--artifact", a2}, noPromptOpener(&called), true)
	if code != 1 || called || out != "" {
		t.Fatalf("code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
	}
	if !strings.Contains(errOut, "terminal") || !strings.Contains(errOut, "--allow-terminal-output") {
		t.Fatalf("TTY refusal message: %q", errOut)
	}
}

func TestRotateAndSelftestNotImplemented(t *testing.T) {
	dir := t.TempDir()
	o1 := filepath.Join(dir, "o1")
	o2 := filepath.Join(dir, "o2")
	o3 := filepath.Join(dir, "o3")
	code, out, errOut := runInProcess(t, []string{"rotate", "--artifact", "a", "--artifact", "b", "--out", o1, "--out", o2, "--out", o3}, nil, false)
	if code != 1 || out != "" || !strings.Contains(errOut, "rotate is not yet implemented") {
		t.Fatalf("rotate: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	for _, p := range []string{o1, o2, o3} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("rotate created file: %s", p)
		}
	}
	code, out, errOut = runInProcess(t, []string{"selftest", "--artifact", "a", "--artifact", "b", "--artifact", "c"}, nil, false)
	if code != 1 || out != "" || !strings.Contains(errOut, "selftest is not yet implemented") {
		t.Fatalf("selftest: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	// rotate output duplicates are still a usage error before work.
	code, _, _ = runInProcess(t, []string{"rotate", "--artifact", "a", "--artifact", "b", "--out", o1, "--out", o1, "--out", o2}, nil, false)
	if code != 2 {
		t.Fatalf("rotate duplicate outputs exit=%d want 2", code)
	}
}

func TestUnlockAllowedTTYStillValidatesBeforePrompt(t *testing.T) {
	dir := t.TempDir()
	a1 := filepath.Join(dir, "a1.json")
	bad := filepath.Join(dir, "bad.json")
	writeFile(t, a1, testVecArtifact1)
	writeFile(t, bad, "not json")
	called := false
	code, out, errOut := runInProcess(t, []string{"unlock", "--artifact", a1, "--artifact", bad, "--allow-terminal-output"}, noPromptOpener(&called), true)
	if code != 1 || called || out != "" {
		t.Fatalf("code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
	}
	if !strings.Contains(errOut, "artifact 2") {
		t.Fatalf("expected structural error before TTY prompt, got %q", errOut)
	}
}

type failWriter struct {
	err error
}

func (w failWriter) Write(p []byte) (int, error) { return 0, w.err }

func TestUnlockStdoutWriteFailureAndCallbackOwnership(t *testing.T) {
	dir := t.TempDir()
	a1 := filepath.Join(dir, "a1.json")
	a2 := filepath.Join(dir, "a2.json")
	writeFile(t, a1, testVecArtifact1)
	writeFile(t, a2, testVecArtifact2)
	fp := newFakePrompter(
		"correct horse battery staple one",
		"correct horse battery staple two",
	)
	var stderr bytes.Buffer
	code := run([]string{"unlock", "--artifact", a1, "--artifact", a2}, os.Stdin, failWriter{err: errors.New("broken pipe")}, &stderr, false, func() (termui.Prompter, error) { return fp, nil })
	if code != 1 {
		t.Fatalf("stdout write failure exit=%d want 1", code)
	}
	if !strings.Contains(stderr.String(), "write secret to stdout") {
		t.Fatalf("stderr=%q", stderr.String())
	}
	if strings.Contains(stderr.String(), advisoryLine) {
		t.Fatalf("advisory written after stdout failure: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "correct horse") {
		t.Fatalf("passphrase leaked to stderr: %q", stderr.String())
	}
	fp.assertReturnedCleared(t)
	if !fp.closed {
		t.Fatal("prompter not closed")
	}
}

func TestGenericAuthConstantMatchesCore(t *testing.T) {
	// Keep the CLI's literal message aligned with the core sentinel text.
	if genericAuthText != "unable to decrypt: wrong passphrase or damaged artifact" {
		t.Fatalf("generic auth text changed: %q", genericAuthText)
	}
	if !strings.Contains(fmt.Sprint(genericAuthText), "unable to decrypt") {
		t.Fatal("unexpected generic auth text")
	}
}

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
	"familyvault/vault"
)

const testVecArtifact1 = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":1,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}}`
const testVecArtifact2 = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":2,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"QEFCQ0RFRkdISUpLTE1OTw","nonce":"UFFSU1RVVldYWVpb","wrapped":"1ASsBpkPWpVd3Dd1EsJj7kugh5OYbEJ5lReb6kFuq1ne4G-j48z9dNnlm31sMyIAtQ"}}`
const testVecArtifact3 = `{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":3,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"},"member_share":{"salt":"YGFiY2RlZmdoaWprbG1ubw","nonce":"cHFyc3R1dnd4eXp7","wrapped":"CfUqh_bch33C5NB0-Al2b4WZiKHR7m0fjWupXpEy9eQ3ciGp7M5ECRkkoPrd9f3KMw"}}`

type fakePrompter struct {
	lines   [][]byte
	returns [][]byte
	prompts []string
	errOn   map[int]error // 1-based prompt number that fails before returning a line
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
	f.prompts = append(f.prompts, prompt)
	if err, ok := f.errOn[len(f.prompts)]; ok {
		return nil, err
	}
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
		{"create", "--secret", secret, "--passphrase", "x"},
		{"create", "--secret", secret, "--passphrase-file", "x"},
		{"create", "--secret", secret, "--config", "x"},
		{"create", "--secret", secret, "--stdout-file", "x"},
		{"unlock", "--artifact", "a", "--artifact", "b", "--verbose-secret"},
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

	// Existing symlink (including dangling) is refused before prompting and
	// leaves its target untouched.
	target := filepath.Join(dir, "target")
	writeFile(t, target, "keep-target")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	called = false
	code, out, errOut = runInProcess(t, []string{"create", "--secret", secret, "--out", link, "--out", o2, "--out", o3}, noPromptOpener(&called), false)
	if code != 1 || called || out != "" || !strings.Contains(errOut, "already exists") {
		t.Fatalf("symlink output: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "keep-target" {
		t.Fatalf("symlink target changed: %q err=%v", got, err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "no-target"), dangling); err != nil {
		t.Fatal(err)
	}
	called = false
	code, out, errOut = runInProcess(t, []string{"create", "--secret", secret, "--out", o1, "--out", dangling, "--out", o3}, noPromptOpener(&called), false)
	if code != 1 || called || out != "" || !strings.Contains(errOut, "already exists") {
		t.Fatalf("dangling symlink output: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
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
	mismatchGen := filepath.Join(dir, "mismatchGen.json")
	writeFile(t, mismatchGen, strings.Replace(testVecArtifact2, `"generation":1`, `"generation":2`, 1))

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"malformed", []string{"unlock", "--artifact", a1, "--artifact", malformed}, "artifact 2"},
		{"duplicate index same file", []string{"unlock", "--artifact", a1, "--artifact", a1}, "duplicate member_index"},
		{"duplicate index different path", []string{"unlock", "--artifact", a1, "--artifact", dupIdx}, "duplicate member_index"},
		{"vault mismatch", []string{"unlock", "--artifact", a1, "--artifact", mismatchVault}, "vault_id mismatch"},
		{"generation mismatch", []string{"unlock", "--artifact", a1, "--artifact", mismatchGen}, "generation mismatch"},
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

func writeTestArtifacts(t *testing.T) ([3]string, [3][]byte) {
	t.Helper()
	dir := t.TempDir()
	paths := [3]string{
		filepath.Join(dir, "a1.json"),
		filepath.Join(dir, "a2.json"),
		filepath.Join(dir, "a3.json"),
	}
	contents := [3]string{testVecArtifact1, testVecArtifact2, testVecArtifact3}
	var data [3][]byte
	for i := range paths {
		data[i] = []byte(contents[i])
		writeFile(t, paths[i], contents[i])
	}
	return paths, data
}

func rotateArgs(oldPaths [2]string, outputs [3]string) []string {
	return []string{
		"rotate",
		"--artifact", oldPaths[0], "--artifact", oldPaths[1],
		"--out", outputs[0], "--out", outputs[1], "--out", outputs[2],
	}
}

func assertOutputsAbsent(t *testing.T, outputs [3]string) {
	t.Helper()
	for _, p := range outputs {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("unexpected output file %s", p)
		}
	}
}

func assertNoFamilyvaultTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".familyvault-") && strings.HasSuffix(name, ".tmp") {
			t.Fatalf("leftover temp file %s", name)
		}
	}
}

func TestRotateStructuralAndOutputPrechecksBeforePrompt(t *testing.T) {
	oldPaths, oldBytes := writeTestArtifacts(t)
	dir := t.TempDir()
	outputs := [3]string{filepath.Join(dir, "n1.json"), filepath.Join(dir, "n2.json"), filepath.Join(dir, "n3.json")}

	writeVariant := func(name, content string) string {
		p := filepath.Join(dir, name)
		writeFile(t, p, content)
		return p
	}
	malformed := writeVariant("malformed.json", `{"format":`)
	dupIndex := writeVariant("dupidx.json", testVecArtifact1)
	mismatchVault := writeVariant("vault.json", strings.Replace(testVecArtifact2, `"AAECAwQFBgcICQoLDA0ODw"`, `"AQIDBAUGBwgJCgsMDQ4PEA"`, 1))
	mismatchPayload := writeVariant("payload.json", strings.Replace(testVecArtifact2, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"gf-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, 1))
	maxGen1 := writeVariant("max1.json", strings.Replace(testVecArtifact1, `"generation":1`, `"generation":18446744073709551615`, 1))
	maxGen2 := writeVariant("max2.json", strings.Replace(testVecArtifact2, `"generation":1`, `"generation":18446744073709551615`, 1))

	cases := []struct {
		name string
		args []string
		want string
		code int
	}{
		{"malformed old", rotateArgs([2]string{oldPaths[0], malformed}, outputs), "artifact 2", 1},
		{"duplicate old index", rotateArgs([2]string{oldPaths[0], dupIndex}, outputs), "duplicate member_index", 1},
		{"vault mismatch", rotateArgs([2]string{oldPaths[0], mismatchVault}, outputs), "vault_id mismatch", 1},
		{"payload mismatch", rotateArgs([2]string{oldPaths[0], mismatchPayload}, outputs), "payload ciphertext mismatch", 1},
		{"missing old", rotateArgs([2]string{oldPaths[0], filepath.Join(dir, "missing")}, outputs), "artifact 2", 1},
		{"directory old", rotateArgs([2]string{oldPaths[0], dir}, outputs), "artifact 2", 1},
		{"generation max", rotateArgs([2]string{maxGen1, maxGen2}, outputs), "generation", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			code, out, errOut := runInProcess(t, tc.args, noPromptOpener(&called), false)
			if code != tc.code {
				t.Fatalf("code=%d want %d (stdout=%q stderr=%q)", code, tc.code, out, errOut)
			}
			if called {
				t.Fatal("prompted despite pre-prompt validation failure")
			}
			if out != "" {
				t.Fatalf("stdout nonempty: %q", out)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr %q missing %q", errOut, tc.want)
			}
			assertOutputsAbsent(t, outputs)
			for i := range oldPaths {
				got, err := os.ReadFile(oldPaths[i])
				if err != nil || !bytes.Equal(got, oldBytes[i]) {
					t.Fatalf("old artifact %d changed", i+1)
				}
			}
		})
	}

	t.Run("existing output path", func(t *testing.T) {
		existing := filepath.Join(dir, "existing.json")
		writeFile(t, existing, "keep-me")
		before, err := os.Stat(existing)
		if err != nil {
			t.Fatal(err)
		}
		called := false
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, [3]string{existing, outputs[1], outputs[2]}), noPromptOpener(&called), false)
		if code != 1 || called || out != "" || !strings.Contains(errOut, "already exists") {
			t.Fatalf("existing output: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
		}
		after, err := os.Stat(existing)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("existing output identity changed: %v", err)
		}
		got, err := os.ReadFile(existing)
		if err != nil || string(got) != "keep-me" {
			t.Fatalf("existing output changed: %q err=%v", got, err)
		}
		assertOutputsAbsent(t, outputs)
	})

	t.Run("output aliases existing old artifact", func(t *testing.T) {
		called := false
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, [3]string{oldPaths[0], outputs[1], outputs[2]}), noPromptOpener(&called), false)
		if code != 1 || called || out != "" || !strings.Contains(errOut, "already exists") {
			t.Fatalf("output alias input: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
		}
		for i := range oldPaths {
			got, err := os.ReadFile(oldPaths[i])
			if err != nil || !bytes.Equal(got, oldBytes[i]) {
				t.Fatalf("old artifact %d changed", i+1)
			}
		}
	})

	t.Run("duplicate outputs usage error", func(t *testing.T) {
		called := false
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, [3]string{outputs[0], outputs[0], outputs[1]}), noPromptOpener(&called), false)
		if code != 2 || called || out != "" || errOut == "" {
			t.Fatalf("duplicate outputs: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
		}
	})
}

func TestRotateOldRetryLimitAndGenericError(t *testing.T) {
	oldPaths, oldBytes := writeTestArtifacts(t)
	oldInfos := [2]os.FileInfo{}
	for i := 0; i < 2; i++ {
		info, err := os.Stat(oldPaths[i])
		if err != nil {
			t.Fatal(err)
		}
		oldInfos[i] = info
	}
	outputs := tempThreeOutputs(t)
	fp := newFakePrompter("wrong old phrase one", "wrong old phrase two", "wrong old phrase three")
	code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) { return fp, nil }, false)
	if code != 1 || out != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if errOut != genericAuthText+"\n" {
		t.Fatalf("stderr=%q want generic auth only", errOut)
	}
	wantPrompts := []string{
		"Passphrase for member 1 (attempt 1 of 3): ",
		"Passphrase for member 1 (attempt 2 of 3): ",
		"Passphrase for member 1 (attempt 3 of 3): ",
	}
	if fmt.Sprint(fp.prompts) != fmt.Sprint(wantPrompts) {
		t.Fatalf("prompts=%q want=%q", fp.prompts, wantPrompts)
	}
	fp.assertReturnedCleared(t)
	assertOutputsAbsent(t, outputs)
	for i := 0; i < 2; i++ {
		info, err := os.Stat(oldPaths[i])
		if err != nil || !os.SameFile(oldInfos[i], info) {
			t.Fatalf("old artifact %d identity changed", i+1)
		}
		got, err := os.ReadFile(oldPaths[i])
		if err != nil || !bytes.Equal(got, oldBytes[i]) {
			t.Fatalf("old artifact %d changed", i+1)
		}
	}
	if !fp.closed {
		t.Fatal("prompter not closed")
	}
}

func TestRotatePolicyAndPromptFailuresNoFiles(t *testing.T) {
	oldPaths, oldBytes := writeTestArtifacts(t)
	newPass := []string{
		"fresh correct horse battery one",
		"fresh correct horse battery two",
		"fresh correct horse battery three",
	}

	t.Run("duplicate new passphrases", func(t *testing.T) {
		dir := t.TempDir()
		outputs := threePathsFor(dir)
		fp := newFakePrompter(
			string(vecPass1), string(vecPass2),
			newPass[0], newPass[0],
			newPass[0], newPass[0],
			newPass[2], newPass[2],
		)
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 1 || out != "" || !strings.Contains(errOut, "distinct") {
			t.Fatalf("duplicate new: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if strings.Contains(errOut, newPass[0]) {
			t.Fatalf("passphrase leaked: %q", errOut)
		}
		if len(fp.prompts) != 8 {
			t.Fatalf("prompts=%d want 8", len(fp.prompts))
		}
		fp.assertReturnedCleared(t)
		assertOutputsAbsent(t, outputs)
		assertNoFamilyvaultTemps(t, dir)
		for i := range oldPaths {
			got, _ := os.ReadFile(oldPaths[i])
			if !bytes.Equal(got, oldBytes[i]) {
				t.Fatalf("old artifact %d changed", i+1)
			}
		}
	})

	for name, reuse := range map[string]string{
		"reuse first old phrase":  string(vecPass1),
		"reuse second old phrase": string(vecPass2),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			outputs := threePathsFor(dir)
			fp := newFakePrompter(
				string(vecPass1), string(vecPass2),
				newPass[0], newPass[0],
				reuse, reuse,
				newPass[2], newPass[2],
			)
			code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) { return fp, nil }, false)
			if code != 1 || out != "" || !strings.Contains(errOut, "old passphrases") {
				t.Fatalf("reuse old: code=%d stdout=%q stderr=%q", code, out, errOut)
			}
			if strings.Contains(errOut, reuse) || strings.Contains(errOut, newPass[0]) {
				t.Fatalf("passphrase leaked: %q", errOut)
			}
			fp.assertReturnedCleared(t)
			assertOutputsAbsent(t, outputs)
			assertNoFamilyvaultTemps(t, dir)
		})
	}

	t.Run("confirmation mismatch aborts before next member", func(t *testing.T) {
		dir := t.TempDir()
		outputs := threePathsFor(dir)
		fp := newFakePrompter(
			string(vecPass1), string(vecPass2),
			newPass[0], "mismatched confirmation phrase",
		)
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 1 || out != "" || !strings.Contains(errOut, "confirmation does not match") {
			t.Fatalf("confirmation mismatch: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if len(fp.prompts) != 4 || strings.Contains(strings.Join(fp.prompts, "\n"), "member 2:") {
			t.Fatalf("prompts=%q want old1, old2, new1, confirm1", fp.prompts)
		}
		fp.assertReturnedCleared(t)
		assertOutputsAbsent(t, outputs)
	})

	t.Run("short new passphrase policy failure", func(t *testing.T) {
		dir := t.TempDir()
		outputs := threePathsFor(dir)
		fp := newFakePrompter(
			string(vecPass1), string(vecPass2),
			"short", "short",
		)
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 1 || out != "" || !strings.Contains(errOut, "at least 14") {
			t.Fatalf("short new: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if len(fp.prompts) != 4 {
			t.Fatalf("prompts=%d want 4", len(fp.prompts))
		}
		fp.assertReturnedCleared(t)
		assertOutputsAbsent(t, outputs)
	})

	t.Run("old prompt read error aborts", func(t *testing.T) {
		dir := t.TempDir()
		outputs := threePathsFor(dir)
		fp := newFakePrompter()
		fp.errOn = map[int]error{1: errors.New("terminal read failed")}
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 1 || out != "" || !strings.Contains(errOut, "terminal read failed") {
			t.Fatalf("old prompt error: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		assertOutputsAbsent(t, outputs)
	})

	t.Run("new prompt read error aborts", func(t *testing.T) {
		dir := t.TempDir()
		outputs := threePathsFor(dir)
		fp := newFakePrompter(string(vecPass1), string(vecPass2))
		fp.errOn = map[int]error{3: errors.New("new terminal read failed")}
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 1 || out != "" || !strings.Contains(errOut, "new terminal read failed") {
			t.Fatalf("new prompt error: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		fp.assertReturnedCleared(t)
		assertOutputsAbsent(t, outputs)
	})

	t.Run("no controlling tty fails closed before files", func(t *testing.T) {
		dir := t.TempDir()
		outputs := threePathsFor(dir)
		code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) {
			return nil, errors.New("controlling terminal unavailable")
		}, false)
		if code != 1 || out != "" || !strings.Contains(errOut, "controlling terminal") {
			t.Fatalf("no tty: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		assertOutputsAbsent(t, outputs)
	})
}

func TestSelfTestStructuralPrechecksBeforePrompt(t *testing.T) {
	paths, _ := writeTestArtifacts(t)
	dir := t.TempDir()
	writeVariant := func(name, content string) string {
		p := filepath.Join(dir, name)
		writeFile(t, p, content)
		return p
	}
	malformed := writeVariant("malformed.json", "not json")
	dup := writeVariant("dupidx.json", testVecArtifact1)
	mismatchVault := writeVariant("vault.json", strings.Replace(testVecArtifact2, `"AAECAwQFBgcICQoLDA0ODw"`, `"AQIDBAUGBwgJCgsMDQ4PEA"`, 1))
	mismatchGen := writeVariant("gen.json", strings.Replace(testVecArtifact2, `"generation":1`, `"generation":2`, 1))
	mismatchNonce := writeVariant("nonce.json", strings.Replace(testVecArtifact2, `"nonce":"EBESExQVFhcYGRob"`, `"nonce":"FBESExQVFhcYGRob"`, 1))
	mismatchPayload := writeVariant("payload.json", strings.Replace(testVecArtifact2, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"gf-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, 1))
	duplicateTriple := writeVariant("dup-second.json", testVecArtifact2)
	dupTriplePath := writeVariant("dup-third.json", testVecArtifact2)

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"malformed", []string{"selftest", "--artifact", paths[0], "--artifact", malformed, "--artifact", paths[2]}, "artifact 2"},
		{"duplicate index", []string{"selftest", "--artifact", paths[0], "--artifact", dup, "--artifact", paths[2]}, "duplicate member_index"},
		{"duplicate second and third", []string{"selftest", "--artifact", paths[0], "--artifact", duplicateTriple, "--artifact", dupTriplePath}, "duplicate member_index"},
		{"vault mismatch", []string{"selftest", "--artifact", paths[0], "--artifact", mismatchVault, "--artifact", paths[2]}, "vault_id mismatch"},
		{"generation mismatch", []string{"selftest", "--artifact", paths[0], "--artifact", mismatchGen, "--artifact", paths[2]}, "generation mismatch"},
		{"payload nonce mismatch", []string{"selftest", "--artifact", paths[0], "--artifact", mismatchNonce, "--artifact", paths[2]}, "payload nonce mismatch"},
		{"payload mismatch", []string{"selftest", "--artifact", paths[0], "--artifact", mismatchPayload, "--artifact", paths[2]}, "payload ciphertext mismatch"},
		{"missing third", []string{"selftest", "--artifact", paths[0], "--artifact", paths[1], "--artifact", filepath.Join(dir, "missing")}, "artifact 3"},
		{"directory artifact", []string{"selftest", "--artifact", paths[0], "--artifact", paths[1], "--artifact", dir}, "artifact 3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			code, out, errOut := runInProcess(t, tc.args, noPromptOpener(&called), false)
			if code != 1 || called || out != "" {
				t.Fatalf("code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr %q missing %q", errOut, tc.want)
			}
		})
	}

	t.Run("wrong count usage", func(t *testing.T) {
		called := false
		code, out, errOut := runInProcess(t, []string{"selftest", "--artifact", paths[0], "--artifact", paths[1]}, noPromptOpener(&called), false)
		if code != 2 || called || out != "" || errOut == "" {
			t.Fatalf("wrong count: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
		}
	})
}

func TestSelfTestReportingAndPromptOrder(t *testing.T) {
	paths, _ := writeTestArtifacts(t)

	t.Run("all pass with permuted artifact flags prompts index order", func(t *testing.T) {
		fp := newFakePrompter(string(vecPass1), string(vecPass2), string(vecPass3))
		args := []string{"selftest", "--artifact", paths[2], "--artifact", paths[0], "--artifact", paths[1]}
		code, out, errOut := runInProcess(t, args, func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 0 || out != "" {
			t.Fatalf("all pass: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		wantPrompts := []string{
			"Passphrase for member 1: ",
			"Passphrase for member 2: ",
			"Passphrase for member 3: ",
		}
		if fmt.Sprint(fp.prompts) != fmt.Sprint(wantPrompts) {
			t.Fatalf("prompts=%q want=%q", fp.prompts, wantPrompts)
		}
		for _, line := range []string{"pair 1-2: pass\n", "pair 1-3: pass\n", "pair 2-3: pass\n"} {
			if !strings.Contains(errOut, line) {
				t.Fatalf("stderr %q missing %q", errOut, line)
			}
		}
		if !strings.Contains(errOut, "all 3 pairs passed") {
			t.Fatalf("missing success summary: %q", errOut)
		}
		if strings.Contains(errOut, string(vecBin)) {
			t.Fatalf("secret appeared in stderr: %q", errOut)
		}
		fp.assertReturnedCleared(t)
		if !fp.closed {
			t.Fatal("prompter not closed")
		}
	})

	t.Run("wrong member 2 fails two pairs and reports rerun", func(t *testing.T) {
		fp := newFakePrompter(string(vecPass1), "wrong fresh passphrase phrase", string(vecPass3))
		args := []string{"selftest", "--artifact", paths[0], "--artifact", paths[1], "--artifact", paths[2]}
		code, out, errOut := runInProcess(t, args, func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 1 || out != "" {
			t.Fatalf("wrong phrase: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		for _, line := range []string{"pair 1-2: fail\n", "pair 1-3: pass\n", "pair 2-3: fail\n"} {
			if !strings.Contains(errOut, line) {
				t.Fatalf("stderr %q missing %q", errOut, line)
			}
		}
		if !strings.Contains(errOut, "rerun") || !strings.Contains(errOut, "passphrases") || !strings.Contains(errOut, "artifact") {
			t.Fatalf("failure summary missing rerun guidance: %q", errOut)
		}
		if strings.Contains(errOut, "wrong fresh passphrase phrase") || strings.Contains(errOut, string(vecBin)) {
			t.Fatalf("secret/passphrase leaked: %q", errOut)
		}
		fp.assertReturnedCleared(t)
	})

	t.Run("prompt read error aborts nonzero without retry", func(t *testing.T) {
		fp := newFakePrompter(string(vecPass1))
		fp.errOn = map[int]error{2: errors.New("selftest terminal failure")}
		args := []string{"selftest", "--artifact", paths[0], "--artifact", paths[1], "--artifact", paths[2]}
		code, out, errOut := runInProcess(t, args, func() (termui.Prompter, error) { return fp, nil }, false)
		if code != 1 || out != "" || !strings.Contains(errOut, "selftest terminal failure") {
			t.Fatalf("prompt error: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		if len(fp.prompts) != 2 {
			t.Fatalf("prompts=%d want 2 (no retry)", len(fp.prompts))
		}
		fp.assertReturnedCleared(t)
	})
}

func TestRotatePublishFailureLeavesNoFilesOldUntouched(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory mode")
	}
	oldPaths, oldBytes := writeTestArtifacts(t)
	dir := t.TempDir()
	outputs := threePathsFor(dir)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	newPass := []string{
		"fresh correct horse battery one",
		"fresh correct horse battery two",
		"fresh correct horse battery three",
	}
	fp := newFakePrompter(
		string(vecPass1), string(vecPass2),
		newPass[0], newPass[0],
		newPass[1], newPass[1],
		newPass[2], newPass[2],
	)
	code, out, errOut := runInProcess(t, rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), func() (termui.Prompter, error) { return fp, nil }, false)
	if code != 1 || out != "" {
		t.Fatalf("publish failure: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "temporary file") && !strings.Contains(errOut, "permission denied") {
		t.Fatalf("publish failure stderr=%q", errOut)
	}
	if strings.Contains(errOut, rotateSuccessFmt[:10]) || strings.Contains(errOut, advisoryLine) {
		t.Fatalf("success/advisory printed on publish failure: %q", errOut)
	}
	fp.assertReturnedCleared(t)
	assertOutputsAbsent(t, outputs)
	assertNoFamilyvaultTemps(t, dir)
	for i := range oldPaths {
		got, err := os.ReadFile(oldPaths[i])
		if err != nil || !bytes.Equal(got, oldBytes[i]) {
			t.Fatalf("old artifact %d changed", i+1)
		}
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


// capturingWriter aliases the slice passed to Write so tests can assert the
// CLI clears owned secret buffers after returning, while also recording a copy
// of the emitted bytes.
type capturingWriter struct {
	written []byte
	alias   [][]byte
	fail    bool
}

func (w *capturingWriter) Write(p []byte) (int, error) {
	w.written = append(w.written, p...)
	w.alias = append(w.alias, p)
	if w.fail {
		return 0, errors.New("broken pipe")
	}
	return len(p), nil
}

func (w *capturingWriter) assertAliasesCleared(t *testing.T) {
	t.Helper()
	for _, p := range w.alias {
		for i, b := range p {
			if b != 0 {
				t.Fatalf("secret stdout buffer byte %d not cleared", i)
			}
		}
	}
}

func TestCLIUnlockClearsSecretBufferAfterSuccessAndFailure(t *testing.T) {
	dir := t.TempDir()
	a1 := filepath.Join(dir, "a1.json")
	a2 := filepath.Join(dir, "a2.json")
	writeFile(t, a1, testVecArtifact1)
	writeFile(t, a2, testVecArtifact2)
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			fp := newFakePrompter(
				"correct horse battery staple one",
				"correct horse battery staple two",
			)
			w := &capturingWriter{fail: fail}
			var stderr bytes.Buffer
			code := run([]string{"unlock", "--artifact", a1, "--artifact", a2}, os.Stdin, w, &stderr, false, func() (termui.Prompter, error) { return fp, nil })
			if fail {
				if code != 1 || !strings.Contains(stderr.String(), "write secret to stdout") {
					t.Fatalf("fail exit=%d stderr=%q", code, stderr.String())
				}
			} else {
				if code != 0 || stderr.String() != advisoryLine+"\n" {
					t.Fatalf("success exit=%d stderr=%q", code, stderr.String())
				}
				if !bytes.Equal(w.written, []byte{0x00, 0x01, 0x02, 'A', 'B', 0x00, 0x0a, 0xff}) {
					t.Fatalf("secret stdout=%x", w.written)
				}
			}
			fp.assertReturnedCleared(t)
			w.assertAliasesCleared(t)
		})
	}
}

func TestCLIUnlockPayloadTamperGenericAuthZeroStdout(t *testing.T) {
	dir := t.TempDir()
	a1 := filepath.Join(dir, "a1.json")
	tamper1 := strings.Replace(testVecArtifact1, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"gf-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, 1)
	tamper2 := strings.Replace(testVecArtifact2, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"gf-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, 1)
	a2 := filepath.Join(dir, "a2.json")
	writeFile(t, a1, tamper1)
	writeFile(t, a2, tamper2)
	fp := newFakePrompter(string(vecPass1), string(vecPass2))
	var out, errBuf bytes.Buffer
	code := run([]string{"unlock", "--artifact", a1, "--artifact", a2}, os.Stdin, &out, &errBuf, false, func() (termui.Prompter, error) { return fp, nil })
	if code != 1 || out.Len() != 0 {
		t.Fatalf("payload tamper exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	if errBuf.String() != genericAuthText+"\n" {
		t.Fatalf("payload tamper stderr=%q want generic auth", errBuf.String())
	}
	fp.assertReturnedCleared(t)
}

func TestCLIMalformedArtifactCorpusRejectedBeforePrompt(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "valid.json")
	writeFile(t, valid, testVecArtifact2)
	base := testVecArtifact1
	replace := func(old, new string) []byte {
		if !strings.Contains(base, old) {
			t.Fatalf("test setup: %q missing", old)
		}
		return []byte(strings.Replace(base, old, new, 1))
	}
	invalidUTF8 := []byte(strings.Replace(base, "family-vault-member", "family\xff-vault-member", 1))
	// Base64url encoding of 1,048,593 zero bytes (ciphertext max + 1) for the
	// too-long ciphertext CLI corpus case.
	tooLongCT := []byte(fmt.Sprintf(`{"format":"family-vault-member/v1","vault_id":"AAECAwQFBgcICQoLDA0ODw","generation":1,"member_index":1,"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"%s"},"member_share":{"salt":"ICEiIyQlJicoKSorLC0uLw","nonce":"MDEyMzQ1Njc4OTo7","wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"}}`, strings.Repeat("A", (1_048_593*4+2)/3)))
	variants := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"null", []byte("null")},
		{"array", []byte("[]")},
		{"truncated", []byte(base[:len(base)-1])},
		{"trailing garbage", append([]byte(base), 'x')},
		{"trailing newline", append([]byte(base), '\n')},
		{"trailing space", append([]byte(base), ' ')},
		{"invalid utf8", invalidUTF8},
		{"duplicate top escaped", replace(`{"format":"family-vault-member/v1"`, `{"format":"family-vault-member/v1","\u0066ormat":"family-vault-member/v1"`)},
		{"duplicate nested nonce escaped", replace(`"nonce":"EBESExQVFhcYGRob"`, `"nonce":"EBESExQVFhcYGRob","\u006eonce":"EBESExQVFhcYGRob"`)},
		{"duplicate share salt escaped", replace(`"salt":"ICEiIyQlJicoKSorLC0uLw"`, `"salt":"ICEiIyQlJicoKSorLC0uLw","\u0073alt":"ICEiIyQlJicoKSorLC0uLw"`)},
		{"unknown field", replace(`"generation":1`, `"extra":1,"generation":1`)},
		{"unknown payload field", replace(`"nonce":"EBESExQVFhcYGRob"`, `"kdf":1,"nonce":"EBESExQVFhcYGRob"`)},
		{"missing vault_id", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw",`, ``)},
		{"missing wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, ``)},
		{"null format", replace(`"format":"family-vault-member/v1"`, `"format":null`)},
		{"null generation", replace(`"generation":1`, `"generation":null`)},
		{"null payload", replace(`"payload":{"nonce":"EBESExQVFhcYGRob","ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"}`, `"payload":null`)},
		{"null wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":null`)},
		{"wrong type format", replace(`"format":"family-vault-member/v1"`, `"format":1`)},
		{"wrong type generation bool", replace(`"generation":1`, `"generation":true`)},
		{"wrong type member_index string", replace(`"member_index":1`, `"member_index":"1"`)},
		{"wrong type ciphertext array", replace(`"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":[]`)},
		{"padded vault_id", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":"AAECAwQFBgcICQoLDA0ODw=="`)},
		{"noncanonical vault_id", replace(`"vault_id":"AAECAwQFBgcICQoLDA0ODw"`, `"vault_id":"AAECAwQFBgcICQoLDA0ODx"`)},
		{"standard alphabet ciphertext", replace(`ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG`, `ff+aVwvJMEwq4c5tFukRdsb7pnfbzLcG`)},
		{"slash alphabet wrapped", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG/Xze3muYaNsOS-Rw"`)},
		{"wrong wrapped length", replace(`"wrapped":"FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"`, `"wrapped":"AAAA"`)},
		{"generation zero", replace(`"generation":1`, `"generation":0`)},
		{"generation negative", replace(`"generation":1`, `"generation":-1`)},
		{"generation leading zero", replace(`"generation":1`, `"generation":01`)},
		{"generation fraction", replace(`"generation":1`, `"generation":1.0`)},
		{"generation exponent", replace(`"generation":1`, `"generation":1e0`)},
		{"generation overflow", replace(`"generation":1`, `"generation":18446744073709551616`)},
		{"generation string", replace(`"generation":1`, `"generation":"1"`)},
		{"index zero", replace(`"member_index":1`, `"member_index":0`)},
		{"index four", replace(`"member_index":1`, `"member_index":4`)},
		{"unsupported v2", replace(`family-vault-member/v1`, `family-vault-member/v2`)},
		{"ciphertext too long", tooLongCT},
		{"oversize 2MiB+1", bytes.Repeat([]byte(" "), 2<<20+1)},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			bad := filepath.Join(dir, "bad.json")
			if err := os.WriteFile(bad, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			called := false
			code, out, errOut := runInProcess(t, []string{"unlock", "--artifact", valid, "--artifact", bad}, noPromptOpener(&called), false)
			if code != 1 || called || out != "" {
				t.Fatalf("malformed CLI: code=%d prompted=%v stdout=%q stderr=%q", code, called, out, errOut)
			}
			if errOut == "" || strings.Contains(errOut, "correct horse") {
				t.Fatalf("bad stderr: %q", errOut)
			}
		})
	}
}

func TestPartialSetSemanticsMissingThirdAndForkMix(t *testing.T) {
	dir := t.TempDir()
	paths := [3]string{
		filepath.Join(dir, "a1.json"),
		filepath.Join(dir, "a2.json"),
		filepath.Join(dir, "a3.json"),
	}
	for i, content := range []string{testVecArtifact1, testVecArtifact2, testVecArtifact3} {
		writeFile(t, paths[i], content)
	}
	// Missing expected third path: selftest errors nonzero before prompting,
	// never silently accepts a two-file set as complete.
	missing := filepath.Join(dir, "missing-third.json")
	called := false
	code, out, errOut := runInProcess(t, []string{"selftest", "--artifact", paths[0], "--artifact", paths[1], "--artifact", missing}, noPromptOpener(&called), false)
	if code != 1 || called || out != "" || !strings.Contains(errOut, "artifact 3") {
		t.Fatalf("missing third selftest: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
	}

	// Mixed/fork set: artifact 1 from set A and artifacts 2/3 from a fork with
	// different payload ciphertext fails structurally before prompting.
	fork2 := filepath.Join(dir, "fork2.json")
	fork3 := filepath.Join(dir, "fork3.json")
	writeFile(t, fork2, strings.Replace(testVecArtifact2, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"gf-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, 1))
	writeFile(t, fork3, strings.Replace(testVecArtifact3, `"ciphertext":"ff-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, `"ciphertext":"gf-aVwvJMEwq4c5tFukRdsb7pnfbzLcG"`, 1))
	called = false
	code, out, errOut = runInProcess(t, []string{"selftest", "--artifact", paths[0], "--artifact", fork2, "--artifact", fork3}, noPromptOpener(&called), false)
	if code != 1 || called || out != "" || !strings.Contains(errOut, "payload ciphertext mismatch") {
		t.Fatalf("fork mix selftest: code=%d called=%v stdout=%q stderr=%q", code, called, out, errOut)
	}
	// Two completed files are a valid threshold pair and unlock the exact
	// secret even though the expected third path is absent.
	fp := newFakePrompter(string(vecPass1), string(vecPass2))
	code, out, errOut = runInProcess(t, []string{"unlock", "--artifact", paths[0], "--artifact", paths[1]}, func() (termui.Prompter, error) { return fp, nil }, false)
	wantSecret := string([]byte{0x00, 0x01, 0x02, 'A', 'B', 0x00, 0x0a, 0xff})
	if code != 0 || out != wantSecret || errOut != advisoryLine+"\n" {
		t.Fatalf("partial pair unlock: code=%d stdout=%x stderr=%q", code, out, errOut)
	}
}

func TestCLICoreFailureLeavesZeroFilesStdoutAndClearsBuffers(t *testing.T) {
	t.Run("create core error", func(t *testing.T) {
		dir := t.TempDir()
		secretPath := filepath.Join(dir, "secret")
		writeFile(t, secretPath, "secret bytes")
		outputs := [3]string{
			filepath.Join(dir, "o1.json"),
			filepath.Join(dir, "o2.json"),
			filepath.Join(dir, "o3.json"),
		}
		fp := newFakePrompter(string(vecPass1), string(vecPass1), string(vecPass2), string(vecPass2), string(vecPass3), string(vecPass3))
		var capturedSecret []byte
		var capturedPasses [3][]byte
		ops := defaultCoreOps()
		ops.create = func(secret []byte, passphrases [3][]byte) ([3][]byte, error) {
			capturedSecret = secret
			capturedPasses = passphrases
			return [3][]byte{}, fmt.Errorf("%w: random source failed", vault.ErrIO)
		}
		var out, errBuf bytes.Buffer
		code := runWithOps([]string{"create", "--secret", secretPath, "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]}, os.Stdin, &out, &errBuf, false, func() (termui.Prompter, error) { return fp, nil }, ops)
		if code != 1 || out.Len() != 0 || !strings.Contains(errBuf.String(), "random source failed") {
			t.Fatalf("create core error: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
		}
		if strings.Contains(errBuf.String(), string(vecPass1)) || strings.Contains(errBuf.String(), "secret bytes") {
			t.Fatalf("leaked secret/passphrase: %q", errBuf.String())
		}
		for _, p := range outputs {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("output created on core error: %s", p)
			}
		}
		assertNoFamilyvaultTemps(t, dir)
		fp.assertReturnedCleared(t)
		for i, b := range capturedSecret {
			if b != 0 {
				t.Fatalf("CLI secret buffer byte %d not cleared after core error", i)
			}
		}
		for i := range capturedPasses {
			for j, b := range capturedPasses[i] {
				if b != 0 {
					t.Fatalf("CLI passphrase %d byte %d not cleared after core error", i+1, j)
				}
			}
		}
	})

	t.Run("rotate core error after prompts", func(t *testing.T) {
		oldPaths, oldBytes := writeTestArtifacts(t)
		dir := t.TempDir()
		outputs := threePathsFor(dir)
		newPass := []string{
			"fresh correct horse battery one",
			"fresh correct horse battery two",
			"fresh correct horse battery three",
		}
		fp := newFakePrompter(
			string(vecPass1), string(vecPass2),
			newPass[0], newPass[0],
			newPass[1], newPass[1],
			newPass[2], newPass[2],
		)
		var capturedOld [2][]byte
		ops := defaultCoreOps()
		ops.rotate = func(oldArtifacts [2][]byte,
			askOld func(memberIndex, attempt int) ([]byte, error),
			askNew func(memberIndex int) ([]byte, error)) ([3][]byte, error) {
			capturedOld = oldArtifacts
			// Simulate core consuming callback buffers and failing at RNG during
			// fresh artifact construction.
			for _, idx := range []int{1, 2} {
				raw, err := askOld(idx, 1)
				if err != nil {
					t.Fatalf("askOld: %v", err)
				}
				clearSlice(raw)
			}
			for idx := 1; idx <= 3; idx++ {
				raw, err := askNew(idx)
				if err != nil {
					t.Fatalf("askNew: %v", err)
				}
				clearSlice(raw)
			}
			return [3][]byte{}, fmt.Errorf("%w: random source failed during rotate", vault.ErrIO)
		}
		var out, errBuf bytes.Buffer
		code := runWithOps(rotateArgs([2]string{oldPaths[0], oldPaths[1]}, outputs), os.Stdin, &out, &errBuf, false, func() (termui.Prompter, error) { return fp, nil }, ops)
		if code != 1 || out.Len() != 0 || !strings.Contains(errBuf.String(), "random source failed during rotate") {
			t.Fatalf("rotate core error: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
		}
		if strings.Contains(errBuf.String(), rotateSuccessFmt[:10]) || strings.Contains(errBuf.String(), advisoryLine) {
			t.Fatalf("success/advisory printed on core error: %q", errBuf.String())
		}
		assertOutputsAbsent(t, outputs)
		assertNoFamilyvaultTemps(t, dir)
		for i := range oldPaths {
			got, err := os.ReadFile(oldPaths[i])
			if err != nil || !bytes.Equal(got, oldBytes[i]) {
				t.Fatalf("old artifact %d changed", i+1)
			}
		}
		fp.assertReturnedCleared(t)
		for i := range capturedOld {
			for j, b := range capturedOld[i] {
				if b != 0 {
					t.Fatalf("CLI old artifact buffer %d byte %d not cleared after core error", i+1, j)
				}
			}
		}
	})
}

func TestCLIPromptNewPassphrasesOwnershipTransfer(t *testing.T) {
	fp := newFakePrompter(
		string(vecPass1), string(vecPass1),
		string(vecPass2), string(vecPass2),
		string(vecPass3), string(vecPass3),
	)
	out, err := promptNewPassphrases(fp)
	if err != nil {
		t.Fatalf("promptNewPassphrases: %v", err)
	}
	for i, want := range [][]byte{[]byte(vecPass1), []byte(vecPass2), []byte(vecPass3)} {
		if !bytes.Equal(out[i], want) {
			t.Fatalf("passphrase %d mismatch", i+1)
		}
	}
	// Ownership transfers to caller; clearing returned buffers clears the same
	// buffers the prompter returned.
	for _, b := range out {
		clearSlice(b)
	}
	fp.assertReturnedCleared(t)
}


func TestCLIUnlockSwappedWrappedSharesGenericAuthZeroStdout(t *testing.T) {
	const w1 = "FKJs-eqZQVaKpuqhJOX0rfw6CByaKKPj1A3rdTpsEVlUMLDivG_Xze3muYaNsOS-Rw"
	const w2 = "1ASsBpkPWpVd3Dd1EsJj7kugh5OYbEJ5lReb6kFuq1ne4G-j48z9dNnlm31sMyIAtQ"
	a1Swap := strings.Replace(testVecArtifact1, w1, w2, 1)
	a2Swap := strings.Replace(testVecArtifact2, w2, w1, 1)
	dir := t.TempDir()
	p1 := filepath.Join(dir, "a1.json")
	p2 := filepath.Join(dir, "a2.json")
	writeFile(t, p1, a1Swap)
	writeFile(t, p2, a2Swap)
	fp := newFakePrompter(
		string(vecPass1), string(vecPass1), string(vecPass1),
	)
	var out, errBuf bytes.Buffer
	code := run([]string{"unlock", "--artifact", p1, "--artifact", p2}, os.Stdin, &out, &errBuf, false, func() (termui.Prompter, error) { return fp, nil })
	if code != 1 || out.Len() != 0 {
		t.Fatalf("swapped wrapped: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	if errBuf.String() != genericAuthText+"\n" {
		t.Fatalf("swapped wrapped stderr=%q want generic auth", errBuf.String())
	}
	if len(fp.prompts) != 3 {
		t.Fatalf("swapped wrapped prompts=%d, want 3 attempts on member 1", len(fp.prompts))
	}
	fp.assertReturnedCleared(t)
}

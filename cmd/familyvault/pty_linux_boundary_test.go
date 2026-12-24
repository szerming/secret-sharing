//go:build linux

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"familyvault/vault"
)

func processPeakRSSMiB(t *testing.T, p *cliProc) float64 {
	t.Helper()
	if p.cmd.ProcessState == nil {
		t.Fatal("process state unavailable")
	}
	usage, ok := p.cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok || usage.Maxrss <= 0 {
		t.Fatalf("child max-RSS unavailable: ok=%v usage=%+v", ok, usage)
	}
	// Linux wait4 rusage Maxrss is in KiB.
	return float64(usage.Maxrss) / 1024.0
}

func oneMiBSecret() []byte {
	b := make([]byte, vault.MaxSecretBytes)
	for i := range b {
		b[i] = byte((i*131 + 7) & 0xff)
	}
	return b
}

// TestCLIBoundaryOneMiBEndToEndAndOverLimitRejected exercises the CLI at the
// exact 1 MiB boundary with the real scrypt KDF: create (including pre-write
// verification and publish), unlock exact bytes, selftest, rotate, and unlock
// of rotated artifacts. It checks artifact sizes (TGT-04) and child peak RSS
// (TGT-03). It also proves 1 MiB+1 is rejected before prompting, encryption,
// or publication through both named-file and piped-stdin secret paths, with
// zero output files/temps and zero stdout.
func TestCLIBoundaryOneMiBEndToEndAndOverLimitRejected(t *testing.T) {
	dir := t.TempDir()
	secret := oneMiBSecret()
	secretPath := filepath.Join(dir, "secret-1mib.bin")
	if err := os.WriteFile(secretPath, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	outputs := threePathsFor(dir)
	passes := []string{
		"boundary cli phrase alpha one",
		"boundary cli phrase bravo two",
		"boundary cli phrase charlie three",
	}

	// Create 1 MiB.
	cp := createWithPasses(t,
		[]string{"create", "--secret", secretPath, "--out", outputs[0], "--out", outputs[1], "--out", outputs[2]},
		procOpts{}, passes, nil)
	if code := cp.waitExit(90 * time.Second); code != 0 {
		t.Fatalf("create 1 MiB exit=%d stderr=%q", code, cp.stderr.String())
	}
	if cp.stdout.Len() != 0 {
		t.Fatalf("create 1 MiB wrote stdout: %d bytes", cp.stdout.Len())
	}
	if !strings.Contains(cp.stderr.String(), "Created vault generation 1") {
		t.Fatalf("create 1 MiB stderr=%q", cp.stderr.String())
	}
	cp.assertEchoRestored()
	createRSS := processPeakRSSMiB(t, cp)
	if createRSS > 256 {
		t.Fatalf("create 1 MiB peak RSS %.1f MiB exceeds TGT-03 256 MiB", createRSS)
	}
	t.Logf("CLI create 1 MiB peak RSS: %.1f MiB", createRSS)

	var origArt [3][]byte
	var parsed [3]vault.Artifact
	for i, path := range outputs {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("output %d: %v", i+1, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("output %d mode %o want 600", i+1, info.Mode().Perm())
		}
		if info.Size() <= 0 || info.Size() > 3<<19 {
			t.Fatalf("output %d size %d outside 1.5 MiB target", i+1, info.Size())
		}
		if info.Size() > vault.MaxArtifactBytes {
			t.Fatalf("output %d size %d exceeds 2 MiB format max", i+1, info.Size())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		origArt[i] = raw
		a, err := vault.ParseArtifact(raw)
		if err != nil {
			t.Fatalf("parse output %d: %v", i+1, err)
		}
		parsed[i] = a
		if len(a.Payload.Ciphertext) != vault.MaxCiphertextBytes || len(a.Payload.Ciphertext) != len(secret)+vault.TagBytes {
			t.Fatalf("output %d ciphertext len=%d want %d", i+1, len(a.Payload.Ciphertext), vault.MaxCiphertextBytes)
		}
		if a.Generation != 1 || a.MemberIndex != i+1 {
			t.Fatalf("output %d gen/index=%d/%d", i+1, a.Generation, a.MemberIndex)
		}
	}
	assertNoFamilyvaultTemps(t, dir)

	// Unlock pair 1-2 exact 1 MiB bytes and bounded peak RSS.
	up := unlockWithPasses(t,
		[]string{"unlock", "--artifact", outputs[0], "--artifact", outputs[1]},
		procOpts{}, []int{1, 2}, []string{passes[0], passes[1]})
	if code := up.waitExit(60 * time.Second); code != 0 {
		t.Fatalf("unlock 1 MiB exit=%d stderr=%q", code, up.stderr.String())
	}
	if !bytes.Equal(up.stdout.Bytes(), secret) {
		t.Fatalf("unlock 1 MiB output mismatch len=%d want %d", up.stdout.Len(), len(secret))
	}
	if up.stderr.String() != advisoryLine+"\n" {
		t.Fatalf("unlock 1 MiB stderr=%q", up.stderr.String())
	}
	up.assertEchoRestored()
	unlockRSS := processPeakRSSMiB(t, up)
	if unlockRSS > 256 {
		t.Fatalf("unlock 1 MiB peak RSS %.1f MiB exceeds TGT-03 256 MiB", unlockRSS)
	}
	t.Logf("CLI unlock 1 MiB peak RSS: %.1f MiB", unlockRSS)

	// Selftest all three 1 MiB artifacts (3 real derivations).
	sp := startCLI(t,
		[]string{"selftest", "--artifact", outputs[2], "--artifact", outputs[0], "--artifact", outputs[1]},
		procOpts{})
	for i, pass := range passes {
		sp.expectPrompt(fmt.Sprintf(selfTestPassphrasePrompt, i+1))
		sp.sendLine(pass)
	}
	if code := sp.waitExit(60 * time.Second); code != 0 {
		t.Fatalf("selftest 1 MiB exit=%d stderr=%q", code, sp.stderr.String())
	}
	if sp.stdout.Len() != 0 {
		t.Fatalf("selftest 1 MiB wrote stdout: %d bytes", sp.stdout.Len())
	}
	for _, line := range []string{"pair 1-2: pass\n", "pair 1-3: pass\n", "pair 2-3: pass\n"} {
		if !strings.Contains(sp.stderr.String(), line) {
			t.Fatalf("selftest 1 MiB stderr %q missing %q", sp.stderr.String(), line)
		}
	}
	sp.assertEchoRestored()
	selftestRSS := processPeakRSSMiB(t, sp)
	if selftestRSS > 256 {
		t.Fatalf("selftest 1 MiB peak RSS %.1f MiB exceeds 256 MiB", selftestRSS)
	}
	t.Logf("CLI selftest 1 MiB peak RSS: %.1f MiB", selftestRSS)

	// Rotate from 1 MiB artifacts to fresh outputs; old artifacts unchanged.
	rotDir := t.TempDir()
	rotOut := threePathsFor(rotDir)
	newPasses := []string{
		"rotated cli phrase alpha one",
		"rotated cli phrase bravo two",
		"rotated cli phrase charlie three",
	}
	rp := startCLI(t,
		[]string{"rotate", "--artifact", outputs[0], "--artifact", outputs[1],
			"--out", rotOut[0], "--out", rotOut[1], "--out", rotOut[2]},
		procOpts{})
	rp.expectPrompt("Passphrase for member 1 (attempt 1 of 3): ")
	rp.sendLine(passes[0])
	rp.expectPrompt("Passphrase for member 2 (attempt 1 of 3): ")
	rp.sendLine(passes[1])
	for i, np := range newPasses {
		member := i + 1
		rp.expectPrompt(fmt.Sprintf(newPassphrasePrompt, member))
		rp.sendLine(np)
		rp.expectPrompt(fmt.Sprintf(confirmPassphrasePrompt, member))
		rp.sendLine(np)
	}
	if code := rp.waitExit(90 * time.Second); code != 0 {
		t.Fatalf("rotate 1 MiB exit=%d stderr=%q", code, rp.stderr.String())
	}
	if rp.stdout.Len() != 0 {
		t.Fatalf("rotate 1 MiB wrote stdout: %d bytes", rp.stdout.Len())
	}
	if !strings.Contains(rp.stderr.String(), fmt.Sprintf(rotateSuccessFmt, 2)) {
		t.Fatalf("rotate 1 MiB stderr=%q", rp.stderr.String())
	}
	rp.assertEchoRestored()
	rotateRSS := processPeakRSSMiB(t, rp)
	if rotateRSS > 256 {
		t.Fatalf("rotate 1 MiB peak RSS %.1f MiB exceeds 256 MiB", rotateRSS)
	}
	t.Logf("CLI rotate 1 MiB peak RSS: %.1f MiB", rotateRSS)
	for i, path := range outputs {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, origArt[i]) {
			t.Fatalf("old artifact %d changed after rotate: %v", i+1, err)
		}
	}
	for i, path := range rotOut {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("rotated output %d: %v", i+1, err)
		}
		if info.Mode().Perm() != 0o600 || info.Size() > 3<<19 || info.Size() > vault.MaxArtifactBytes {
			t.Fatalf("rotated output %d mode=%o size=%d", i+1, info.Mode().Perm(), info.Size())
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		a, err := vault.ParseArtifact(raw)
		if err != nil {
			t.Fatalf("parse rotated output %d: %v", i+1, err)
		}
		if len(a.Payload.Ciphertext) != vault.MaxCiphertextBytes || a.Generation != 2 || a.VaultID != parsed[0].VaultID || a.MemberIndex != i+1 {
			t.Fatalf("rotated output %d metadata/length wrong: gen=%d idx=%d ct=%d", i+1, a.Generation, a.MemberIndex, len(a.Payload.Ciphertext))
		}
	}

	// Rotated pair unlocks exact 1 MiB bytes.
	nup := unlockWithPasses(t,
		[]string{"unlock", "--artifact", rotOut[0], "--artifact", rotOut[2]},
		procOpts{}, []int{1, 3}, []string{newPasses[0], newPasses[2]})
	if code := nup.waitExit(60 * time.Second); code != 0 {
		t.Fatalf("unlock rotated 1 MiB exit=%d stderr=%q", code, nup.stderr.String())
	}
	if !bytes.Equal(nup.stdout.Bytes(), secret) {
		t.Fatalf("unlock rotated 1 MiB mismatch len=%d", nup.stdout.Len())
	}
	nup.assertEchoRestored()

	// 1 MiB + 1 named-file secret: rejected before prompting/encryption with
	// zero outputs/temps and zero stdout.
	overDir := t.TempDir()
	overSecretPath := filepath.Join(overDir, "secret-over.bin")
	over := make([]byte, vault.MaxSecretBytes+1)
	over[0] = 0x7f
	over[len(over)-1] = 0x80
	if err := os.WriteFile(overSecretPath, over, 0o600); err != nil {
		t.Fatal(err)
	}
	overOut := threePathsFor(overDir)
	op := startCLI(t,
		[]string{"create", "--secret", overSecretPath,
			"--out", overOut[0], "--out", overOut[1], "--out", overOut[2]},
		procOpts{})
	if code := op.waitExit(15 * time.Second); code != 1 {
		t.Fatalf("create 1 MiB+1 file exit=%d want 1 (stderr=%q)", code, op.stderr.String())
	}
	if op.stdout.Len() != 0 {
		t.Fatalf("create 1 MiB+1 file wrote stdout: %d bytes", op.stdout.Len())
	}
	if !strings.Contains(op.stderr.String(), "1048576") {
		t.Fatalf("create 1 MiB+1 file stderr=%q", op.stderr.String())
	}
	if ctl := op.ctlString(); ctl != "" {
		t.Fatalf("create 1 MiB+1 file prompted on terminal before rejecting: %q", ctl)
	}
	assertOutputsAbsent(t, overOut)
	assertNoFamilyvaultTemps(t, overDir)

	// 1 MiB + 1 piped stdin secret: same pre-prompt rejection and zero files.
	pipeDir := t.TempDir()
	pipeOut := threePathsFor(pipeDir)
	pp := startCLI(t,
		[]string{"create", "--secret", "-",
			"--out", pipeOut[0], "--out", pipeOut[1], "--out", pipeOut[2]},
		procOpts{stdinData: over})
	if code := pp.waitExit(15 * time.Second); code != 1 {
		t.Fatalf("create 1 MiB+1 stdin exit=%d want 1 (stderr=%q)", code, pp.stderr.String())
	}
	if pp.stdout.Len() != 0 {
		t.Fatalf("create 1 MiB+1 stdin wrote stdout: %d bytes", pp.stdout.Len())
	}
	if !strings.Contains(pp.stderr.String(), "1048576") {
		t.Fatalf("create 1 MiB+1 stdin stderr=%q", pp.stderr.String())
	}
	if ctl := pp.ctlString(); ctl != "" {
		t.Fatalf("create 1 MiB+1 stdin prompted on terminal before rejecting: %q", ctl)
	}
	assertOutputsAbsent(t, pipeOut)
	assertNoFamilyvaultTemps(t, pipeDir)
}

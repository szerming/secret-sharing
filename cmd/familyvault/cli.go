package main

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"familyvault/internal/storage"
	"familyvault/internal/termui"
	"familyvault/vault"
)

const (
	cliVersion = "v1.0.0"

	advisoryLine = "Advisory: consider rotating after recovery; rotation does not revoke old artifacts; if the secret may be compromised, create a new vault with a new secret."

	newPassphrasePrompt      = "New passphrase for member %d: "
	confirmPassphrasePrompt  = "Confirm passphrase for member %d: "
	unlockPassphrasePrompt   = "Passphrase for member %d (attempt %d of 3): "
	selfTestPassphrasePrompt = "Passphrase for member %d: "

	rotateReminderLine = "Rotation reminder: use fresh passphrases for all three member roles; do not reuse old passphrases."
	rotateSuccessFmt   = "Rotated vault generation %d: wrote 3 member artifacts; old artifacts were not modified.\n"
	selfTestFailLine   = "selftest: one or more pairs failed; check member passphrases and artifact integrity, then rerun selftest."
	selfTestPassLine   = "selftest: all 3 pairs passed."

	genericAuthText = "unable to decrypt: wrong passphrase or damaged artifact"
)

type ttyOpener func() (termui.Prompter, error)

// coreOps is the per-invocation seam for the core cryptographic operations.
// Production run uses vault.Create and vault.RotateWithPrompter; tests can
// inject a failing operation to prove CLI fail-closed cleanup (zero output
// files/stdout) without any package-level mutable state.
type coreOps struct {
	create func(secret []byte, passphrases [3][]byte) ([3][]byte, error)
	rotate func(oldArtifacts [2][]byte,
		askOld func(memberIndex, attempt int) ([]byte, error),
		askNew func(memberIndex int) ([]byte, error)) ([3][]byte, error)
}

func defaultCoreOps() coreOps {
	return coreOps{
		create: vault.Create,
		rotate: vault.RotateWithPrompter,
	}
}

// run executes one CLI invocation and returns the process exit code: 0 success,
// 1 operational error, 2 CLI usage/argument error. All prompts/status/errors go
// to the controlling terminal or stderr; stdout is reserved for unlock secret
// bytes and version/help output.
func run(args []string, stdin *os.File, stdout, stderr io.Writer, stdoutIsTTY bool, openTTY ttyOpener) int {
	return runWithOps(args, stdin, stdout, stderr, stdoutIsTTY, openTTY, defaultCoreOps())
}

func runWithOps(args []string, stdin *os.File, stdout, stderr io.Writer, stdoutIsTTY bool, openTTY ttyOpener, ops coreOps) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "create":
		return runCreate(args[1:], stdin, stdout, stderr, openTTY, ops)
	case "unlock":
		return runUnlock(args[1:], stdout, stderr, stdoutIsTTY, openTTY)
	case "rotate":
		return runRotate(args[1:], stdout, stderr, openTTY, ops)
	case "selftest":
		return runSelfTest(args[1:], stdout, stderr, openTTY)
	case "version":
		if len(args) != 1 {
			return usageError(stderr, "usage: familyvault version")
		}
		fmt.Fprintf(stdout, "familyvault %s format %s\n", cliVersion, vault.FormatV1)
		return 0
	case "help":
		return runHelp(args[1:], stdout, stderr)
	case "-h", "--help":
		if len(args) != 1 {
			return usageError(stderr, "usage: familyvault help [command]")
		}
		printUsage(stdout)
		return 0
	default:
		return usageError(stderr, fmt.Sprintf("unknown command %q", args[0]))
	}
}

func usageError(stderr io.Writer, msg string) int {
	fmt.Fprintf(stderr, "error: %s\n", msg)
	return 2
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	if len(args) > 1 {
		return usageError(stderr, "usage: familyvault help [command]")
	}
	switch args[0] {
	case "create", "unlock", "rotate", "selftest", "version", "help":
		printCommandUsage(stdout, args[0])
		return 0
	default:
		return usageError(stderr, fmt.Sprintf("unknown help topic %q", args[0]))
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  familyvault create   --secret <path|-> --out <path> --out <path> --out <path>
  familyvault unlock   --artifact <path> --artifact <path> [--allow-terminal-output]
  familyvault rotate   --artifact <path> --artifact <path> --out <path> --out <path> --out <path>
  familyvault selftest --artifact <path> --artifact <path> --artifact <path>
  familyvault version
  familyvault help [command]

Passphrases are entered only through hidden prompts on the controlling terminal.
Use a password manager or a random multi-word phrase (for example at least 5-6
randomly chosen words or at least 20 random characters). Anyone with two
artifacts can attempt offline passphrase guesses.

Secrets are never accepted in command-line arguments or environment variables.
unlock writes the exact secret bytes to stdout with no trailing newline; redirect
to a new controlled path or pass --allow-terminal-output to write to a terminal.
`)
}

func printCommandUsage(w io.Writer, command string) {
	switch command {
	case "create":
		fmt.Fprint(w, `Usage: familyvault create --secret <path|-> --out <path> --out <path> --out <path>

Reads one secret (1 byte..1 MiB) from a named file or redirected stdin ("-"),
prompts for and confirms three new passphrases hidden on the controlling
terminal, verifies all three 2-of-3 pairs, and publishes three member artifacts
to three distinct previously nonexistent output paths (mode 0600, no overwrite).
Use "new passphrase" phrasing with a password manager or a random multi-word
phrase (at least 5-6 random words or at least 20 random characters).
--out values map in order to member indices 1, 2, 3. Existing paths, symlinks,
directories, missing parents, duplicates, and --force are refused.
`)
	case "unlock":
		fmt.Fprint(w, `Usage: familyvault unlock --artifact <path> --artifact <path> [--allow-terminal-output]

Validates two distinct member artifacts structurally before prompting, then
prompts up to three hidden attempts per member on the controlling terminal.
Writes the exact secret bytes to stdout with no trailing newline, followed by a
non-secret advisory on stderr. Refuses to write to a terminal unless
--allow-terminal-output is supplied. On failure stdout receives zero secret
bytes; post-prompt authentication errors use a generic message.
Warn: redirecting stdout can truncate an existing shell target; redirect to a
new controlled path.
`)
	case "rotate":
		fmt.Fprint(w, `Usage: familyvault rotate --artifact <path> --artifact <path> --out <path> --out <path> --out <path>

Recovers the secret with two old artifacts and publishes three new-generation
member artifacts without touching old files. Use fresh passphrases for all
three roles. Rotation re-protects the secret; it does not revoke old artifacts.
`)
	case "selftest":
		fmt.Fprint(w, `Usage: familyvault selftest --artifact <path> --artifact <path> --artifact <path>

Prompts each member passphrase once hidden, verifies all three 2-of-3 pairs,
reports pair pass/fail to stderr, never prints the secret, and exits 0 only if
all three pairs pass.
`)
	case "version":
		fmt.Fprint(w, "Usage: familyvault version\n")
	case "help":
		fmt.Fprint(w, "Usage: familyvault help [command]\n")
	}
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

type stringOnceFlag struct {
	name string
	val  string
	set  bool
}

func (f *stringOnceFlag) String() string { return f.val }
func (f *stringOnceFlag) Set(v string) error {
	if f.set {
		return fmt.Errorf("--%s may be specified only once", f.name)
	}
	f.set = true
	f.val = v
	return nil
}

type multiFlag struct {
	name string
	vals []string
}

func (f *multiFlag) String() string { return strings.Join(f.vals, ",") }
func (f *multiFlag) Set(v string) error {
	f.vals = append(f.vals, v)
	return nil
}

type boolOnceFlag struct {
	name string
	val  bool
	set  bool
}

func (f *boolOnceFlag) String() string   { return strconv.FormatBool(f.val) }
func (f *boolOnceFlag) IsBoolFlag() bool { return true }
func (f *boolOnceFlag) Set(v string) error {
	if f.set {
		return fmt.Errorf("--%s may be specified only once", f.name)
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("invalid boolean value %q for --%s", v, f.name)
	}
	f.val = parsed
	f.set = true
	return nil
}

func parseFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, command string) (int, bool) {
	err := fs.Parse(args)
	if err == nil {
		return 0, true
	}
	if errors.Is(err, flag.ErrHelp) {
		printCommandUsage(stdout, command)
		return 0, false
	}
	return usageError(stderr, err.Error()), false
}

func clearSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func clearSlices(slices [][]byte) {
	for _, b := range slices {
		clearSlice(b)
	}
}

func runCreate(args []string, stdin *os.File, stdout, stderr io.Writer, openTTY ttyOpener, ops coreOps) int {
	fs := newFlagSet("create")
	secretFlag := &stringOnceFlag{name: "secret"}
	outFlag := &multiFlag{name: "out"}
	fs.Var(secretFlag, "secret", "secret file path or - for stdin")
	fs.Var(outFlag, "out", "output artifact path (exactly three, member order 1,2,3)")
	if code, ok := parseFlags(fs, args, stdout, stderr, "create"); !ok {
		return code
	}
	if fs.NArg() != 0 {
		return usageError(stderr, fmt.Sprintf("create: unexpected argument %q", fs.Arg(0)))
	}
	if !secretFlag.set || len(outFlag.vals) != 3 {
		return usageError(stderr, "usage: familyvault create --secret <path|-> --out <path> --out <path> --out <path>")
	}
	var outputs [3]string
	copy(outputs[:], outFlag.vals)

	// Validate output paths and read the secret before any passphrase prompt.
	if err := storage.CheckOutputPaths(outputs); err != nil {
		if errors.Is(err, storage.ErrDuplicateOutput) {
			return usageError(stderr, err.Error())
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	secret, err := storage.ReadSecret(secretFlag.val, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	secretOwned := true
	defer func() {
		if secretOwned {
			clearSlice(secret)
		}
	}()

	tty, err := openTTY()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	passphrases, err := promptNewPassphrases(tty)
	_ = tty.Close()
	if err != nil {
		clearSlice(secret)
		secretOwned = false
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	passOwned := true
	defer func() {
		if passOwned {
			for i := range passphrases {
				clearSlice(passphrases[i])
			}
		}
	}()

	artifacts, err := ops.create(secret, passphrases)
	for i := range passphrases {
		clearSlice(passphrases[i])
	}
	passOwned = false
	clearSlice(secret)
	secretOwned = false
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	artifactsOwned := true
	defer func() {
		if artifactsOwned {
			for i := range artifacts {
				clearSlice(artifacts[i])
			}
		}
	}()

	if err := storage.Publish(outputs, artifacts); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	for i := range artifacts {
		clearSlice(artifacts[i])
	}
	artifactsOwned = false
	// Stdout stays completely empty for create.
	fmt.Fprintln(stderr, "Created vault generation 1: wrote 3 member artifacts.")
	return 0
}

// promptNewPassphraseFor prompts for and confirms one new passphrase on the
// controlling terminal. Confirmation compares NFC-normalized bytes
// byte-for-byte with vault.NormalizePassphrase, and the creation/rotation
// policy (minimum code points etc.) is checked before returning so the
// operator aborts before entering further passphrases. All temporary buffers
// are cleared. The returned raw slice is a fresh allocation owned by the
// caller (or transferred to core through askNew).
func promptNewPassphraseFor(tty termui.Prompter, member int) ([]byte, error) {
	raw, err := tty.Prompt(fmt.Sprintf(newPassphrasePrompt, member))
	if err != nil {
		if raw != nil {
			clearSlice(raw)
		}
		return nil, err
	}
	conf, err := tty.Prompt(fmt.Sprintf(confirmPassphrasePrompt, member))
	if err != nil {
		clearSlice(raw)
		if conf != nil {
			clearSlice(conf)
		}
		return nil, err
	}

	normRaw, err := vault.NormalizePassphrase(raw, false)
	if err != nil {
		clearSlice(raw)
		clearSlice(conf)
		return nil, fmt.Errorf("member %d: %w", member, err)
	}
	normConf, err := vault.NormalizePassphrase(conf, false)
	clearSlice(conf)
	if err != nil {
		clearSlice(normRaw)
		clearSlice(raw)
		return nil, fmt.Errorf("member %d confirmation: %w", member, err)
	}
	same := len(normRaw) == len(normConf) && subtle.ConstantTimeCompare(normRaw, normConf) == 1
	clearSlice(normRaw)
	clearSlice(normConf)
	if !same {
		clearSlice(raw)
		return nil, fmt.Errorf("passphrase confirmation does not match for member %d", member)
	}

	// Enforce the create/rotate policy (minimum code points etc.) now so the
	// operator aborts before entering further passphrases.
	normNew, err := vault.NormalizePassphrase(raw, true)
	if err != nil {
		clearSlice(raw)
		return nil, fmt.Errorf("member %d: %w", member, err)
	}
	clearSlice(normNew)
	return raw, nil
}

// promptNewPassphrases prompts for and confirms three new passphrases on the
// controlling terminal. Returned raw slices are fresh allocations owned by the
// caller.
func promptNewPassphrases(tty termui.Prompter) (out [3][]byte, retErr error) {
	defer func() {
		if retErr != nil {
			for i := range out {
				clearSlice(out[i])
				out[i] = nil
			}
		}
	}()
	for i := 0; i < 3; i++ {
		raw, err := promptNewPassphraseFor(tty, i+1)
		if err != nil {
			return out, err
		}
		out[i] = raw
	}
	return out, nil
}

func runUnlock(args []string, stdout, stderr io.Writer, stdoutIsTTY bool, openTTY ttyOpener) int {
	fs := newFlagSet("unlock")
	artifactFlag := &multiFlag{name: "artifact"}
	allowTTY := &boolOnceFlag{name: "allow-terminal-output"}
	fs.Var(artifactFlag, "artifact", "member artifact path (exactly two)")
	fs.Var(allowTTY, "allow-terminal-output", "allow writing secret bytes to a terminal stdout")
	if code, ok := parseFlags(fs, args, stdout, stderr, "unlock"); !ok {
		return code
	}
	if fs.NArg() != 0 {
		return usageError(stderr, fmt.Sprintf("unlock: unexpected argument %q", fs.Arg(0)))
	}
	if len(artifactFlag.vals) != 2 {
		return usageError(stderr, "usage: familyvault unlock --artifact <path> --artifact <path> [--allow-terminal-output]")
	}
	var paths [2]string
	copy(paths[:], artifactFlag.vals)

	// 1. Bounded read + strict parse + structural pair validation, all before
	// any prompt. Specific errors are reported here.
	artifacts, err := readAndValidatePair(paths)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	artifactsOwned := true
	defer func() {
		if artifactsOwned {
			clearSlice(artifacts[0])
			clearSlice(artifacts[1])
		}
	}()

	// 2. TTY output refusal before any prompt.
	if stdoutIsTTY && !allowTTY.val {
		fmt.Fprintln(stderr, "error: refusing to write secret to a terminal stdout; redirect or pipe stdout, or pass --allow-terminal-output")
		return 1
	}

	tty, err := openTTY()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer tty.Close()

	ask := func(memberIndex, attempt int) ([]byte, error) {
		return tty.Prompt(fmt.Sprintf(unlockPassphrasePrompt, memberIndex, attempt))
	}
	secret, err := vault.UnlockWithPrompter(artifacts, ask)
	clearSlice(artifacts[0])
	clearSlice(artifacts[1])
	artifactsOwned = false
	if err != nil {
		if secret != nil {
			clearSlice(secret)
		}
		if errors.Is(err, vault.ErrAuthentication) {
			fmt.Fprintln(stderr, genericAuthText)
		} else {
			fmt.Fprintf(stderr, "error: %v\n", err)
		}
		return 1
	}
	secretOwned := true
	defer func() {
		if secretOwned {
			clearSlice(secret)
		}
	}()

	if err := writeAll(stdout, secret); err != nil {
		fmt.Fprintf(stderr, "error: write secret to stdout: %v\n", err)
		return 1
	}
	// Advisory is best effort after successful stdout write and must not alter
	// stdout bytes or turn success into failure.
	_, _ = fmt.Fprintln(stderr, advisoryLine)
	clearSlice(secret)
	secretOwned = false
	return 0
}

func readAndValidatePair(paths [2]string) ([2][]byte, error) {
	data, _, err := readAndValidatePairParsed(paths)
	return data, err
}

func readAndValidatePairParsed(paths [2]string) ([2][]byte, [2]vault.Artifact, error) {
	var data [2][]byte
	var parsed [2]vault.Artifact
	clearAll := func() {
		clearSlice(data[0])
		clearSlice(data[1])
	}
	for i := range paths {
		b, err := storage.ReadArtifact(paths[i])
		if err != nil {
			clearAll()
			return data, parsed, fmt.Errorf("artifact %d (%s): %w", i+1, paths[i], err)
		}
		data[i] = b
	}
	for i := range data {
		a, err := vault.ParseArtifact(data[i])
		if err != nil {
			clearAll()
			return data, parsed, fmt.Errorf("artifact %d (%s): %w", i+1, paths[i], err)
		}
		parsed[i] = a
	}
	if err := vault.ValidatePair(parsed[0], parsed[1]); err != nil {
		clearAll()
		return data, parsed, err
	}
	return data, parsed, nil
}

// readAndValidateTriple reads, strictly parses, and structurally validates
// three selftest artifacts before any prompt. Indices must be exactly 1, 2, 3
// (distinct) and vault ID, generation, payload nonce, and payload ciphertext
// must match across all three. Returned data slices are caller-owned.
func readAndValidateTriple(paths [3]string) ([3][]byte, [3]vault.Artifact, error) {
	var data [3][]byte
	var parsed [3]vault.Artifact
	clearAll := func() {
		for i := range data {
			clearSlice(data[i])
		}
	}
	for i := range paths {
		b, err := storage.ReadArtifact(paths[i])
		if err != nil {
			clearAll()
			return data, parsed, fmt.Errorf("artifact %d (%s): %w", i+1, paths[i], err)
		}
		data[i] = b
	}
	for i := range data {
		a, err := vault.ParseArtifact(data[i])
		if err != nil {
			clearAll()
			return data, parsed, fmt.Errorf("artifact %d (%s): %w", i+1, paths[i], err)
		}
		parsed[i] = a
	}
	var seen [4]bool
	for i := range parsed {
		idx := parsed[i].MemberIndex
		if idx < 1 || idx > 3 {
			clearAll()
			return data, parsed, fmt.Errorf("artifact %d (%s): %w: member_index must be 1..3", i+1, paths[i], vault.ErrStructural)
		}
		if seen[idx] {
			clearAll()
			return data, parsed, fmt.Errorf("%w: duplicate member_index %d", vault.ErrStructural, idx)
		}
		seen[idx] = true
	}
	if !seen[1] || !seen[2] || !seen[3] {
		clearAll()
		return data, parsed, fmt.Errorf("%w: selftest requires member indices exactly 1, 2, and 3", vault.ErrStructural)
	}
	for i := 1; i < 3; i++ {
		if err := vault.ValidatePair(parsed[0], parsed[i]); err != nil {
			clearAll()
			return data, parsed, err
		}
	}
	return data, parsed, nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func runRotate(args []string, stdout, stderr io.Writer, openTTY ttyOpener, ops coreOps) int {
	fs := newFlagSet("rotate")
	artifactFlag := &multiFlag{name: "artifact"}
	outFlag := &multiFlag{name: "out"}
	fs.Var(artifactFlag, "artifact", "old member artifact path (exactly two)")
	fs.Var(outFlag, "out", "new output artifact path (exactly three)")
	if code, ok := parseFlags(fs, args, stdout, stderr, "rotate"); !ok {
		return code
	}
	if fs.NArg() != 0 {
		return usageError(stderr, fmt.Sprintf("rotate: unexpected argument %q", fs.Arg(0)))
	}
	if len(artifactFlag.vals) != 2 || len(outFlag.vals) != 3 {
		return usageError(stderr, "usage: familyvault rotate --artifact <path> --artifact <path> --out <path> --out <path> --out <path>")
	}
	var oldPaths [2]string
	copy(oldPaths[:], artifactFlag.vals)
	var outputs [3]string
	copy(outputs[:], outFlag.vals)

	// 1. Validate output preconditions and the old artifact pair structurally
	// (including generation overflow) before any passphrase prompt.
	if err := storage.CheckOutputPaths(outputs); err != nil {
		if errors.Is(err, storage.ErrDuplicateOutput) {
			return usageError(stderr, err.Error())
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	oldArtifacts, oldParsed, err := readAndValidatePairParsed(oldPaths)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	oldOwned := true
	defer func() {
		if oldOwned {
			clearSlice(oldArtifacts[0])
			clearSlice(oldArtifacts[1])
		}
	}()
	if oldParsed[0].Generation == vault.MaxGeneration {
		fmt.Fprintf(stderr, "error: %v: generation cannot be incremented beyond uint64 max\n", vault.ErrStructural)
		return 1
	}
	oldGeneration := oldParsed[0].Generation

	tty, err := openTTY()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer tty.Close()

	askOld := func(memberIndex, attempt int) ([]byte, error) {
		return tty.Prompt(fmt.Sprintf(unlockPassphrasePrompt, memberIndex, attempt))
	}
	askNew := func(memberIndex int) ([]byte, error) {
		if memberIndex == 1 {
			fmt.Fprintln(stderr, rotateReminderLine)
		}
		return promptNewPassphraseFor(tty, memberIndex)
	}
	newArtifacts, err := ops.rotate(oldArtifacts, askOld, askNew)
	clearSlice(oldArtifacts[0])
	clearSlice(oldArtifacts[1])
	oldOwned = false
	newOwned := true
	defer func() {
		if newOwned {
			for i := range newArtifacts {
				clearSlice(newArtifacts[i])
			}
		}
	}()
	if err != nil {
		if errors.Is(err, vault.ErrAuthentication) {
			fmt.Fprintln(stderr, genericAuthText)
		} else {
			fmt.Fprintf(stderr, "error: %v\n", err)
		}
		return 1
	}

	if err := storage.Publish(outputs, newArtifacts); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	for i := range newArtifacts {
		clearSlice(newArtifacts[i])
	}
	newOwned = false
	// Stdout stays completely empty for rotate.
	fmt.Fprintf(stderr, rotateSuccessFmt, oldGeneration+1)
	fmt.Fprintln(stderr, advisoryLine)
	return 0
}

func runSelfTest(args []string, stdout, stderr io.Writer, openTTY ttyOpener) int {
	fs := newFlagSet("selftest")
	artifactFlag := &multiFlag{name: "artifact"}
	fs.Var(artifactFlag, "artifact", "member artifact path (exactly three)")
	if code, ok := parseFlags(fs, args, stdout, stderr, "selftest"); !ok {
		return code
	}
	if fs.NArg() != 0 {
		return usageError(stderr, fmt.Sprintf("selftest: unexpected argument %q", fs.Arg(0)))
	}
	if len(artifactFlag.vals) != 3 {
		return usageError(stderr, "usage: familyvault selftest --artifact <path> --artifact <path> --artifact <path>")
	}
	var paths [3]string
	copy(paths[:], artifactFlag.vals)

	// 1. Bounded read + strict parse + structural triple validation before any
	// prompt. Specific errors are reported here.
	artifacts, parsed, err := readAndValidateTriple(paths)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	artifactsOwned := true
	defer func() {
		if artifactsOwned {
			for i := range artifacts {
				clearSlice(artifacts[i])
			}
		}
	}()

	// 2. Prompt each member passphrase once in index order 1..3 regardless of
	// flag order, and match each passphrase to its artifact by member index.
	var byIndex [4][]byte
	for i := range parsed {
		byIndex[parsed[i].MemberIndex] = artifacts[i]
	}
	var sortedArtifacts [3][]byte
	for i := 0; i < 3; i++ {
		sortedArtifacts[i] = byIndex[i+1]
	}

	tty, err := openTTY()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer tty.Close()

	var passphrases [3][]byte
	passOwned := true
	defer func() {
		if passOwned {
			for i := range passphrases {
				clearSlice(passphrases[i])
			}
		}
	}()
	for i := 0; i < 3; i++ {
		raw, err := tty.Prompt(fmt.Sprintf(selfTestPassphrasePrompt, i+1))
		if err != nil {
			if raw != nil {
				clearSlice(raw)
			}
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		passphrases[i] = raw
	}

	result, err := vault.SelfTest(sortedArtifacts, passphrases)
	for i := range passphrases {
		clearSlice(passphrases[i])
	}
	passOwned = false
	for i := range artifacts {
		clearSlice(artifacts[i])
	}
	artifactsOwned = false
	if err != nil {
		if errors.Is(err, vault.ErrAuthentication) {
			fmt.Fprintln(stderr, genericAuthText)
		} else {
			fmt.Fprintf(stderr, "error: %v\n", err)
		}
		return 1
	}

	for _, pair := range result.Pairs {
		status := "fail"
		if pair.Pass {
			status = "pass"
		}
		fmt.Fprintf(stderr, "pair %d-%d: %s\n", pair.A, pair.B, status)
	}
	if result.AllPass {
		fmt.Fprintln(stderr, selfTestPassLine)
		return 0
	}
	fmt.Fprintln(stderr, selfTestFailLine)
	return 1
}

package releasecheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReleaseWorkflowTagTriggerGateAndPublish(t *testing.T) {
	root := repoRoot(t)
	wf := readFile(t, filepath.Join(root, ".github", "workflows", "release.yml"))
	requireContains(t, ".github/workflows/release.yml", wf,
		"name: Release",
		"push:",
		"tags:",
		"- 'release-v*'",
		"permissions:",
		"contents: read",
		"contents: write",
		"concurrency:",
		"group: release-${{ github.ref_name }}",
		"actions/checkout@v7",
		"actions/setup-go@v7",
		"go-version: '1.27.5'",
		"actions/setup-python@v7",
		"actions/upload-artifact@v7",
		"actions/download-artifact@v8",
		"GITHUB_REF_TYPE",
		"refs/tags/",
		"release-v*",
		"scripts/validate-semver.sh",
		"git check-ref-format",
		"git cat-file -t",
		"^{commit}",
		"git rev-parse",
		"git fetch --no-tags origin main",
		"origin/main",
		"git merge-base --is-ancestor",
		"go mod verify",
		"go vet ./...",
		"CGO_ENABLED=0 go test ./... -count=1 -timeout 480s",
		"scripts/check-platforms.sh --no-tests",
		"scripts/interop.sh",
		"govulncheck@v1.11.0",
		"scripts/verify-supply-chain.sh",
		"scripts/build-release.sh --reproduce",
		"scripts/generate-release-notes.sh",
		`--tag "$VERSION"`,
		"--verification-summary",
		"familyvault-linux-amd64",
		"familyvault-darwin-arm64",
		"familyvault-windows-amd64.exe",
		"LICENSE",
		"THIRD_PARTY_NOTICES.md",
		"SBOM.json",
		"build-info.json",
		"module-graph.txt",
		"SHA256SUMS",
		".sha256",
		"RELEASE_NOTES.md",
		"gh release view",
		`release create "$TAG"`,
		"--notes-file release-assets/RELEASE_NOTES.md",
		"--verify-tag",
		"--prerelease",
		`gh "${ARGS[@]}" release-assets/*`,
	)
	if strings.Contains(wf, "workflow_dispatch") {
		t.Error("release workflow must be tag-push triggered only (workflow_dispatch removed)")
	}
	if strings.Contains(wf, "\n  branches:") || strings.Contains(wf, "\n  pull_request:") {
		t.Error("release workflow must trigger on pushed release-v* tags, not branches/pull_request")
	}
	if strings.Contains(wf, "git tag") || strings.Contains(wf, "git push") {
		t.Error("release workflow must not create or push tags (tags are pushed manually)")
	}

	// Job ordering/dependency guard: tests must pass before any artifact build,
	// and only the final release job may receive contents: write.
	preflightIdx := strings.Index(wf, "\n  preflight:")
	verifyIdx := strings.Index(wf, "\n  verify:")
	buildIdx := strings.Index(wf, "\n  build:")
	releaseIdx := strings.Index(wf, "\n  release:")
	if preflightIdx < 0 || verifyIdx < 0 || buildIdx < 0 || releaseIdx < 0 {
		t.Fatalf("workflow missing expected jobs (preflight=%d verify=%d build=%d release=%d)", preflightIdx, verifyIdx, buildIdx, releaseIdx)
	}
	if !(preflightIdx < verifyIdx && verifyIdx < buildIdx && buildIdx < releaseIdx) {
		t.Errorf("workflow job order must be preflight < verify < build < release (got %d, %d, %d, %d)", preflightIdx, verifyIdx, buildIdx, releaseIdx)
	}
	if !strings.Contains(wf[verifyIdx:buildIdx], "needs: preflight") {
		t.Error("verify job must depend on preflight")
	}
	buildBlock := wf[buildIdx:releaseIdx]
	if !strings.Contains(buildBlock, "needs: [preflight, verify]") {
		t.Error("build job must directly need preflight and verify (preflight output version is used to generate release notes)")
	}
	if !strings.Contains(buildBlock, "needs.preflight.outputs.version") {
		t.Error("build job must use the normalized release version from preflight")
	}
	releaseBlock := wf[releaseIdx:]
	if !strings.Contains(releaseBlock, "needs: [preflight, verify, build]") {
		t.Error("release job must depend on preflight, verify, and build")
	}
	if !strings.Contains(releaseBlock, "needs.preflight.outputs.tag") || !strings.Contains(releaseBlock, "needs.preflight.outputs.version") {
		t.Error("release job must use the tag and normalized version from preflight")
	}
	if strings.Contains(buildBlock, "contents: write") {
		t.Error("build job must not have contents: write")
	}
	if strings.Count(wf, "contents: write") != 1 || !strings.Contains(releaseBlock, "contents: write") {
		t.Error("only the final release job may have contents: write")
	}

	// Only standard pinned actions/* actions are allowed.
	allowedUses := map[string]bool{
		"uses: actions/checkout@v7":          true,
		"uses: actions/setup-go@v7":          true,
		"uses: actions/setup-python@v7":      true,
		"uses: actions/upload-artifact@v7":   true,
		"uses: actions/download-artifact@v8": true,
	}
	for _, raw := range strings.Split(wf, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "uses:") {
			continue
		}
		if !allowedUses[line] {
			t.Errorf("release workflow uses unexpected/unpinned action: %q", line)
		}
	}
}

func TestReleaseAutomationScripts(t *testing.T) {
	root := repoRoot(t)
	val := readFile(t, filepath.Join(root, "scripts", "validate-semver.sh"))
	requireContains(t, "validate-semver.sh", val,
		"#!/usr/bin/env bash",
		"vMAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]",
		"--is-prerelease",
		"SEMVER_RE",
		"leading zero",
		"exit 1",
		"exit 2",
	)
	notes := readFile(t, filepath.Join(root, "scripts", "generate-release-notes.sh"))
	requireContains(t, "generate-release-notes.sh", notes,
		"#!/usr/bin/env bash",
		"--tag",
		"--output",
		"--previous-tag",
		"--verification-summary",
		"--root",
		"git -C \"$ROOT\" log",
		"git -C \"$ROOT\" describe",
		"git -C \"$ROOT\" rev-list --count",
		"Previous version",
		"## Changes",
		"## Verification",
		"mktemp",
		"mv \"$TMP_OUT\" \"$OUTPUT\"",
	)
}

func TestValidateSemverScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash-based script test runs on Unix runners")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skipf("bash not available: %v", err)
	}
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "validate-semver.sh")

	valid := []string{
		"v1.2.3",
		"v0.0.0",
		"v10.20.30",
		"v1.2.3-rc.1",
		"v1.2.3-alpha.1+build.5",
		"v1.2.3+build-7",
		"v1.2.3-0.3.7",
	}
	for _, tag := range valid {
		out, code := runBashScript(t, root, script, tag)
		if code != 0 {
			t.Errorf("validate-semver.sh %q exited %d, want 0: %s", tag, code, out)
			continue
		}
		if strings.TrimSpace(out) != tag {
			t.Errorf("validate-semver.sh %q output %q, want %q", tag, strings.TrimSpace(out), tag)
		}
	}

	invalid := []string{
		"",
		"1.2.3",
		"V1.2.3",
		"v1.2",
		"v1.2.3.4",
		"v01.2.3",
		"v1.02.3",
		"v1.2.03",
		"v1.2.3-",
		"v1.2.3+",
		"v1.2.3-rc..1",
		"v1.2.3-01",
		"v1.2.3-rc.01",
		"v1.2.3+build..1",
		"v1.2.3 extra",
		"v1.2.3\nv1.2.4",
	}
	for _, tag := range invalid {
		out, code := runBashScript(t, root, script, tag)
		if code != 1 {
			t.Errorf("validate-semver.sh %q exited %d, want 1 (out=%q)", tag, code, out)
		}
	}

	_, code := runBashScript(t, root, script)
	if code != 2 {
		t.Errorf("validate-semver.sh with no args exited %d, want 2", code)
	}

	prereleaseCases := []struct {
		tag  string
		want int
	}{
		{"v1.2.3-rc.1", 0},
		{"v1.2.3-alpha.1+build.5", 0},
		{"v1.2.3", 1},
		{"v1.2.3+build-7", 1},
		{"v1.2.3-01", 2},
		{"bad", 2},
	}
	for _, tc := range prereleaseCases {
		out, code := runBashScript(t, root, script, "--is-prerelease", tc.tag)
		if code != tc.want {
			t.Errorf("validate-semver.sh --is-prerelease %q exited %d, want %d (out=%q)", tc.tag, code, tc.want, out)
		}
	}
}

func TestGenerateReleaseNotesScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash/git release-notes test runs on Unix runners")
	}
	for _, bin := range []string{"bash", "git"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not available: %v", bin, err)
		}
	}
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "generate-release-notes.sh")

	dir := t.TempDir()
	runGitTest(t, dir, "init", "-q")
	runGitTest(t, dir, "config", "user.name", "Test Author")
	runGitTest(t, dir, "config", "user.email", "test@example.com")
	runGitTest(t, dir, "config", "commit.gpgsign", "false")
	writeTempFile(t, filepath.Join(dir, "file.txt"), "one\n")
	runGitTest(t, dir, "add", "file.txt")
	runGitTest(t, dir, "commit", "-q", "-m", "Initial commit")
	runGitTest(t, dir, "tag", "release-v1.0.0")
	writeTempFile(t, filepath.Join(dir, "file.txt"), "two\n")
	runGitTest(t, dir, "add", "file.txt")
	runGitTest(t, dir, "commit", "-q", "-m", "Add feature two")
	headSHA := strings.TrimSpace(runGitTest(t, dir, "rev-parse", "HEAD"))
	headShort := strings.TrimSpace(runGitTest(t, dir, "rev-parse", "--short", "HEAD"))
	// The triggering release tag already exists when release notes are generated.
	runGitTest(t, dir, "tag", "release-v1.1.0")

	notesPath := filepath.Join(dir, "out", "RELEASE_NOTES.md")
	out, code := runBashScript(t, root, script,
		"--root", dir,
		"--tag", "release-v1.1.0",
		"--output", notesPath,
		"--verification-summary", "all checks passed",
	)
	if code != 0 {
		t.Fatalf("generate-release-notes.sh release-v1.1.0 exited %d: %s", code, out)
	}
	notes := readFile(t, notesPath)
	requireContains(t, "release notes v1.1.0", notes,
		"# familyvault v1.1.0 release notes",
		"- Version: `v1.1.0`",
		"- Target commit: `"+headSHA+"` (`"+headShort+"`)",
		"- Previous version: v1.0.0",
		"- Commit range: `release-v1.0.0..HEAD` (1 commits)",
		"Add feature two (Test Author)",
		"## Changes",
		"## Verification",
		"all checks passed",
		"linux/amd64, darwin/arm64, windows/amd64",
		"Go 1.27.5, CGO_ENABLED=0, -trimpath -buildvcs=false",
	)
	if strings.Contains(notes, "Initial commit") {
		t.Error("release notes for v1.1.0 must exclude commits reachable from previous tag release-v1.0.0")
	}
	notes2 := filepath.Join(dir, "out", "RELEASE_NOTES_2.md")
	if out, code := runBashScript(t, root, script,
		"--root", dir,
		"--tag", "release-v1.1.0",
		"--output", notes2,
		"--verification-summary", "all checks passed",
	); code != 0 {
		t.Fatalf("generate-release-notes.sh second run exited %d: %s", code, out)
	}
	if notes2Content := readFile(t, notes2); notes2Content != notes {
		t.Error("generate-release-notes.sh output is not deterministic for identical inputs")
	}

	// Explicit previous tag expands the range while remaining deterministic.
	explicitPath := filepath.Join(dir, "out", "EXPLICIT.md")
	if out, code := runBashScript(t, root, script,
		"--root", dir,
		"--tag", "v1.2.0",
		"--previous-tag", "release-v1.0.0",
		"--output", explicitPath,
		"--verification-summary", "explicit range",
	); code != 0 {
		t.Fatalf("generate-release-notes.sh explicit previous tag exited %d: %s", code, out)
	}
	explicit := readFile(t, explicitPath)
	requireContains(t, "explicit release notes", explicit,
		"- Previous version: v1.0.0",
		"- Commit range: `release-v1.0.0..HEAD` (1 commits)",
		"Add feature two (Test Author)",
	)

	// Invalid tags and nonexistent previous tags fail closed.
	badPath := filepath.Join(dir, "out", "BAD.md")
	if _, code := runBashScript(t, root, script,
		"--root", dir,
		"--tag", "1.1.0",
		"--output", badPath,
	); code == 0 {
		t.Error("generate-release-notes.sh accepted invalid semver tag")
	}
	if _, code := runBashScript(t, root, script,
		"--root", dir,
		"--tag", "release-1.1.0",
		"--output", badPath,
	); code == 0 {
		t.Error("generate-release-notes.sh accepted release tag without v-prefixed semver")
	}
	if _, code := runBashScript(t, root, script,
		"--root", dir,
		"--tag", "v1.1.0",
		"--previous-tag", "release-v9.9.9",
		"--output", badPath,
	); code == 0 {
		t.Error("generate-release-notes.sh accepted nonexistent previous tag")
	}

	// First tagged release with no prior tags includes all reachable commits.
	firstDir := t.TempDir()
	runGitTest(t, firstDir, "init", "-q")
	runGitTest(t, firstDir, "config", "user.name", "Test Author")
	runGitTest(t, firstDir, "config", "user.email", "test@example.com")
	runGitTest(t, firstDir, "config", "commit.gpgsign", "false")
	writeTempFile(t, filepath.Join(firstDir, "README.md"), "hello\n")
	runGitTest(t, firstDir, "add", "README.md")
	runGitTest(t, firstDir, "commit", "-q", "-m", "First release commit")
	firstNotesPath := filepath.Join(firstDir, "FIRST_RELEASE.md")
	if out, code := runBashScript(t, root, script,
		"--root", firstDir,
		"--tag", "release-v1.0.0",
		"--output", firstNotesPath,
		"--verification-summary", "first release checks passed",
	); code != 0 {
		t.Fatalf("generate-release-notes.sh initial release exited %d: %s", code, out)
	}
	firstNotes := readFile(t, firstNotesPath)
	requireContains(t, "initial release notes", firstNotes,
		"# familyvault v1.0.0 release notes",
		"- Version: `v1.0.0`",
		"- Previous version: none (initial tagged release; all commits reachable from HEAD)",
		"- Commit range: `HEAD` (1 commits)",
		"First release commit (Test Author)",
		"first release checks passed",
	)
}

func runBashScript(t *testing.T, dir, script string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return string(out), ee.ExitCode()
	}
	t.Fatalf("run bash %s: %v", script, err)
	return "", -1
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test Author",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test Author",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z",
		"GIT_COMMITTER_DATE=2026-01-01T00:00:00Z",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func writeTempFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

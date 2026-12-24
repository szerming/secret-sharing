package storage

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"familyvault/vault"
)

func threePaths(dir string) [3]string {
	return [3]string{
		filepath.Join(dir, "member1.json"),
		filepath.Join(dir, "member2.json"),
		filepath.Join(dir, "member3.json"),
	}
}

var testArtifacts = [3][]byte{
	[]byte("artifact-one"),
	[]byte("artifact-two-longer"),
	[]byte("artifact-three\x00binary"),
}

func assertNoTemps(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if len(e.Name()) >= 12 && e.Name()[0] == '.' && e.Name()[1:12] == "familyvault" {
			t.Fatalf("leftover temp file %s", e.Name())
		}
	}
}

func TestCheckOutputPathsValidAndInvalid(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	if err := CheckOutputPaths(paths); err != nil {
		t.Fatalf("valid paths rejected: %v", err)
	}

	// Duplicate cleaned path and aliases.
	dup := [3]string{paths[0], filepath.Join(dir, ".", "member1.json"), paths[1]}
	if err := CheckOutputPaths(dup); !errors.Is(err, ErrDuplicateOutput) {
		t.Fatalf("duplicate cleaned path: got %v", err)
	}
	sameAbs := [3]string{paths[0], paths[0], paths[1]}
	if err := CheckOutputPaths(sameAbs); !errors.Is(err, ErrDuplicateOutput) {
		t.Fatalf("duplicate abs path: got %v", err)
	}
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "linkdir")
	createSymlinkOrSkip(t, realDir, linkDir)
	alias := [3]string{filepath.Join(realDir, "a"), filepath.Join(linkDir, "a"), filepath.Join(dir, "b")}
	if err := CheckOutputPaths(alias); !errors.Is(err, ErrDuplicateOutput) {
		t.Fatalf("symlinked parent alias: got %v", err)
	}

	existing := filepath.Join(dir, "existing")
	writeTestFile(t, existing, []byte("old"))
	if err := CheckOutputPaths([3]string{existing, paths[1], paths[2]}); err == nil {
		t.Fatal("existing file accepted")
	}
	existingDir := filepath.Join(dir, "existingdir")
	if err := os.Mkdir(existingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckOutputPaths([3]string{existingDir, paths[1], paths[2]}); err == nil {
		t.Fatal("existing dir accepted")
	}
	dangling := filepath.Join(dir, "dangling")
	createSymlinkOrSkip(t, filepath.Join(dir, "no-target"), dangling)
	if err := CheckOutputPaths([3]string{dangling, paths[1], paths[2]}); err == nil {
		t.Fatal("dangling symlink accepted")
	}
	if err := CheckOutputPaths([3]string{filepath.Join(dir, "missing", "a"), paths[1], paths[2]}); err == nil {
		t.Fatal("missing parent accepted")
	}
	notDir := filepath.Join(dir, "file-as-parent")
	writeTestFile(t, notDir, []byte("x"))
	if err := CheckOutputPaths([3]string{filepath.Join(notDir, "a"), paths[1], paths[2]}); err == nil {
		t.Fatal("non-directory parent accepted")
	}
	if err := CheckOutputPaths([3]string{paths[0] + "/", paths[1], paths[2]}); err == nil {
		t.Fatal("trailing separator accepted")
	}
	if err := CheckOutputPaths([3]string{"", paths[1], paths[2]}); err == nil {
		t.Fatal("empty path accepted")
	}
}

func TestPublishSuccessModeBytesNoTemps(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	if err := Publish(paths, testArtifacts); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	assertNoTemps(t, dir)
	for i, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat output %d: %v", i, err)
		}
		assertOwnerOnlyMode(t, info)
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, testArtifacts[i]) {
			t.Fatalf("output %d bytes mismatch", i)
		}
	}
}

func TestPublishRefusesExistingAndPreservesOld(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	oldBytes := []byte("pre-existing-artifact-bytes")
	writeTestFile(t, paths[1], oldBytes)
	oldInfo, err := os.Stat(paths[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := Publish(paths, testArtifacts); err == nil {
		t.Fatal("Publish overwrote/prechecked existing path")
	}
	afterInfo, err := os.Stat(paths[1])
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(oldInfo, afterInfo) {
		t.Fatal("pre-existing file inode changed")
	}
	got, err := os.ReadFile(paths[1])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, oldBytes) {
		t.Fatalf("pre-existing file bytes changed: %q", got)
	}
	for _, idx := range []int{0, 2} {
		if _, err := os.Lstat(paths[idx]); !os.IsNotExist(err) {
			t.Fatalf("unexpected output %d created: %v", idx, err)
		}
	}
	assertNoTemps(t, dir)
}

func TestPublishReadOnlyDirFails(t *testing.T) {
	dir := t.TempDir()
	requireReadOnlyDirMode(t, dir)
	paths := threePaths(dir)
	if err := Publish(paths, testArtifacts); err == nil {
		t.Fatal("Publish succeeded in read-only directory")
	}
	for _, p := range paths {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("output created in read-only dir: %s", p)
		}
	}
}

func TestPublishShortWriteAndDiskFull(t *testing.T) {
	for name, hook := range map[string]func(*os.File, []byte) (int, error){
		"short": func(f *os.File, p []byte) (int, error) {
			return len(p) / 2, nil
		},
		"enospc": func(f *os.File, p []byte) (int, error) {
			return 0, errors.New("no space left on device")
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			paths := threePaths(dir)
			err := publishWith(paths, testArtifacts, &publishHooks{write: hook})
			if err == nil {
				t.Fatal("Publish succeeded despite write failure")
			}
			for _, p := range paths {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("final file created on write failure: %s", p)
				}
			}
			assertNoTemps(t, dir)
		})
	}
}

func TestPublishSyncAndCloseFailures(t *testing.T) {
	for name, hooks := range map[string]*publishHooks{
		"sync": {sync: func(*os.File) error { return errors.New("sync failed") }},
		"close": {close: func(f *os.File) error {
			// Release the real handle before reporting the injected error;
			// unlike Unix, Windows cannot unlink an open file.
			_ = f.Close()
			return errors.New("close failed")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			paths := threePaths(dir)
			if err := publishWith(paths, testArtifacts, hooks); err == nil {
				t.Fatal("Publish succeeded")
			}
			assertNoTemps(t, dir)
			for _, p := range paths {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("final file created: %s", p)
				}
			}
		})
	}
}

func TestPublishLinkFailureRollsBackOwnLinks(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	calls := 0
	hooks := &publishHooks{
		link: func(oldname, newname string) error {
			calls++
			if calls == 3 {
				return errors.New("simulated link failure")
			}
			return os.Link(oldname, newname)
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err == nil {
		t.Fatal("Publish succeeded despite link failure")
	}
	if calls != 3 {
		t.Fatalf("link calls = %d, want 3", calls)
	}
	for _, p := range paths {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("final link not rolled back: %s", p)
		}
	}
	assertNoTemps(t, dir)
}

func TestPublishDestinationRaceLeavesExistingUntouched(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	calls := 0
	raceBytes := []byte("appeared-after-precheck")
	hooks := &publishHooks{
		link: func(oldname, newname string) error {
			calls++
			if calls == 3 {
				writeTestFile(t, paths[2], raceBytes)
			}
			return os.Link(oldname, newname)
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err == nil {
		t.Fatal("Publish succeeded despite destination race")
	}
	for _, idx := range []int{0, 1} {
		if _, err := os.Lstat(paths[idx]); !os.IsNotExist(err) {
			t.Fatalf("own link %d not rolled back: %v", idx, err)
		}
	}
	got, err := os.ReadFile(paths[2])
	if err != nil || !bytes.Equal(got, raceBytes) {
		t.Fatalf("race destination changed: %q err=%v", got, err)
	}
	assertNoTemps(t, dir)
}

func TestPublishIdentityCheckedRollbackReplacement(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	replacementBytes := []byte("replacement-must-survive")
	var replacementInfo os.FileInfo
	calls := 0
	hooks := &publishHooks{
		link: func(oldname, newname string) error {
			calls++
			if calls == 3 {
				// Replace the first successfully published link before link 3
				// fails, simulating a concurrent replacement race.
				if err := os.Remove(paths[0]); err != nil {
					t.Fatal(err)
				}
				writeTestFile(t, paths[0], replacementBytes)
				info, err := os.Stat(paths[0])
				if err != nil {
					t.Fatal(err)
				}
				replacementInfo = info
				return errors.New("simulated third link failure")
			}
			return os.Link(oldname, newname)
		},
	}
	err := publishWith(paths, testArtifacts, hooks)
	if err == nil {
		t.Fatal("Publish succeeded")
	}
	if replacementInfo == nil {
		t.Fatal("replacement was not created")
	}
	after, statErr := os.Stat(paths[0])
	if statErr != nil {
		t.Fatalf("replacement disappeared: %v", statErr)
	}
	if !os.SameFile(replacementInfo, after) {
		t.Fatal("replacement inode changed")
	}
	got, readErr := os.ReadFile(paths[0])
	if readErr != nil || !bytes.Equal(got, replacementBytes) {
		t.Fatalf("replacement changed: %q err=%v", got, readErr)
	}
	// The second own link still matches and must be rolled back.
	if _, err := os.Lstat(paths[1]); !os.IsNotExist(err) {
		t.Fatalf("own link was not rolled back: %v", err)
	}
	if _, err := os.Lstat(paths[2]); !os.IsNotExist(err) {
		t.Fatalf("failed link appeared: %v", err)
	}
	assertNoTemps(t, dir)
}

func TestPublishBytesChangedSameInodeLeftUntouched(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	changedBytes := []byte("in-place-modified")
	calls := 0
	hooks := &publishHooks{
		link: func(oldname, newname string) error {
			calls++
			if calls == 3 {
				// Same inode as temp but content changed in place.
				if err := os.WriteFile(paths[0], changedBytes, 0o600); err != nil {
					t.Fatal(err)
				}
				return errors.New("simulated third link failure")
			}
			return os.Link(oldname, newname)
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err == nil {
		t.Fatal("Publish succeeded")
	}
	got, err := os.ReadFile(paths[0])
	if err != nil || !bytes.Equal(got, changedBytes) {
		t.Fatalf("modified same-inode destination changed by rollback: %q err=%v", got, err)
	}
	if _, err := os.Lstat(paths[1]); !os.IsNotExist(err) {
		t.Fatalf("unmodified own link not rolled back: %v", err)
	}
	assertNoTemps(t, dir)
}

func TestPublishPostLinkReplacementFailsClosed(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	replacement := []byte("late-replacement")
	hooks := &publishHooks{
		afterLink: func(index int, tempPath, finalPath string) {
			if index == 0 {
				if err := os.Remove(finalPath); err != nil {
					t.Fatal(err)
				}
				writeTestFile(t, finalPath, replacement)
			}
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err == nil {
		t.Fatal("Publish reported success after destination replacement")
	}
	got, err := os.ReadFile(paths[0])
	if err != nil || !bytes.Equal(got, replacement) {
		t.Fatalf("replacement touched: %q err=%v", got, err)
	}
	if _, err := os.Lstat(paths[1]); !os.IsNotExist(err) {
		t.Fatalf("link 1 not rolled back: %v", err)
	}
	if _, err := os.Lstat(paths[2]); !os.IsNotExist(err) {
		t.Fatalf("link 2 not rolled back: %v", err)
	}
	assertNoTemps(t, dir)
}

func TestPublishConcurrentSingleWinner(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	a := [3][]byte{[]byte("A1"), []byte("A2"), []byte("A3")}
	b := [3][]byte{[]byte("B1"), []byte("B2"), []byte("B3")}
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, arts := range [][3][]byte{a, b} {
		wg.Add(1)
		go func(i int, arts [3][]byte) {
			defer wg.Done()
			<-start
			errs[i] = Publish(paths, arts)
		}(i, arts)
	}
	close(start)
	wg.Wait()
	successes := 0
	for _, err := range errs {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful publishers = %d, want 1 (errs=%v)", successes, errs)
	}
	contents := make([][]byte, 3)
	for i, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read output %d: %v", i, err)
		}
		contents[i] = data
	}
	isA := bytes.Equal(contents[0], a[0]) && bytes.Equal(contents[1], a[1]) && bytes.Equal(contents[2], a[2])
	isB := bytes.Equal(contents[0], b[0]) && bytes.Equal(contents[1], b[1]) && bytes.Equal(contents[2], b[2])
	if !isA && !isB {
		t.Fatalf("mixed output set: %q %q %q", contents[0], contents[1], contents[2])
	}
	assertNoTemps(t, dir)
}

func TestPublishNoMutationOfCallerArtifacts(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	orig := [3][]byte{append([]byte(nil), testArtifacts[0]...), append([]byte(nil), testArtifacts[1]...), append([]byte(nil), testArtifacts[2]...)}
	if err := Publish(paths, testArtifacts); err != nil {
		t.Fatal(err)
	}
	for i := range testArtifacts {
		if !bytes.Equal(testArtifacts[i], orig[i]) {
			t.Fatalf("caller artifact %d mutated", i)
		}
	}
	// Fail path must not mutate caller artifacts either.
	dir2 := t.TempDir()
	paths2 := threePaths(dir2)
	_ = publishWith(paths2, testArtifacts, &publishHooks{write: func(*os.File, []byte) (int, error) { return 0, io.ErrShortWrite }})
	for i := range testArtifacts {
		if !bytes.Equal(testArtifacts[i], orig[i]) {
			t.Fatalf("caller artifact %d mutated on failure", i)
		}
	}
}

func TestPublishTempExclusiveMode(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	var modes []os.FileInfo
	hooks := &publishHooks{
		afterLink: func(index int, tempPath, finalPath string) {
			info, err := os.Stat(tempPath)
			if err != nil {
				t.Fatal(err)
			}
			modes = append(modes, info)
			got, err := os.ReadFile(tempPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, testArtifacts[index]) {
				t.Fatalf("temp %d content mismatch", index)
			}
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err != nil {
		t.Fatal(err)
	}
	for i, info := range modes {
		t.Run(fmt.Sprintf("temp-%d", i), func(t *testing.T) {
			assertOwnerOnlyMode(t, info)
		})
	}
}

func TestPublishFinalIsHardlinkToTemp(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	var links int
	hooks := &publishHooks{
		afterLink: func(index int, tempPath, finalPath string) {
			tempInfo, err := os.Stat(tempPath)
			if err != nil {
				t.Fatal(err)
			}
			finalInfo, err := os.Stat(finalPath)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(tempInfo, finalInfo) {
				t.Fatalf("final %d is not the same file identity as its temp (hardlink publication)", index+1)
			}
			links++
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err != nil {
		t.Fatal(err)
	}
	if links != 3 {
		t.Fatalf("afterLink calls = %d, want 3", links)
	}
	for i, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		assertOwnerOnlyMode(t, info)
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, testArtifacts[i]) {
			t.Fatalf("final %d bytes mismatch: %v", i+1, err)
		}
	}
	assertNoTemps(t, dir)
}

func TestPublishRefusesSymlinkOutputs(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, dir, path string) []byte{
		"symlink to file": func(t *testing.T, dir, path string) []byte {
			target := filepath.Join(dir, "target")
			want := []byte("target-must-survive")
			writeTestFile(t, target, want)
			createSymlinkOrSkip(t, target, path)
			return want
		},
		"symlink to dir": func(t *testing.T, dir, path string) []byte {
			target := filepath.Join(dir, "targetdir")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			createSymlinkOrSkip(t, target, path)
			return nil
		},
		"dangling symlink": func(t *testing.T, dir, path string) []byte {
			createSymlinkOrSkip(t, filepath.Join(dir, "no-target"), path)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			paths := threePaths(dir)
			wantTarget := setup(t, dir, paths[1])
			if err := Publish(paths, testArtifacts); err == nil {
				t.Fatal("Publish accepted symlink output")
			}
			for _, idx := range []int{0, 2} {
				if _, err := os.Lstat(paths[idx]); !os.IsNotExist(err) {
					t.Fatalf("unexpected output %d created: %v", idx, err)
				}
			}
			if wantTarget != nil {
				got, err := os.ReadFile(filepath.Join(dir, "target"))
				if err != nil || !bytes.Equal(got, wantTarget) {
					t.Fatalf("symlink target changed: %q err=%v", got, err)
				}
			}
			if _, err := os.Lstat(paths[1]); err != nil {
				t.Fatalf("pre-existing symlink was removed: %v", err)
			}
			assertNoTemps(t, dir)
		})
	}
}

func TestPublishSymlinkedParentAliasRefused(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link")
	createSymlinkOrSkip(t, realDir, linkDir)
	paths := [3]string{
		filepath.Join(realDir, "same.json"),
		filepath.Join(linkDir, "same.json"),
		filepath.Join(dir, "other.json"),
	}
	if err := Publish(paths, testArtifacts); !errors.Is(err, ErrDuplicateOutput) {
		t.Fatalf("symlinked parent alias: got %v", err)
	}
	assertNoTemps(t, dir)
}

func TestPublishHardlinkUnsupportedFailsClosed(t *testing.T) {
	dir := t.TempDir()
	paths := threePaths(dir)
	err := publishWith(paths, testArtifacts, &publishHooks{
		link: func(oldname, newname string) error { return errors.New("operation not supported") },
	})
	if err == nil {
		t.Fatal("Publish succeeded without hardlink support")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("hard link")) && !bytes.Contains([]byte(err.Error()), []byte("hard-link")) {
		t.Fatalf("error does not explain hardlink requirement: %v", err)
	}
	for _, p := range paths {
		if _, statErr := os.Lstat(p); !os.IsNotExist(statErr) {
			t.Fatalf("final path exists after hardlink failure: %s", p)
		}
	}
	assertNoTemps(t, dir)
}

type failingRand struct {
	data []byte
	err  error
}

func (r *failingRand) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	return 0, io.ErrUnexpectedEOF
}

func TestPublishTempNameRNGFailureFailsClosed(t *testing.T) {
	for name, r := range map[string]io.Reader{
		"error":    &failingRand{err: errors.New("rng failed")},
		"short":    &failingRand{data: make([]byte, 15)},
		"mid-read": &failingRand{data: make([]byte, 8), err: errors.New("rng mid failure")},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			paths := threePaths(dir)
			if err := publishWith(paths, testArtifacts, &publishHooks{rand: r}); err == nil {
				t.Fatal("Publish succeeded despite temp RNG failure")
			}
			for _, p := range paths {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("final path created on RNG failure: %s", p)
				}
			}
			assertNoTemps(t, dir)
		})
	}
}

func loadFrozenArtifacts(t testing.TB) [3][]byte {
	t.Helper()
	var out [3][]byte
	for i := range out {
		path := filepath.Join("..", "..", "testdata", "frozen-v1", fmt.Sprintf("artifact%d.json", i+1))
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read frozen artifact %d: %v", i+1, err)
		}
		out[i] = b
	}
	return out
}

// TestPublishKillPointHelper is a subprocess helper that performs part of a
// publish and terminates itself with SIGKILL at a configured point.
func TestPublishKillPointHelper(t *testing.T) {
	if os.Getenv("FAMILYVAULT_KILL_HELPER") != "1" {
		t.Skip("subprocess helper only")
	}
	dir := os.Getenv("FAMILYVAULT_KILL_DIR")
	mode := os.Getenv("FAMILYVAULT_KILL_MODE")
	paths := threePaths(dir)
	artifacts := loadFrozenArtifacts(t)
	hooks := &publishHooks{
		link: func(oldname, newname string) error {
			if mode == "before-link-0" {
				crashTestProcess()
			}
			return os.Link(oldname, newname)
		},
		afterLink: func(index int, tempPath, finalPath string) {
			if mode == fmt.Sprintf("after-link-%d", index) {
				crashTestProcess()
			}
		},
	}
	_ = publishWith(paths, artifacts, hooks)
	t.Fatalf("kill helper did not terminate in mode %q", mode)
}

func TestPublishKillPointsLeaveConsistentState(t *testing.T) {
	frozen := loadFrozenArtifacts(t)
	vecSecret := []byte{0x00, 0x01, 0x02, 0x41, 0x42, 0x00, 0x0a, 0xff}
	passes := [2][]byte{
		[]byte("correct horse battery staple one"),
		[]byte("correct horse battery staple two"),
	}
	modes := []struct {
		mode       string
		wantFinals int
	}{
		{"before-link-0", 0},
		{"after-link-0", 1},
		{"after-link-1", 2},
		{"after-link-2", 3},
	}
	for _, tc := range modes {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			paths := threePaths(dir)
			oldPaths := [3]string{
				filepath.Join(dir, "old1.json"),
				filepath.Join(dir, "old2.json"),
				filepath.Join(dir, "old3.json"),
			}
			var oldInfos [3]os.FileInfo
			oldBytes := [3][]byte{[]byte("old-one"), []byte("old-two"), []byte("old-three")}
			for i := range oldPaths {
				writeTestFile(t, oldPaths[i], oldBytes[i])
				info, err := os.Stat(oldPaths[i])
				if err != nil {
					t.Fatal(err)
				}
				oldInfos[i] = info
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestPublishKillPointHelper$")
			cmd.Env = append(os.Environ(),
				"FAMILYVAULT_KILL_HELPER=1",
				"FAMILYVAULT_KILL_DIR="+dir,
				"FAMILYVAULT_KILL_MODE="+tc.mode,
			)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("helper exited successfully: %s", out)
			}
			assertCrashTerminated(t, cmd, err)
			finalCount := 0
			for i, p := range paths {
				info, statErr := os.Lstat(p)
				if os.IsNotExist(statErr) {
					continue
				}
				if statErr != nil {
					t.Fatalf("stat final %d: %v", i+1, statErr)
				}
				finalCount++
				assertOwnerOnlyMode(t, info)
				got, readErr := os.ReadFile(p)
				if readErr != nil || !bytes.Equal(got, frozen[i]) {
					t.Fatalf("final %d bytes mismatch: %v", i+1, readErr)
				}
			}
			if finalCount != tc.wantFinals {
				t.Fatalf("final files = %d, want %d", finalCount, tc.wantFinals)
			}
			// Old set remains byte-for-byte and inode-for-inode intact.
			for i := range oldPaths {
				info, statErr := os.Stat(oldPaths[i])
				if statErr != nil || !os.SameFile(oldInfos[i], info) {
					t.Fatalf("old artifact %d identity changed: %v", i+1, statErr)
				}
				got, readErr := os.ReadFile(oldPaths[i])
				if readErr != nil || !bytes.Equal(got, oldBytes[i]) {
					t.Fatalf("old artifact %d bytes changed", i+1)
				}
			}
			// Crash leaves temp files behind; they are 0600 and removable.
			leftovers := 0
			entries, readErr := os.ReadDir(dir)
			if readErr != nil {
				t.Fatal(readErr)
			}
			for _, e := range entries {
				if len(e.Name()) >= 12 && e.Name()[0] == '.' && e.Name()[1:12] == "familyvault" {
					leftovers++
					info, err := e.Info()
					if err != nil {
						t.Fatal(err)
					}
					assertOwnerOnlyMode(t, info)
				}
			}
			if leftovers != 3 {
				t.Fatalf("leftover temps = %d, want 3", leftovers)
			}
			// Two completed new files are a valid threshold pair and unlock the
			// secret even though the third file is absent (threshold design).
			if tc.wantFinals == 2 {
				a1, err := os.ReadFile(paths[0])
				if err != nil {
					t.Fatal(err)
				}
				a2, err := os.ReadFile(paths[1])
				if err != nil {
					t.Fatal(err)
				}
				secret, err := vault.Unlock([2][]byte{a1, a2}, passes)
				if err != nil {
					t.Fatalf("partial two-file publish set failed unlock: %v", err)
				}
				if !bytes.Equal(secret, vecSecret) {
					t.Fatalf("partial set secret mismatch: %x", secret)
				}
				clearBytes(secret)
			}
		})
	}
}

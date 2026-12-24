package storage

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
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
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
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
	if err := os.Symlink(filepath.Join(dir, "no-target"), dangling); err != nil {
		t.Fatal(err)
	}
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
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("output %d mode = %o, want 600", i, info.Mode().Perm())
		}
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
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory mode")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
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
			return 0, syscall.ENOSPC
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
		"sync":  {sync: func(*os.File) error { return errors.New("sync failed") }},
		"close": {close: func(*os.File) error { return errors.New("close failed") }},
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
	var modes []os.FileMode
	hooks := &publishHooks{
		afterLink: func(index int, tempPath, finalPath string) {
			info, err := os.Stat(tempPath)
			if err != nil {
				t.Fatal(err)
			}
			modes = append(modes, info.Mode().Perm())
		},
	}
	if err := publishWith(paths, testArtifacts, hooks); err != nil {
		t.Fatal(err)
	}
	for i, m := range modes {
		if m != 0o600 {
			t.Fatalf("temp %d mode = %o, want 600", i, m)
		}
	}
}

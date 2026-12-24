package storage

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrDuplicateOutput marks output paths that are duplicates or detected
// directory-identity aliases. The CLI classifies this as a usage error (exit 2)
// before any passphrase prompt.
var ErrDuplicateOutput = errors.New("duplicate output path")

type outputInfo struct {
	raw            string
	abs            string
	base           string
	parent         string
	resolvedParent string
	parentInfo     os.FileInfo
}

func hasTrailingSeparator(p string) bool {
	return strings.HasSuffix(p, string(os.PathSeparator)) ||
		(runtime.GOOS == "windows" && strings.HasSuffix(p, "/"))
}

func baseNamesEqual(a, b string) bool {
	if a == b {
		return true
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return false
}

// validateOutputPaths enforces the three-output preconditions and returns the
// cleaned absolute paths. Duplicate/alias errors wrap ErrDuplicateOutput.
// Existing files, symlinks, directories, missing parents, non-directory
// parents, empty paths, and trailing separators are rejected.
func validateOutputPaths(paths [3]string) ([3]string, error) {
	var infos [3]outputInfo
	var abs [3]string

	for i := 0; i < 3; i++ {
		p := paths[i]
		if p == "" {
			return abs, fmt.Errorf("output path %d is empty", i+1)
		}
		if hasTrailingSeparator(p) {
			return abs, fmt.Errorf("output path must not end with a path separator: %s", p)
		}
		a, err := filepath.Abs(p)
		if err != nil {
			return abs, fmt.Errorf("resolve output path %s: %w", p, err)
		}
		a = filepath.Clean(a)
		infos[i] = outputInfo{raw: p, abs: a, base: filepath.Base(a)}
		abs[i] = a
	}

	// Reject duplicate cleaned absolute paths before any parent/existence work.
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			if infos[i].abs == infos[j].abs {
				return abs, fmt.Errorf("%w: %s and %s are the same path", ErrDuplicateOutput, paths[i], paths[j])
			}
		}
	}

	for i := 0; i < 3; i++ {
		parent := filepath.Dir(infos[i].abs)
		infos[i].parent = parent
		pinfo, err := os.Stat(parent)
		if err != nil {
			if os.IsNotExist(err) {
				return abs, fmt.Errorf("output parent directory does not exist for %s: %s", paths[i], parent)
			}
			return abs, fmt.Errorf("stat output parent directory for %s: %w", paths[i], err)
		}
		if !pinfo.IsDir() {
			return abs, fmt.Errorf("output parent is not a directory for %s: %s", paths[i], parent)
		}
		resolved, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return abs, fmt.Errorf("resolve output parent directory for %s: %w", paths[i], err)
		}
		infos[i].parentInfo = pinfo
		infos[i].resolvedParent = filepath.Clean(resolved)
	}

	// Reject directory-identity aliases (for example via a symlinked parent)
	// whose final path would name the same directory entry.
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			sameParent := infos[i].resolvedParent == infos[j].resolvedParent
			if !sameParent && infos[i].parentInfo != nil && infos[j].parentInfo != nil {
				sameParent = os.SameFile(infos[i].parentInfo, infos[j].parentInfo)
			}
			if sameParent && baseNamesEqual(infos[i].base, infos[j].base) {
				return abs, fmt.Errorf("%w: %s and %s refer to the same output path", ErrDuplicateOutput, paths[i], paths[j])
			}
		}
	}

	// Output paths must not already exist in any form, including a symlink (to
	// a file, directory, or dangling target) or a directory.
	for i := 0; i < 3; i++ {
		_, err := os.Lstat(infos[i].abs)
		if err == nil {
			return abs, fmt.Errorf("output path already exists: %s", paths[i])
		}
		if !os.IsNotExist(err) {
			return abs, fmt.Errorf("check output path %s: %w", paths[i], err)
		}
	}
	return abs, nil
}

// CheckOutputPaths validates the three create/rotate output paths before any
// passphrase prompt. It never creates files or directories.
func CheckOutputPaths(paths [3]string) error {
	_, err := validateOutputPaths(paths)
	return err
}

// publishHooks are unexported test seams for fault injection. A nil hook uses
// the production operation; there is no package-level mutable state.
type publishHooks struct {
	write     func(*os.File, []byte) (int, error)
	sync      func(*os.File) error
	close     func(*os.File) error
	link      func(oldname, newname string) error
	afterLink func(index int, tempPath, finalPath string)
	rand      io.Reader
}

func (h *publishHooks) withDefaults() *publishHooks {
	out := &publishHooks{}
	if h != nil {
		*out = *h
	}
	if out.write == nil {
		out.write = func(f *os.File, p []byte) (int, error) { return f.Write(p) }
	}
	if out.sync == nil {
		out.sync = func(f *os.File) error { return f.Sync() }
	}
	if out.close == nil {
		out.close = func(f *os.File) error { return f.Close() }
	}
	if out.link == nil {
		out.link = os.Link
	}
	if out.rand == nil {
		out.rand = rand.Reader
	}
	return out
}

type tempRecord struct {
	path    string
	info    os.FileInfo
	removed bool
}

func randomTempName(dir string, r io.Reader) (string, error) {
	var rnd [16]byte
	if _, err := io.ReadFull(r, rnd[:]); err != nil {
		return "", fmt.Errorf("generate temporary file name: %w", err)
	}
	const hexDigits = "0123456789abcdef"
	var b strings.Builder
	b.Grow(len(dir) + 1 + len(".familyvault-") + 32 + len(".tmp"))
	b.WriteString(dir)
	if !strings.HasSuffix(dir, string(os.PathSeparator)) {
		b.WriteString(string(os.PathSeparator))
	}
	b.WriteString(".familyvault-")
	for _, v := range rnd {
		b.WriteByte(hexDigits[v>>4])
		b.WriteByte(hexDigits[v&0x0f])
	}
	b.WriteString(".tmp")
	return b.String(), nil
}

func createTemp(dir string, r io.Reader) (*os.File, string, error) {
	for attempt := 0; attempt < 32; attempt++ {
		name, err := randomTempName(dir, r)
		if err != nil {
			return nil, "", err
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, name, nil
		}
		if !os.IsExist(err) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("could not create exclusive temporary file in %s", dir)
}

// Publish writes three artifacts to three explicit, previously nonexistent
// paths using same-directory exclusive 0600 temp files and atomic no-clobber
// hard links. It never renames over or truncates an existing path. On ordinary
// errors, only final links created in this invocation whose destination
// identity and bytes still match the invocation's temp inode are removed; all
// temp files are removed. Pre-existing and replaced files are left untouched.
func Publish(paths [3]string, artifacts [3][]byte) error {
	return publishWith(paths, artifacts, nil)
}

func publishWith(paths [3]string, artifacts [3][]byte, hooks *publishHooks) (retErr error) {
	abs, err := validateOutputPaths(paths)
	if err != nil {
		return err
	}
	h := hooks.withDefaults()

	var temps [3]tempRecord
	cleanupTemps := func() {
		for i := range temps {
			if temps[i].path != "" && !temps[i].removed {
				_ = os.Remove(temps[i].path)
				temps[i].removed = true
			}
		}
	}
	defer func() {
		if retErr != nil {
			cleanupTemps()
		}
	}()

	// Temp phase: create, write fully, chmod 0600, fsync, close. No final path
	// is created until all three temp files are complete.
	for i := 0; i < 3; i++ {
		dir := filepath.Dir(abs[i])
		f, tempPath, err := createTemp(dir, h.rand)
		if err != nil {
			return fmt.Errorf("create temporary file for %s: %w", paths[i], err)
		}
		temps[i].path = tempPath

		failTemp := func(cause error) error {
			_ = h.close(f)
			temps[i].removed = true
			_ = os.Remove(tempPath)
			return cause
		}

		n, werr := h.write(f, artifacts[i])
		if werr != nil || n != len(artifacts[i]) {
			if werr == nil {
				werr = io.ErrShortWrite
			}
			return failTemp(fmt.Errorf("write temporary file for %s: %w", paths[i], werr))
		}
		if err := f.Chmod(0o600); err != nil {
			return failTemp(fmt.Errorf("set temporary file mode for %s: %w", paths[i], err))
		}
		if err := h.sync(f); err != nil {
			return failTemp(fmt.Errorf("sync temporary file for %s: %w", paths[i], err))
		}
		info, err := f.Stat()
		if err != nil {
			return failTemp(fmt.Errorf("stat temporary file for %s: %w", paths[i], err))
		}
		if err := h.close(f); err != nil {
			temps[i].removed = true
			_ = os.Remove(tempPath)
			return fmt.Errorf("close temporary file for %s: %w", paths[i], err)
		}
		temps[i].info = info
	}

	// Link phase: sequential no-clobber hard links. Stop on the first failure.
	var created []int
	for i := 0; i < 3; i++ {
		if err := h.link(temps[i].path, abs[i]); err != nil {
			rollbackErr := rollbackPublished(created, abs, temps, artifacts)
			return joinPublishError(fmt.Errorf("publish artifact %d to %s (hard link failed; local hard-link-capable filesystem required): %w", i+1, paths[i], err), rollbackErr)
		}
		created = append(created, i)
		if h.afterLink != nil {
			h.afterLink(i, temps[i].path, abs[i])
		}
	}

	// Verify all final paths still name this invocation's temp inodes before
	// removing the temp names. If a destination was replaced, fail closed and
	// roll back only links whose identity still matches.
	for i := 0; i < 3; i++ {
		destInfo, err := os.Lstat(abs[i])
		if err != nil || !os.SameFile(destInfo, temps[i].info) {
			rollbackErr := rollbackPublished(created, abs, temps, artifacts)
			if err != nil {
				err = fmt.Errorf("verify published artifact %d at %s: %w", i+1, paths[i], err)
			} else {
				err = fmt.Errorf("published artifact %d at %s changed before completion", i+1, paths[i])
			}
			return joinPublishError(err, rollbackErr)
		}
	}

	for i := range temps {
		if err := os.Remove(temps[i].path); err != nil {
			// The link is already published; leave it intact but report the
			// leftover temp cleanup failure.
			return fmt.Errorf("remove temporary file for %s: %w", paths[i], err)
		}
		temps[i].removed = true
	}
	syncParentDirs(abs)
	return nil
}

func joinPublishError(primary, rollback error) error {
	if rollback == nil {
		return primary
	}
	return errors.Join(primary, fmt.Errorf("rollback conflict: %w", rollback))
}

// rollbackPublished removes only final links created in this invocation whose
// destination still has the temp inode and unchanged artifact bytes. It never
// unlinks a replaced file or directory.
func rollbackPublished(created []int, abs [3]string, temps [3]tempRecord, artifacts [3][]byte) error {
	var errs []error
	for _, idx := range created {
		destInfo, err := os.Lstat(abs[idx])
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			errs = append(errs, fmt.Errorf("rollback check %s: %w", abs[idx], err))
			continue
		}
		if temps[idx].info == nil || !os.SameFile(destInfo, temps[idx].info) {
			errs = append(errs, fmt.Errorf("rollback left %s untouched: destination identity changed", abs[idx]))
			continue
		}
		unchanged, err := destinationUnchanged(abs[idx], temps[idx].info, artifacts[idx])
		if err != nil {
			errs = append(errs, fmt.Errorf("rollback verify %s: %w", abs[idx], err))
			continue
		}
		if !unchanged {
			errs = append(errs, fmt.Errorf("rollback left %s untouched: destination bytes changed", abs[idx]))
			continue
		}
		if err := os.Remove(abs[idx]); err != nil {
			errs = append(errs, fmt.Errorf("rollback remove %s: %w", abs[idx], err))
		}
	}
	return errors.Join(errs...)
}

// destinationUnchanged rechecks file identity through an opened descriptor and
// compares size and exact bytes to the artifact this invocation wrote.
func destinationUnchanged(path string, tempInfo os.FileInfo, want []byte) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !os.SameFile(info, tempInfo) {
		return false, nil
	}
	if info.Size() != int64(len(want)) {
		return false, nil
	}
	got, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	if err != nil {
		return false, err
	}
	if len(got) != len(want) || !bytes.Equal(got, want) {
		clearBytes(got)
		return false, nil
	}
	clearBytes(got)
	return true, nil
}

// syncParentDirs performs best-effort directory fsync on Unix-like systems.
// Unsupported platforms/filesystems and errors are ignored.
func syncParentDirs(abs [3]string) {
	seen := make(map[string]struct{}, 3)
	for i := 0; i < 3; i++ {
		dir := filepath.Dir(abs[i])
		if _, ok := seen[dir]; ok {
			continue
		}
		seen[dir] = struct{}{}
		d, err := os.Open(dir)
		if err != nil {
			continue
		}
		_ = d.Sync()
		_ = d.Close()
	}
}

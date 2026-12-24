//go:build unix

package storage

import (
	"os"
	"path/filepath"
)

// syncParentDirs best-effort fsyncs each distinct destination directory on
// Unix so the new directory entries are durable. Unsupported filesystems and
// errors are ignored; artifact file contents were already fsynced and the
// no-clobber link is already visible.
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

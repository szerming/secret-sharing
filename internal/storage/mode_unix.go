//go:build unix

package storage

import (
	"fmt"
	"os"
)

// enforceOwnerOnlyMode requires the published artifact temp file to be
// owner-read/write only (0600) on Unix and verifies the mode was applied.
func enforceOwnerOnlyMode(f *os.File) error {
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("temporary file mode is %o, want 600", info.Mode().Perm())
	}
	return nil
}

//go:build !unix && !windows

package storage

import "os"

// enforceOwnerOnlyMode is best effort on platforms without a documented Unix
// mode or Windows console/ACL mapping.
func enforceOwnerOnlyMode(f *os.File) error {
	return f.Chmod(0o600)
}

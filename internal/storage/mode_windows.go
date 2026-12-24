//go:build windows

package storage

import "os"

// enforceOwnerOnlyMode clears the Windows read-only attribute via the 0200
// mode bit. Windows ACLs, not POSIX mode bits, govern access; the tool cannot
// restrict inherited ACLs portably, so operators must use a per-user directory
// with restricted ACLs. Opening with mode 0600 on Windows does not create a
// POSIX 0600 ACL.
func enforceOwnerOnlyMode(f *os.File) error {
	return f.Chmod(0o600)
}

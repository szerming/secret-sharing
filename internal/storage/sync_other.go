//go:build !unix && !windows

package storage

// syncParentDirs is a best-effort no-op on platforms without a Unix-style
// directory fsync implementation.
func syncParentDirs([3]string) {}

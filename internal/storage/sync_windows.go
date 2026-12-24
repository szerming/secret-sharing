//go:build windows

package storage

// syncParentDirs is a no-op on Windows: Go does not provide a supported
// directory fsync primitive here (the temp artifact contents were fsynced with
// FlushFileBuffers before linking, and directory-entry durability is delegated
// to the underlying NTFS-like filesystem's journal). Supported storage is a
// local hard-link-capable NTFS-like volume.
func syncParentDirs([3]string) {}

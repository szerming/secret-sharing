package vault

import "runtime"

// zeroBytes best-effort clears an owned mutable slice. It must only be used on
// buffers owned by the caller; caller-owned API inputs are never cleared.
// Unreachable allocations inside the Go runtime, stdlib scrypt, and parsing
// remain outside this best-effort boundary (spec §2.4, FM-04, FM-30).
func zeroBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

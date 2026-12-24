// Package releasecheck contains registration-free release/supply-chain checks
// run by `go test ./internal/releasecheck`. It verifies the project licence and
// third-party notices, SBOM/module consistency with go.mod/go.sum, release
// checksum manifests, the frozen archival exit bundle, and SOP/TCO coverage.
package releasecheck

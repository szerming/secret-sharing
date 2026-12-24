# Third-Party Notices — Family Recovery Vault v1

The Family Recovery Vault project source is licensed under BSD-3-Clause (see
`LICENSE` and `docs/licensing.md`). This file records the third-party
components used to build and run `familyvault` and reproduces the complete
upstream BSD-3-Clause copyright notice, conditions, and disclaimer.

No third-party source file is vendored in this repository. Dependencies are
pinned in `go.mod`, checksummed in `go.sum`, and fetched at build time only.

## Components and licence inventory

The upstream `LICENSE` files checked at the pinned tags below are identical
byte-for-byte (SHA-256
`911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad`), copyright
2009 The Go Authors, under BSD-3-Clause.

### Build-list components (in `go.mod`/`go.sum`, included in release binaries)

| Component | Pinned version | Selected packages | Licence | Primary notice source |
| --- | --- | --- | --- | --- |
| Go toolchain and standard library | `go1.27.5` | Toolchain, `crypto/aes`, `crypto/cipher`, `crypto/rand`, `crypto/subtle`, `encoding/json/v2`, `os`, runtime, etc. | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | `EVD-22`; https://raw.githubusercontent.com/golang/go/go1.27.5/LICENSE |
| `golang.org/x/crypto` | `v0.62.0` | `scrypt` (and its internal `pbkdf2` dependency in the same module) | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | `EVD-19`; https://raw.githubusercontent.com/golang/crypto/v0.62.0/LICENSE |
| `golang.org/x/text` | `v0.45.0` | `unicode/norm` (and `transform` from the same module) | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | `EVD-20`; https://raw.githubusercontent.com/golang/text/v0.45.0/LICENSE |
| `golang.org/x/term` | `v0.49.0` | `term` (terminal detection/state used by terminal adapters) | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | `EVD-21`; https://raw.githubusercontent.com/golang/term/v0.49.0/LICENSE |
| `golang.org/x/sys` | `v0.51.0` (indirect) | `unix` (transitive requirement of `x/term`) | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | `EVD-23`; https://raw.githubusercontent.com/golang/sys/v0.51.0/LICENSE |

### Module-graph declarations only (declared by upstream `go.mod` with `tagx:ignore`; not in `go.sum`, build list, or release binaries)

These modules appear in `go mod graph`/`go list -m all` because pinned upstream
`go.mod` files declare them, but `go mod why -m` reports the main module does
not need them and `go list -deps ./...` shows no imported package. They are
listed in `release/SBOM.json` and included here for licence-gate completeness;
all four upstream `LICENSE` files are BSD-3-Clause (`Copyright 2009 The Go
Authors.`, same SHA-256 above) and were verified at the pinned tags.

| Component | Pinned version | Licence | Primary notice source | Evidence |
| --- | --- | --- | --- | --- |
| `golang.org/x/net` | `v0.65.0` | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | https://raw.githubusercontent.com/golang/net/v0.65.0/LICENSE | `EVD-32` |
| `golang.org/x/tools` | `v0.53.0` | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | https://raw.githubusercontent.com/golang/tools/v0.53.0/LICENSE | `EVD-33` |
| `golang.org/x/mod` | `v0.43.0` | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | https://raw.githubusercontent.com/golang/mod/v0.43.0/LICENSE | `EVD-34` |
| `golang.org/x/sync` | `v0.25.0` | BSD-3-Clause (`Copyright 2009 The Go Authors.`) | https://raw.githubusercontent.com/golang/sync/v0.25.0/LICENSE | `EVD-35` |

The in-tree GF(256) Shamir implementation (`vault/shamir.go`) is project code
and has no third-party licence; no HashiCorp Vault or other MPL/BUSL source is
vendored. The independent Python reference tool (`tools/reference_v1.py`) is a
non-product verification tool and imports only Python standard-library modules
plus the optional user-installed `cryptography` package (not redistributed
here).

## BSD-3-Clause notice text (applies to each Go component listed above)

The following is the complete upstream licence text shared by the Go toolchain
and standard library (Go 1.27.5) and the pinned `golang.org/x/*` modules listed
above. Each component's copyright notice is `Copyright 2009 The Go Authors.`

```text
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Distribution obligations

- Source distribution must include this file and `LICENSE`, and retain the
  BSD-3 copyright/conditions/disclaimer for the Go toolchain and pinned
  `golang.org/x/*` modules.
- Binary distribution must reproduce the notice above in the documentation
  and/or other materials provided with the distribution, together with
  `LICENSE`.
- Public redistribution also requires the accessible corresponding source
  archive for the pinned versions and the public-distribution gate in
  `docs/licensing.md`; see `docs/release.md`.

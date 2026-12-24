package releasecheck

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

const (
	upstreamLicenseSHA = "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s: %v", root, err)
	}
	return root
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return sha256Hex(b)
}

func requireContains(t *testing.T, name, content string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(content, n) {
			t.Errorf("%s missing required content %q", name, n)
		}
	}
}

func TestLicenseAndNotices(t *testing.T) {
	root := repoRoot(t)
	lic := readFile(t, filepath.Join(root, "LICENSE"))
	requireContains(t, "LICENSE",
		lic,
		"BSD 3-Clause License",
		"Copyright (c) 2026 Family Recovery Vault contributors",
		"Redistribution and use in source and binary forms, with or without",
		"Redistributions of source code must retain the above copyright notice",
		"Redistributions in binary form must reproduce the above copyright notice",
		"Neither the name of the copyright holder nor the names of its",
		"THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\"",
		"POSSIBILITY OF SUCH DAMAGE.",
	)

	notices := readFile(t, filepath.Join(root, "THIRD_PARTY_NOTICES.md"))
	requireContains(t, "THIRD_PARTY_NOTICES.md",
		notices,
		"BSD-3-Clause",
		"Go toolchain and standard library",
		"go1.27.5",
		"Copyright 2009 The Go Authors.",
		"golang.org/x/crypto",
		"v0.62.0",
		"golang.org/x/text",
		"v0.45.0",
		"golang.org/x/term",
		"v0.49.0",
		"golang.org/x/sys",
		"v0.51.0",
		"golang.org/x/net",
		"v0.65.0",
		"golang.org/x/tools",
		"v0.53.0",
		"golang.org/x/mod",
		"v0.43.0",
		"golang.org/x/sync",
		"v0.25.0",
		"Redistribution and use in source and binary forms, with or without",
		"Neither the name of Google LLC",
		"THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS",
		"POSSIBILITY OF SUCH DAMAGE.",
		upstreamLicenseSHA,
		"No third-party source file is vendored",
	)

	licensing := readFile(t, filepath.Join(root, "docs", "licensing.md"))
	requireContains(t, "docs/licensing.md",
		licensing,
		"Q-002",
		"Q-003",
		"BSD-3-Clause",
		"Copyright (c) 2026 Family Recovery Vault contributors",
		"Public distribution preconditions",
		"scripts/verify-supply-chain.sh",
		"THIRD_PARTY_NOTICES.md",
	)

	adr := readFile(t, filepath.Join(root, "docs", "architecture", "family-recovery-vault", "decisions", "AD-009-project-licence.md"))
	requireContains(t, "AD-009",
		adr,
		"status: accepted",
		"adr: AD-009",
		"BSD-3-Clause",
		"Q-002",
		"Q-003",
	)
}

type sbomDoc struct {
	Schema         string `json:"schema"`
	Product        string `json:"product"`
	Format         string `json:"format"`
	ProjectLicence struct {
		SPDX      string `json:"spdx"`
		File      string `json:"file"`
		SHA256    string `json:"sha256"`
		Copyright string `json:"copyright"`
	} `json:"project_licence"`
	Toolchain struct {
		GoVersion      string            `json:"go_version"`
		GoModDirective string            `json:"go_mod_directive"`
		CGOEnabled     string            `json:"cgo_enabled"`
		LicenseSPDX    string            `json:"license_spdx"`
		LicenseHash    string            `json:"license_sha256"`
		ArchiveSHA256  map[string]string `json:"archive_sha256"`
	} `json:"toolchain"`
	Module struct {
		Path              string   `json:"path"`
		Go                string   `json:"go"`
		GoModSHA256       string   `json:"go_mod_sha256"`
		GoSumSHA256       string   `json:"go_sum_sha256"`
		ReplaceDirectives []string `json:"replace_directives"`
		GoWorkPresent     bool     `json:"go_work_present"`
	} `json:"module"`
	GoModRequires []struct {
		Path    string `json:"path"`
		Version string `json:"version"`
		Direct  bool   `json:"direct"`
	} `json:"go_mod_requires"`
	Modules []struct {
		Path              string   `json:"path"`
		Version           string   `json:"version"`
		Role              string   `json:"role"`
		InGoMod           bool     `json:"in_go_mod"`
		InGoSum           bool     `json:"in_go_sum"`
		InBuildList       bool     `json:"in_build_list"`
		InGoListMAll      bool     `json:"in_go_list_m_all"`
		TagxIgnored       bool     `json:"tagx_ignored"`
		InReleaseBinaries bool     `json:"in_release_binaries"`
		ImportedPackages  []string `json:"imported_packages"`
		Sum               string   `json:"sum"`
		GoModSum          string   `json:"go_mod_sum"`
		LicenseSPDX       string   `json:"license_spdx"`
		LicenseCopyright  string   `json:"license_copyright"`
		LicenseSHA256     string   `json:"license_sha256"`
		LicenseSourceURL  string   `json:"license_source_url"`
	} `json:"modules"`
	GoListMAll                []string `json:"go_list_m_all"`
	ModuleGraph               []string `json:"module_graph"`
	ImportedThirdPartyPackage []string `json:"imported_third_party_packages"`
	VulnerabilityScan         struct {
		Tool     string `json:"tool"`
		Go       string `json:"go_version"`
		Command  string `json:"command"`
		Result   string `json:"result"`
		ExitCode int    `json:"exit_code"`
	} `json:"vulnerability_scan"`
}

func parseGoMod(t *testing.T, content string) map[string]struct {
	Version string
	Direct  bool
} {
	t.Helper()
	out := map[string]struct {
		Version string
		Direct  bool
	}{}
	inBlock := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "replace") || strings.HasPrefix(line, "retract") || strings.HasPrefix(line, "exclude") {
			t.Fatalf("go.mod contains forbidden directive: %s", line)
		}
		if line == "require (" {
			inBlock = true
			continue
		}
		if inBlock && line == ")" {
			inBlock = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inBlock {
			continue
		}
		indirect := strings.Contains(line, "// indirect")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			t.Fatalf("unparsable go.mod require line: %q", raw)
		}
		out[fields[0]] = struct {
			Version string
			Direct  bool
		}{Version: fields[1], Direct: !indirect}
	}
	return out
}

type sumEntry struct {
	Sum    string
	ModSum string
}

func parseGoSum(t *testing.T, content string) map[string]sumEntry {
	t.Helper()
	out := map[string]sumEntry{}
	for _, raw := range strings.Split(strings.TrimSpace(content), "\n") {
		fields := strings.Fields(raw)
		if len(fields) != 3 {
			t.Fatalf("unparsable go.sum line: %q", raw)
		}
		path, version, sum := fields[0], fields[1], fields[2]
		if strings.HasSuffix(version, "/go.mod") {
			base := strings.TrimSuffix(version, "/go.mod")
			key := path + "@" + base
			e := out[key]
			e.ModSum = sum
			out[key] = e
		} else {
			key := path + "@" + version
			e := out[key]
			e.Sum = sum
			out[key] = e
		}
	}
	return out
}

func TestSBOMConsistency(t *testing.T) {
	root := repoRoot(t)
	rawSBOM, err := os.ReadFile(filepath.Join(root, "release", "SBOM.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sbom sbomDoc
	if err := json.Unmarshal(rawSBOM, &sbom); err != nil {
		t.Fatalf("parse release/SBOM.json: %v", err)
	}
	if sbom.Schema != "familyvault-sbom/v1" || sbom.Product != "familyvault" || sbom.Format != "family-vault-member/v1" {
		t.Fatalf("unexpected SBOM header: %+v", sbom)
	}
	if sbom.ProjectLicence.SPDX != "BSD-3-Clause" ||
		sbom.ProjectLicence.File != "LICENSE" ||
		sbom.ProjectLicence.Copyright != "Copyright (c) 2026 Family Recovery Vault contributors" {
		t.Fatalf("unexpected project licence record: %+v", sbom.ProjectLicence)
	}
	if got := fileSHA256(t, filepath.Join(root, "LICENSE")); got != sbom.ProjectLicence.SHA256 {
		t.Errorf("LICENSE sha256 %s != SBOM %s", got, sbom.ProjectLicence.SHA256)
	}
	if sbom.Toolchain.GoVersion != "go1.27.5" || sbom.Toolchain.GoModDirective != "go 1.27.5" || sbom.Toolchain.CGOEnabled != "0" {
		t.Errorf("unexpected toolchain pin: %+v", sbom.Toolchain)
	}
	if sbom.Toolchain.LicenseSPDX != "BSD-3-Clause" || sbom.Toolchain.LicenseHash != upstreamLicenseSHA {
		t.Errorf("unexpected toolchain licence: %+v", sbom.Toolchain)
	}

	wantArchiveHashes := map[string]string{
		"go1.27.5.src.tar.gz":          "72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779",
		"go1.27.5.linux-amd64.tar.gz":  "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91",
		"go1.27.5.darwin-arm64.tar.gz": "fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0",
		"go1.27.5.windows-amd64.zip":   "d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847",
	}
	for name, want := range wantArchiveHashes {
		if got := sbom.Toolchain.ArchiveSHA256[name]; got != want {
			t.Errorf("SBOM archive hash %s = %q, want %q", name, got, want)
		}
	}

	if sbom.Module.Path != "familyvault" || sbom.Module.Go != "1.27.5" || len(sbom.Module.ReplaceDirectives) != 0 || sbom.Module.GoWorkPresent {
		t.Errorf("unexpected module record: %+v", sbom.Module)
	}
	if got := fileSHA256(t, filepath.Join(root, "go.mod")); got != sbom.Module.GoModSHA256 {
		t.Errorf("go.mod sha256 %s != SBOM %s", got, sbom.Module.GoModSHA256)
	}
	if got := fileSHA256(t, filepath.Join(root, "go.sum")); got != sbom.Module.GoSumSHA256 {
		t.Errorf("go.sum sha256 %s != SBOM %s", got, sbom.Module.GoSumSHA256)
	}

	goModContent := readFile(t, filepath.Join(root, "go.mod"))
	if !strings.Contains(goModContent, "go 1.27.5\n") {
		t.Error("go.mod is not pinned to go 1.27.5")
	}
	modReqs := parseGoMod(t, goModContent)
	if _, err := os.Stat(filepath.Join(root, "go.work")); err == nil {
		t.Error("go.work present; workspace files are not allowed")
	}
	fileSums := parseGoSum(t, readFile(t, filepath.Join(root, "go.sum")))

	wantSums := map[string]sumEntry{
		"golang.org/x/crypto@v0.62.0": {Sum: "h1:fnfBGeDTM7ALeYoo88VbAksoKfWscObCOiUvImAbwZo=", ModSum: "h1:qywgRrkk8CUzHAezvsBJWGQjrBXHTAgebh8POubonFg="},
		"golang.org/x/text@v0.45.0":   {Sum: "h1:cld7bVBlRl50y3P0xk8sJHwwJGrV9w1Nl2dBJV9SHvs=", ModSum: "h1:HyjXI45nxFL2/k49Jgo8aVuS9htpab6JRFtRaNntmaU="},
		"golang.org/x/term@v0.49.0":   {Sum: "h1:oW3KVlANijdXEC55bgoaNdUeP5RwPj3Wlfc+I41q3+U=", ModSum: "h1:98Ti7e/jKtf56IfbLHjzwo63eyvRZGwnEtVJcqzstEM="},
		"golang.org/x/sys@v0.51.0":    {Sum: "h1:GiQbI5SIsPK6ijvHbEJTccHfVpu1NeUOzk2I0ojkU/s=", ModSum: "h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og="},
	}
	wantGraphSums := map[string]sumEntry{
		"golang.org/x/net@v0.65.0":   {Sum: "h1:NiZK95UyWpPSIeZVsl5H2z+a8qIkbdgqW0FklA2Bpmw=", ModSum: "h1:ZX1VKpGHFtZWlJzoohc4zR6CQMLvEsAdDFWxAOLWRwQ="},
		"golang.org/x/tools@v0.53.0": {Sum: "h1:T3bIVp3zjHG9/aEiFk6BXxFh5/Vcbk7JA5hRq1cG8IU=", ModSum: "h1:vg+Vrb7y5mTTtxZLTdbTK8G745wcaLcsCtgCWgQONCI="},
		"golang.org/x/mod@v0.43.0":   {Sum: "h1:MFuq5J6s35W9D3IjkwyWc9vHh0nENOrt5K8Iof4ofmg=", ModSum: "h1:4ec1JnuyBz5+FIVhg86UsA39YG8BpnrZdJYSNHmGzHY="},
		"golang.org/x/sync@v0.25.0":  {Sum: "h1:dJnifr0nMV8/SBnBvdo4eSGGnrc3O4FFx6IqvtLcmRs=", ModSum: "h1:sUUOizhqBxiL6pEWpqNLUiaJn1ShEbZ6BBqskPbjZm0="},
	}

	if len(modReqs) != 4 {
		t.Fatalf("go.mod require count = %d, want 4", len(modReqs))
	}
	for path, req := range modReqs {
		key := path + "@" + req.Version
		if want, ok := wantSums[key]; !ok {
			t.Errorf("unexpected go.mod require %s", key)
		} else if fileSums[key] != want {
			t.Errorf("go.sum %s = %+v, want %+v", key, fileSums[key], want)
		}
	}
	for key, want := range wantSums {
		if fileSums[key] != want {
			t.Errorf("go.sum missing/wrong %s: %+v", key, fileSums[key])
		}
	}
	for key := range fileSums {
		if _, ok := wantSums[key]; !ok {
			t.Errorf("go.sum has unexpected entry %s", key)
		}
	}

	if len(sbom.GoModRequires) != len(modReqs) {
		t.Errorf("SBOM go_mod_requires count %d != go.mod %d", len(sbom.GoModRequires), len(modReqs))
	}
	seenReq := map[string]bool{}
	for _, r := range sbom.GoModRequires {
		req, ok := modReqs[r.Path]
		if !ok {
			t.Errorf("SBOM go_mod_requires path %s not in go.mod", r.Path)
			continue
		}
		if req.Version != r.Version || req.Direct != r.Direct {
			t.Errorf("SBOM go_mod_requires %+v != go.mod %+v", r, req)
		}
		seenReq[r.Path] = true
	}
	if len(seenReq) != len(modReqs) {
		t.Errorf("SBOM go_mod_requires does not cover all go.mod requires")
	}

	if len(sbom.Modules) != 8 {
		t.Fatalf("SBOM module count = %d, want 8", len(sbom.Modules))
	}
	buildSet := map[string]bool{}
	graphSet := map[string]bool{}
	for _, m := range sbom.Modules {
		key := m.Path + "@" + m.Version
		if m.LicenseSPDX != "BSD-3-Clause" || m.LicenseCopyright != "Copyright 2009 The Go Authors." || m.LicenseSHA256 != upstreamLicenseSHA {
			t.Errorf("module %s licence fields invalid: %+v", key, m)
		}
		if !strings.HasPrefix(m.LicenseSourceURL, "https://raw.githubusercontent.com/golang/") {
			t.Errorf("module %s licence source URL invalid: %q", key, m.LicenseSourceURL)
		}
		if !m.InGoListMAll {
			t.Errorf("module %s not marked in_go_list_m_all", key)
		}
		if _, inMod := modReqs[m.Path]; inMod {
			req := modReqs[m.Path]
			if !m.InGoMod || !m.InGoSum || !m.InBuildList || !m.InReleaseBinaries || m.TagxIgnored {
				t.Errorf("build module %s flags invalid: %+v", key, m)
			}
			if m.Version != req.Version {
				t.Errorf("SBOM version %s != go.mod %s", m.Version, req.Version)
			}
			want, ok := wantSums[key]
			if !ok || m.Sum != want.Sum || m.GoModSum != want.ModSum {
				t.Errorf("SBOM sum for %s = %s/%s, want %+v", key, m.Sum, m.GoModSum, want)
			}
			if len(m.ImportedPackages) == 0 {
				t.Errorf("build module %s has no imported packages", key)
			}
			buildSet[key] = true
		} else {
			if m.InGoMod || m.InGoSum || m.InBuildList || m.InReleaseBinaries || !m.TagxIgnored || len(m.ImportedPackages) != 0 {
				t.Errorf("graph-only module %s flags invalid: %+v", key, m)
			}
			want, ok := wantGraphSums[key]
			if !ok || m.Sum != want.Sum || m.GoModSum != want.ModSum {
				t.Errorf("SBOM graph-only sum %s = %s/%s, want %+v", key, m.Sum, m.GoModSum, want)
			}
			graphSet[key] = true
			if _, inSum := fileSums[key]; inSum {
				t.Errorf("graph-only module %s unexpectedly in go.sum", key)
			}
		}
	}
	if len(buildSet) != len(wantSums) {
		t.Errorf("SBOM build list = %v, want %d modules", buildSet, len(wantSums))
	}
	if len(graphSet) != len(wantGraphSums) {
		t.Errorf("SBOM graph-only set = %v, want %d modules", graphSet, len(wantGraphSums))
	}

	if sbom.VulnerabilityScan.Tool != "govulncheck@v1.11.0" ||
		sbom.VulnerabilityScan.Go != "go1.27.5" ||
		sbom.VulnerabilityScan.Command != "govulncheck ./..." ||
		sbom.VulnerabilityScan.Result != "No vulnerabilities found." ||
		sbom.VulnerabilityScan.ExitCode != 0 {
		t.Errorf("unexpected vulnerability scan record: %+v", sbom.VulnerabilityScan)
	}

	graphTxt := readFile(t, filepath.Join(root, "release", "module-graph.txt"))
	requireContains(t, "release/module-graph.txt", graphTxt,
		"## go list -m all", "## go mod graph", "## go mod why -m", "## go list -deps ./...", "## go.sum",
		"(none: no net or net/* package imported)")
	for _, line := range sbom.GoListMAll {
		if !strings.Contains(graphTxt, line+"\n") {
			t.Errorf("module-graph.txt missing go list -m all line %q", line)
		}
	}
	for _, line := range sbom.ModuleGraph {
		if !strings.Contains(graphTxt, line+"\n") {
			t.Errorf("module-graph.txt missing go mod graph line %q", line)
		}
	}

	// Cross-check against the live Go tool when available (fast, no network).
	if goBin, err := exec.LookPath("go"); err == nil {
		out, err := exec.Command(goBin, "list", "-m", "all").Output()
		if err != nil {
			t.Fatalf("go list -m all: %v", err)
		}
		var live []string
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line != "" {
				live = append(live, line)
			}
		}
		want := append([]string(nil), sbom.GoListMAll...)
		sort.Strings(live)
		sort.Strings(want)
		if strings.Join(live, "\n") != strings.Join(want, "\n") {
			t.Errorf("go list -m all mismatch:\nlive:\n%s\nSBOM:\n%s", strings.Join(live, "\n"), strings.Join(want, "\n"))
		}
		out, err = exec.Command(goBin, "mod", "graph").Output()
		if err != nil {
			t.Fatalf("go mod graph: %v", err)
		}
		var liveGraph []string
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line != "" {
				liveGraph = append(liveGraph, line)
			}
		}
		wantGraph := append([]string(nil), sbom.ModuleGraph...)
		sort.Strings(liveGraph)
		sort.Strings(wantGraph)
		if strings.Join(liveGraph, "\n") != strings.Join(wantGraph, "\n") {
			t.Errorf("go mod graph mismatch:\nlive:\n%s\nSBOM:\n%s", strings.Join(liveGraph, "\n"), strings.Join(wantGraph, "\n"))
		}
		depsCmd := exec.Command(goBin, "list", "-deps", "./...")
		depsCmd.Dir = root
		// The SBOM describes the Linux cross-compiled release; inspect the
		// dependency graph for that target even when tests run on Windows or
		// macOS (where platform-specific files such as x/sys/windows import net).
		depsCmd.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
		out, err = depsCmd.Output()
		if err != nil {
			t.Fatalf("go list -deps: %v", err)
		}
		deps := map[string]bool{}
		netDeps := []string{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if line == "net" || strings.HasPrefix(line, "net/") {
				netDeps = append(netDeps, line)
			}
			if strings.HasPrefix(line, "golang.org/") {
				deps[line] = true
			}
		}
		if len(netDeps) != 0 {
			t.Errorf("production dependency tree imports network packages: %v", netDeps)
		}
		var liveImports []string
		for p := range deps {
			liveImports = append(liveImports, p)
		}
		wantImports := append([]string(nil), sbom.ImportedThirdPartyPackage...)
		sort.Strings(liveImports)
		sort.Strings(wantImports)
		if strings.Join(liveImports, "\n") != strings.Join(wantImports, "\n") {
			t.Errorf("third-party import mismatch:\nlive:\n%s\nSBOM:\n%s", strings.Join(liveImports, "\n"), strings.Join(wantImports, "\n"))
		}
	}
}

type buildInfoDoc struct {
	Schema       string `json:"schema"`
	Product      string `json:"product"`
	Format       string `json:"format"`
	GoVersion    string `json:"go_version"`
	CGOEnabled   string `json:"cgo_enabled"`
	Trimpath     bool   `json:"trimpath"`
	BuildVCS     bool   `json:"buildvcs"`
	BuildCommand string `json:"build_command"`
	Targets      []struct {
		OS     string `json:"os"`
		Arch   string `json:"arch"`
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	} `json:"targets"`
}

func TestReleaseManifestAndChecksums(t *testing.T) {
	root := repoRoot(t)
	var bi buildInfoDoc
	raw := readFile(t, filepath.Join(root, "release", "build-info.json"))
	if err := json.Unmarshal([]byte(raw), &bi); err != nil {
		t.Fatalf("parse release/build-info.json: %v", err)
	}
	if bi.Schema != "familyvault-release-build/v1" || bi.Product != "familyvault" || bi.Format != "family-vault-member/v1" {
		t.Errorf("unexpected build-info header: %+v", bi)
	}
	if bi.GoVersion != "go1.27.5" || bi.CGOEnabled != "0" || !bi.Trimpath || bi.BuildVCS {
		t.Errorf("unexpected build settings: %+v", bi)
	}
	requireContains(t, "build-info build_command", bi.BuildCommand,
		"CGO_ENABLED=0", "GOOS=<os>", "GOARCH=<arch>",
		"go build -trimpath -buildvcs=false", "./cmd/familyvault")
	if len(bi.Targets) != 3 {
		t.Fatalf("build-info targets = %d, want 3", len(bi.Targets))
	}
	wantTargets := map[string]string{
		"linux/amd64":   "dist/familyvault-linux-amd64",
		"darwin/arm64":  "dist/familyvault-darwin-arm64",
		"windows/amd64": "dist/familyvault-windows-amd64.exe",
	}
	biHashes := map[string]string{}
	for _, tgt := range bi.Targets {
		key := tgt.OS + "/" + tgt.Arch
		wantPath, ok := wantTargets[key]
		if !ok {
			t.Errorf("unexpected build target %s", key)
			continue
		}
		if tgt.Path != wantPath {
			t.Errorf("target %s path = %q, want %q", key, tgt.Path, wantPath)
		}
		if len(tgt.SHA256) != 64 || strings.ToLower(tgt.SHA256) != tgt.SHA256 {
			t.Errorf("target %s invalid sha256 %q", key, tgt.SHA256)
		}
		for _, c := range tgt.SHA256 {
			if !strings.ContainsRune("0123456789abcdef", c) {
				t.Errorf("target %s non-hex sha256 %q", key, tgt.SHA256)
				break
			}
		}
		if tgt.Size <= 0 {
			t.Errorf("target %s invalid size %d", key, tgt.Size)
		}
		biHashes[tgt.Path] = tgt.SHA256
	}

	sumContent := readFile(t, filepath.Join(root, "release", "SHA256SUMS"))
	entries := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(sumContent), "\n") {
		if line == "" {
			continue
		}
		if len(line) < 66 || line[64:66] != "  " {
			t.Fatalf("malformed SHA256SUMS line: %q", line)
		}
		sum, path := line[:64], line[66:]
		if _, dup := entries[path]; dup {
			t.Errorf("duplicate SHA256SUMS entry %q", path)
		}
		entries[path] = sum
	}
	required := []string{"LICENSE", "THIRD_PARTY_NOTICES.md", "release/SBOM.json", "release/module-graph.txt", "release/build-info.json"}
	for _, rel := range required {
		sum, ok := entries[rel]
		if !ok {
			t.Errorf("release/SHA256SUMS missing committed artifact %q", rel)
			continue
		}
		if got := fileSHA256(t, filepath.Join(root, filepath.FromSlash(rel))); got != sum {
			t.Errorf("SHA256SUMS hash mismatch for %s: file %s, manifest %s", rel, got, sum)
		}
	}
	for _, tgt := range bi.Targets {
		sum, ok := entries[tgt.Path]
		if !ok {
			t.Errorf("release/SHA256SUMS missing binary entry %q", tgt.Path)
		} else if sum != tgt.SHA256 {
			t.Errorf("SHA256SUMS binary %s hash %s != build-info %s", tgt.Path, sum, tgt.SHA256)
		}
	}
	for path := range entries {
		if strings.HasPrefix(path, "dist/") {
			if _, ok := biHashes[path]; !ok {
				t.Errorf("unexpected dist binary entry in SHA256SUMS: %s", path)
			}
			continue
		}
		found := false
		for _, rel := range required {
			if path == rel {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("unexpected non-dist entry in release/SHA256SUMS: %s", path)
		}
	}
	if _, ok := entries["dist/familyvault-interop-linux-amd64"]; ok {
		t.Error("interop tool must not be in release binary checksums")
	}
}

func TestScriptsAndNoReplace(t *testing.T) {
	root := repoRoot(t)
	scripts := []string{
		"scripts/build-release.sh",
		"scripts/verify-supply-chain.sh",
		"scripts/build-archival-bundle.sh",
		"scripts/verify-archival-bundle.sh",
		"scripts/check-platforms.sh",
		"scripts/interop.sh",
		"scripts/run-drills.sh",
		"scripts/validate-semver.sh",
		"scripts/generate-release-notes.sh",
	}
	for _, rel := range scripts {
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Errorf("stat %s: %v", rel, err)
			continue
		}
		// Windows has no POSIX execute bits; Git tracks the executable mode
		// and the Unix CI jobs verify it.
		if runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0 {
			t.Errorf("%s is not executable (mode %o)", rel, info.Mode().Perm())
		}
		content := readFile(t, filepath.Join(root, filepath.FromSlash(rel)))
		if !strings.HasPrefix(content, "#!/usr/bin/env bash") {
			t.Errorf("%s missing bash shebang", rel)
		}
	}
	build := readFile(t, filepath.Join(root, "scripts", "build-release.sh"))
	requireContains(t, "build-release.sh", build,
		"CGO_ENABLED=0", "-trimpath", "-buildvcs=false", "GOOS=", "GOARCH=",
		"linux:amd64:", "darwin:arm64:", "windows:amd64:.exe",
		"LICENSE", "THIRD_PARTY_NOTICES.md", "release/SBOM.json",
		"release/module-graph.txt", "release/build-info.json",
		"release/SHA256SUMS", "--reproduce", "--write-manifest")
	supply := readFile(t, filepath.Join(root, "scripts", "verify-supply-chain.sh"))
	requireContains(t, "verify-supply-chain.sh", supply,
		"mod verify", "go mod tidy -diff", "govulncheck", "internal/releasecheck",
		"replace|retract|exclude", "net", "releasecheck")
	bundle := readFile(t, filepath.Join(root, "scripts", "build-archival-bundle.sh"))
	requireContains(t, "build-archival-bundle.sh", bundle,
		"docs/go-implementation-spec.md", "GLOSSARY.md", "docs/test-vectors.md",
		"tools/reference_v1.py", "testdata", "release/SBOM.json",
		"release/module-graph.txt", "docs/operations.md",
		"docs/fmea-verification-matrix.md", "docs/cross-platform.md",
		"docs/tco-retention.md", "LICENSE", "THIRD_PARTY_NOTICES.md",
		"AD-005-in-tree-shamir.md",
		"2026-12-24-security-release-gate.md",
		"2026-12-24-provenance-access.md",
		"docs/release-gate/2026-12-24.md",
		"2026-12-24-owner-signoff.md",
		"2026-12-24-format-freeze.md",
		"2026-12-24-two-member-recovery.md",
		"2026-12-24-backup-restore.md",
		"scripts/run-drills.sh",
		"SHA256SUMS", "MANIFEST.json", "gzip -n", "--sort=name")
	requireContains(t, "run-drills.sh", readFile(t, filepath.Join(root, "scripts", "run-drills.sh")),
		"CGO_ENABLED=0", "PTY", "sanitized", "no passphrase or secret content",
		"verify-archival-bundle.sh", "reference_v1.py", "selftest", "unlock")
	verify := readFile(t, filepath.Join(root, "scripts", "verify-archival-bundle.sh"))
	requireContains(t, "verify-archival-bundle.sh", verify,
		"SHA256SUMS", "reference_v1.py", "build-info.json", "--strict",
		"vector unlock", "rebuild", "SKIP",
		"AD-005-in-tree-shamir.md",
		"2026-12-24-security-release-gate.md",
		"2026-12-24-provenance-access.md",
		"docs/release-gate/2026-12-24.md",
		"docs/release-gate/2026-12-24-owner-signoff.md",
		"docs/release-gate/2026-12-24-format-freeze.md",
		"docs/drills/2026-12-24-two-member-recovery.md",
		"docs/drills/2026-12-24-backup-restore.md",
		"scripts/run-drills.sh")
	gomod := readFile(t, filepath.Join(root, "go.mod"))
	if strings.Contains(gomod, "\nreplace") || strings.HasPrefix(gomod, "replace") {
		t.Error("go.mod contains replace directive")
	}
	if strings.Contains(gomod, "\nretract") || strings.Contains(gomod, "\nexclude") {
		t.Error("go.mod contains retract/exclude directive")
	}
}

func TestOperationsAndTCODocs(t *testing.T) {
	root := repoRoot(t)
	ops := readFile(t, filepath.Join(root, "docs", "operations.md"))
	anchors := []string{
		`<a id="fm-01"></a>`, `<a id="fm-02"></a>`, `<a id="fm-03"></a>`,
		`<a id="fm-04"></a>`, `<a id="fm-14"></a>`, `<a id="fm-20"></a>`,
		`<a id="fm-28"></a>`, `<a id="fm-29"></a>`, `<a id="fm-30"></a>`,
		`<a id="fm-31"></a>`, `<a id="fm-33"></a>`, `<a id="fm-34"></a>`,
		`<a id="fm-36"></a>`,
	}
	requireContains(t, "docs/operations.md anchors", ops, anchors...)
	requireContains(t, "docs/operations.md sections", ops,
		"Evidence status",
		"NOT executed",
		"Artifact custody and backup guidance",
		"Passphrase management",
		"Recovery ceremony guidance",
		"partial-publication / fork cleanup runbook",
		"Rotation is NOT revocation",
		"Member-role reassignment",
		"Backup, restore, and custody runbook",
		"RTO ≤30 minutes",
		"RPO is the",
		"Loss limits",
		"Platform, permissions, ACL, hardlink",
		"Owner, cadence, and leading-indicator matrix",
		"Archival exit bundle maintenance",
		"TCO / unit economics",
		"Every rotation",
		"recorded 3/3 selftest",
		"Never delete the last verified old-generation pair",
		"Two completed new files are a valid threshold pair",
		"Scripted PASS 2026-12-24",
		"Real human non-technical drill remains pending",
		"docs/drills/2026-12-24-backup-restore.md",
		"docs/drills/2026-12-24-two-member-recovery.md",
		"docs/release-gate/2026-12-24.md",
	)
	tco := readFile(t, filepath.Join(root, "docs", "tco-retention.md"))
	requireContains(t, "docs/tco-retention.md", tco,
		"planning estimate",
		"130–424 person-hours",
		"8–40 person-hours",
		"USD 0–150",
		"USD 3,250–42,400",
		"Go 1.27.5",
		"go.sum",
		"Retain",
		"successor",
		"not measured",
		"archival exit bundle",
	)
	rel := readFile(t, filepath.Join(root, "docs", "release.md"))
	requireContains(t, "docs/release.md", rel,
		"Public distribution gate",
		"LICENSE", "THIRD_PARTY_NOTICES.md",
		"CGO_ENABLED=0", "-trimpath", "-buildvcs=false",
		"govulncheck", "scripts/build-release.sh",
		"scripts/verify-archival-bundle.sh",
		"linux/amd64", "darwin/arm64", "windows/amd64",
		"Reproducibility",
	)
	prov := readFile(t, filepath.Join(root, "docs", "release-provenance.md"))
	requireContains(t, "docs/release-provenance.md", prov,
		"govulncheck@v1.11.0",
		"No vulnerabilities found.",
		"all modules verified",
		"EVD-27", "EVD-28", "EVD-29", "EVD-30", "EVD-31",
		"Go 1.27.5",
		"No runtime network",
		"tagx:ignore",
		"Q-003 open",
		"govulncheck@v1.11.0",
	)
}

func TestTicket8ReviewsDrillsSignoffAndGate(t *testing.T) {
	root := repoRoot(t)
	sec := readFile(t, filepath.Join(root, "docs", "architecture", "family-recovery-vault", "reviews", "2026-12-24-security-release-gate.md"))
	requireContains(t, "security release gate review", sec,
		"PASS", "0 Blockers", "constant-time", "KAT", "zeroization", "publication rollback", "2026-12-24")
	prov := readFile(t, filepath.Join(root, "docs", "architecture", "family-recovery-vault", "reviews", "2026-12-24-provenance-access.md"))
	requireContains(t, "provenance access review", prov,
		"PASS", "spec-derived", "no HashiCorp", "AD-005", "2026-12-24")
	ad005 := readFile(t, filepath.Join(root, "docs", "architecture", "family-recovery-vault", "decisions", "AD-005-in-tree-shamir.md"))
	requireContains(t, "AD-005", ad005, "status: accepted", "in-tree", "GF(256)", "2026-12-24")
	freeze := readFile(t, filepath.Join(root, "docs", "release-gate", "2026-12-24-format-freeze.md"))
	requireContains(t, "format freeze", freeze,
		"FF-01", "FF-07", "Format-freeze gate determination", "APPROVED",
		"Q-003", "NOT approved", "non-Linux", "human")
	signoff := readFile(t, filepath.Join(root, "docs", "release-gate", "2026-12-24-owner-signoff.md"))
	requireContains(t, "owner signoff", signoff,
		"Q-001", "ASM-05", "ASM-01", "1,048,576", "512 bytes",
		"no human signature is fabricated", "Q-003", "NOT approved")
	gate := readFile(t, filepath.Join(root, "docs", "release-gate", "2026-12-24.md"))
	requireContains(t, "release gate", gate,
		"Acceptance criteria", "| 1 |", "| 2 |", "| 3 |", "| 4 |", "| 5 |", "| 6 |",
		"PASS", "GATED", "Format freeze: APPROVED", "Release / public distribution: GATED",
		"Q-003", "ASM-02", "non-Linux", "human non-technical",
		"2026-12-24-security-release-gate.md",
		"2026-12-24-provenance-access.md",
		"2026-12-24-two-member-recovery.md",
		"2026-12-24-backup-restore.md",
		"2026-12-24-owner-signoff.md",
		"2026-12-24-format-freeze.md")
	for _, rel := range []string{
		"docs/drills/2026-12-24-two-member-recovery.md",
		"docs/drills/2026-12-24-backup-restore.md",
	} {
		drill := readFile(t, filepath.Join(root, filepath.FromSlash(rel)))
		requireContains(t, rel, drill,
			"PASS", "no passphrase or secret content", "2026-12-24",
			"scripted", "SHA-256")
		// Drill records must never contain test passphrase strings.
		if strings.Contains(strings.ToLower(drill), "correct horse") {
			t.Errorf("%s contains passphrase content", rel)
		}
	}
	// CI has a pinned govulncheck gate and Python for the fail-closed differential test.
	ci := readFile(t, filepath.Join(root, ".github", "workflows", "ci.yml"))
	requireContains(t, ".github/workflows/ci.yml", ci,
		"govulncheck@v1.11.0", "govulncheck\" ./...",
		"actions/setup-python@v7")
	// Register updates: retired items and new evidence.
	unc := readFile(t, filepath.Join(root, "docs", "architecture", "family-recovery-vault", "registers", "uncertainty.md"))
	requireContains(t, "uncertainty register", unc,
		"| Q-001 |", "| ASM-05 |", "| ASM-01 |", "| Q-004 |",
		"Ticket #8 release-gate evidence update", "Q-003", "ASM-02")
	ev := readFile(t, filepath.Join(root, "docs", "architecture", "family-recovery-vault", "registers", "evidence.jsonl"))
	requireContains(t, "evidence register", ev,
		"EVD-39", "EVD-40", "EVD-41", "EVD-42", "EVD-43", "EVD-44", "EVD-45")
}

func TestArchivalBundle(t *testing.T) {
	root := repoRoot(t)
	archive := filepath.Join(root, "release", "familyvault-v1-archival-exit-bundle.tar.gz")
	archiveBytes, err := os.ReadFile(archive)
	if err != nil {
		t.Fatalf("read archival bundle: %v", err)
	}
	if len(archiveBytes) > 16<<20 {
		t.Errorf("archival bundle unexpectedly large: %d bytes", len(archiveBytes))
	}
	actualArchiveSHA := sha256Hex(archiveBytes)
	shaFile := readFile(t, archive+".sha256")
	fields := strings.Fields(shaFile)
	if len(fields) != 2 || fields[0] != actualArchiveSHA || fields[1] != filepath.Base(archive) {
		t.Errorf("outer .sha256 mismatch: %q, archive sha %s", strings.TrimSpace(shaFile), actualArchiveSHA)
	}

	gz, err := gzip.NewReader(bytes.NewReader(archiveBytes))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	const prefix = "familyvault-v1-archival-exit-bundle/"
	files := map[string][]byte{}
	modes := map[string]int64{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		name := hdr.Name
		if !strings.HasPrefix(name, prefix) {
			t.Errorf("archive entry outside expected root: %q", name)
			continue
		}
		rel := strings.TrimPrefix(name, prefix)
		if rel == "" || strings.HasSuffix(rel, "/") || hdr.Typeflag == tar.TypeDir {
			continue
		}
		if strings.Contains(rel, "..") || strings.HasPrefix(rel, "/") {
			t.Errorf("unsafe archive path: %q", rel)
			continue
		}
		if _, dup := files[rel]; dup {
			t.Errorf("duplicate archive entry: %q", rel)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		files[rel] = data
		modes[rel] = hdr.Mode
	}

	required := []string{
		"README.md", "MANIFEST.json", "SHA256SUMS", "LICENSE", "THIRD_PARTY_NOTICES.md",
		"GLOSSARY.md", "go.mod", "go.sum",
		"docs/go-implementation-spec.md", "docs/test-vectors.md",
		"docs/fmea-verification-matrix.md", "docs/cross-platform.md",
		"docs/operations.md", "docs/release.md", "docs/licensing.md",
		"docs/tco-retention.md", "docs/release-provenance.md", "docs/benchmarks.md",
		"docs/architecture/family-recovery-vault/decisions/AD-005-in-tree-shamir.md",
		"docs/architecture/family-recovery-vault/reviews/2026-12-24-security-release-gate.md",
		"docs/architecture/family-recovery-vault/reviews/2026-12-24-provenance-access.md",
		"docs/release-gate/2026-12-24.md",
		"docs/release-gate/2026-12-24-owner-signoff.md",
		"docs/release-gate/2026-12-24-format-freeze.md",
		"docs/drills/2026-12-24-two-member-recovery.md",
		"docs/drills/2026-12-24-backup-restore.md",
		"tools/reference_v1.py",
		"testdata/frozen-v1/artifact1.json", "testdata/frozen-v1/artifact2.json",
		"testdata/frozen-v1/artifact3.json",
		"testdata/interop/README.md",
		"testdata/interop/python-v1-1mib/artifact1.json",
		"testdata/interop/python-v1-1mib/artifact2.json",
		"testdata/interop/python-v1-1mib/artifact3.json",
		"testdata/interop/python-v1-1mib/manifest.json",
		"cmd/familyvault/main.go", "cmd/familyvault/cli.go",
		"cmd/familyvault-interop/main.go", "cmd/familyvault-bench/main.go",
		"internal/storage/publish.go", "internal/storage/read.go",
		"internal/termui/prompt.go", "internal/interop/doc.go",
		"vault/artifact.go", "vault/create.go", "vault/unlock.go",
		"vault/rotate.go", "vault/selftest.go", "vault/shamir.go",
		"vault/aad.go", "vault/kdf.go", "vault/passphrase.go",
		"release/SBOM.json", "release/module-graph.txt",
		"release/build-info.json", "release/SHA256SUMS",
		"scripts/build-release.sh", "scripts/verify-archival-bundle.sh",
		"scripts/verify-supply-chain.sh", "scripts/run-drills.sh",
	}
	for _, rel := range required {
		data, ok := files[rel]
		if !ok {
			t.Errorf("archival bundle missing required member %q", rel)
			continue
		}
		if len(data) == 0 {
			t.Errorf("archival bundle member %q is empty", rel)
		}
	}
	for _, rel := range required {
		if strings.HasSuffix(rel, ".sh") {
			if modes[rel]&0111 == 0 {
				t.Errorf("bundle script %s not executable (mode %o)", rel, modes[rel])
			}
		}
	}

	// Excluded local/secret/VCS paths and unlisted files.
	for rel := range files {
		parts := strings.Split(rel, "/")
		for _, p := range parts {
			switch p {
			case ".git", ".agents", "__pycache__", "dist":
				t.Errorf("archival bundle includes excluded path %q", rel)
			}
		}
		if strings.HasSuffix(rel, ".pyc") || strings.HasSuffix(rel, ".tmp") || strings.HasSuffix(rel, ".test") ||
			strings.HasSuffix(rel, ".tar.gz") {
			t.Errorf("archival bundle includes excluded file %q", rel)
		}
	}

	sumsRaw, ok := files["SHA256SUMS"]
	if !ok {
		t.Fatal("bundle missing SHA256SUMS")
	}
	listed := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(sumsRaw)), "\n") {
		if line == "" {
			continue
		}
		if len(line) < 66 || line[64:66] != "  " {
			t.Fatalf("malformed bundle SHA256SUMS line: %q", line)
		}
		h, p := line[:64], line[66:]
		if _, dup := listed[p]; dup {
			t.Errorf("duplicate bundle SHA256SUMS entry %q", p)
		}
		listed[p] = h
	}
	if _, self := listed["SHA256SUMS"]; self {
		t.Error("bundle SHA256SUMS lists itself")
	}
	for p, h := range listed {
		data, ok := files[p]
		if !ok {
			t.Errorf("bundle SHA256SUMS lists missing file %q", p)
			continue
		}
		if got := sha256Hex(data); got != h {
			t.Errorf("bundle checksum mismatch for %s: got %s want %s", p, got, h)
		}
	}
	for p := range files {
		if p == "SHA256SUMS" {
			continue
		}
		if _, ok := listed[p]; !ok {
			t.Errorf("archival bundle contains unlisted file %q", p)
		}
	}

	// Manifest/JSON consistency inside the bundle.
	var manifest struct {
		Schema    string   `json:"schema"`
		Bundle    string   `json:"bundle"`
		Format    string   `json:"format"`
		Toolchain string   `json:"toolchain"`
		Targets   []string `json:"targets"`
	}
	if err := json.Unmarshal(files["MANIFEST.json"], &manifest); err != nil {
		t.Errorf("bundle MANIFEST.json invalid: %v", err)
	}
	if manifest.Schema != "familyvault-archival-exit-bundle/v1" || manifest.Format != "family-vault-member/v1" ||
		manifest.Toolchain != "go1.27.5" || len(manifest.Targets) != 3 {
		t.Errorf("unexpected bundle manifest: %+v", manifest)
	}
	var bsbom sbomDoc
	if err := json.Unmarshal(files["release/SBOM.json"], &bsbom); err != nil {
		t.Errorf("bundle release/SBOM.json invalid: %v", err)
	}
	if bsbom.Schema != "familyvault-sbom/v1" || len(bsbom.Modules) != 8 {
		t.Errorf("bundle SBOM invalid: schema=%q modules=%d", bsbom.Schema, len(bsbom.Modules))
	}
	var bbi buildInfoDoc
	if err := json.Unmarshal(files["release/build-info.json"], &bbi); err != nil {
		t.Errorf("bundle release/build-info.json invalid: %v", err)
	}
	if bbi.Schema != "familyvault-release-build/v1" || len(bbi.Targets) != 3 {
		t.Errorf("bundle build-info invalid: %+v", bbi)
	}
	for _, tgt := range bbi.Targets {
		if files["scripts/build-release.sh"] == nil || tgt.SHA256 == "" {
			t.Errorf("bundle build-info target missing sha: %+v", tgt)
		}
	}
	// Frozen fixture hashes inside the bundle must be self-consistent with the
	// recorded test-vector hashes and the interop manifest.
	fixtureHashes := []string{
		"4bc4c9c8ea64a86e03465326dbc082ea973003a104ae30ba7083df945ec90a01",
		"b3f8f25083b79796981998173df9841c0c84dce6b9968fbed79c0b055ad98962",
		"8421b4a7dd4de957c468ec84d631baa01b829ef8711b6d8371054f6e74718839",
	}
	for i, want := range fixtureHashes {
		rel := fmt.Sprintf("testdata/frozen-v1/artifact%d.json", i+1)
		if got := sha256Hex(files[rel]); got != want {
			t.Errorf("bundle frozen fixture %s sha %s != test-vector %s", rel, got, want)
		}
	}
	var interopManifest struct {
		ArtifactSHA256 []string `json:"artifact_sha256"`
	}
	if err := json.Unmarshal(files["testdata/interop/python-v1-1mib/manifest.json"], &interopManifest); err != nil {
		t.Fatalf("bundle interop manifest invalid: %v", err)
	}
	for i, want := range interopManifest.ArtifactSHA256 {
		rel := fmt.Sprintf("testdata/interop/python-v1-1mib/artifact%d.json", i+1)
		if got := sha256Hex(files[rel]); got != want {
			t.Errorf("bundle interop fixture %s sha %s != manifest %s", rel, got, want)
		}
	}
}

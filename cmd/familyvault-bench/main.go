// Command familyvault-bench is non-product benchmark tooling for the Family
// Recovery Vault. It is not part of the familyvault CLI and must not be shipped
// as a product binary. It measures the real pinned scrypt suite and the real
// CLI ceremonies (via a pseudo-terminal on Linux) with published 1 MiB
// artifacts, records nearest-rank p95/max latency, peak RSS via wait4 rusage
// and /proc/self/status VmHWM, artifact sizes, and growth-bound behavior.
//
// Benchmark-only dummy passphrases and a deterministic 1 MiB byte pattern are
// used as inputs; no real secret or real passphrase is accepted or recorded.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"

	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"familyvault/vault"
)

const (
	benchSecretBytes       = 1 << 20
	benchWarmupDefault     = 1
	benchSamplesDefault    = 30
	benchConstrainedRuns   = 10
	artifactTargetBytes    = 3 << 19 // 1.5 MiB TGT-04 target
	unlockP95TargetSeconds = 5.0
	unlockMaxTargetSeconds = 10.0
	createP95TargetSeconds = 15.0
	createMaxTargetSeconds = 30.0
	rotateP95TargetSeconds = 20.0
	rotateMaxTargetSeconds = 40.0
	peakRSSTargetMiB       = 256.0
	oldestP95TargetSeconds = 10.0
	oldestCreateMaxSeconds = 30.0
	oldestRSSMaxMiB        = 384.0
)

// Shared types used by platform-specific PTY runners.

type cliPrompt struct {
	Expect string
	Send   string
}

type cliRunResult struct {
	Total           time.Duration
	AfterLastPrompt time.Duration
	ExitCode        int
	MaxRSSKiB       int64
	Stdout          []byte
	Stderr          string
	TTYLen          int
}

type cgroupInfo struct {
	Path            string  `json:"path"`
	MemoryMaxRaw    string  `json:"memory_max_raw"`
	MemoryMaxBytes  int64   `json:"memory_max_bytes"`
	MemoryMaxMiB    float64 `json:"memory_max_mib"`
	SwapMaxRaw      string  `json:"memory_swap_max_raw"`
	SwapMaxBytes    int64   `json:"memory_swap_max_bytes"`
	MemoryPeakBytes int64   `json:"memory_peak_bytes"`
	MemoryPeakMiB   float64 `json:"memory_peak_mib"`
	OOMKillEvents   int64   `json:"oom_kill_events"`
}

type envInfo struct {
	TimestampUTC  string            `json:"timestamp_utc"`
	Hostname      string            `json:"hostname"`
	OS            string            `json:"os"`
	Kernel        string            `json:"kernel"`
	CPUModel      string            `json:"cpu_model"`
	LogicalCPUs   int               `json:"logical_cpus"`
	MemTotalKiB   int64             `json:"mem_total_kib"`
	SwapTotalKiB  int64             `json:"swap_total_kib"`
	LoadAvgBefore string            `json:"loadavg_before"`
	LoadAvgAfter  string            `json:"loadavg_after"`
	GoVersion     string            `json:"go_version"`
	GOOS          string            `json:"goos"`
	GOARCH        string            `json:"goarch"`
	BuildSettings map[string]string `json:"build_settings"`
	GitCommit     string            `json:"git_commit"`
	GitDirty      bool              `json:"git_dirty"`
	GitDirtyLines int               `json:"git_dirty_lines"`
	CLIPath       string            `json:"cli_path"`
	CLISHA256     string            `json:"cli_sha256"`
	CLISizeBytes  int64             `json:"cli_size_bytes"`
	CgroupBefore  cgroupInfo        `json:"cgroup_before"`
}

type derivationResult struct {
	Warmup           int       `json:"warmup"`
	Samples          int       `json:"samples"`
	Seconds          []float64 `json:"seconds"`
	P95Seconds       float64   `json:"p95_seconds"`
	MaxSeconds       float64   `json:"max_seconds"`
	MinSeconds       float64   `json:"min_seconds"`
	PostGCRSSKiB     []int64   `json:"post_gc_rss_kib"`
	MinPostGCRSSKiB  int64     `json:"min_post_gc_rss_kib"`
	MaxPostGCRSSKiB  int64     `json:"max_post_gc_rss_kib"`
	LastPostGCRSSKiB int64     `json:"last_post_gc_rss_kib"`
	VmHWMKiB         int64     `json:"vmhwm_kib"`
	VmHWMMiB         float64   `json:"vmhwm_mib"`
}

type opResult struct {
	Operation              string    `json:"operation"`
	Samples                int       `json:"samples"`
	WarmupSeconds          float64   `json:"warmup_seconds"`
	TotalSeconds           []float64 `json:"total_seconds"`
	AfterLastPromptSeconds []float64 `json:"after_last_prompt_seconds"`
	P95TotalSeconds        float64   `json:"p95_total_seconds"`
	MaxTotalSeconds        float64   `json:"max_total_seconds"`
	MinTotalSeconds        float64   `json:"min_total_seconds"`
	P95AfterPromptSeconds  float64   `json:"p95_after_last_prompt_seconds"`
	MaxAfterPromptSeconds  float64   `json:"max_after_last_prompt_seconds"`
	MaxRSSFirst10MiB       float64   `json:"max_rss_first10_mib"`
	MaxRSSAllMiB           float64   `json:"max_rss_all_mib"`
	MaxRSSMiB              []float64 `json:"max_rss_mib"`
	MaxArtifactBytes       int64     `json:"max_artifact_bytes,omitempty"`
}

type growthResult struct {
	OneMiBCreateSucceeded    bool   `json:"one_mib_create_succeeded"`
	OneMiBUnlockExact        bool   `json:"one_mib_unlock_exact_bytes"`
	CiphertextBytes          int    `json:"ciphertext_bytes"`
	ExpectedCiphertextBytes  int    `json:"expected_ciphertext_bytes"`
	MaxArtifactBytes         int64  `json:"max_artifact_bytes"`
	TargetArtifactBytes      int64  `json:"target_artifact_bytes"`
	FormatMaxArtifactBytes   int64  `json:"format_max_artifact_bytes"`
	ArtifactSizeWithinTarget bool   `json:"artifact_size_within_target"`
	ArtifactSizeWithinFormat bool   `json:"artifact_size_within_format_max"`
	OverLimitFileRejected    bool   `json:"over_limit_file_rejected"`
	OverLimitFileExitCode    int    `json:"over_limit_file_exit_code"`
	OverLimitFileZeroFiles   bool   `json:"over_limit_file_zero_files"`
	OverLimitFileZeroPrompts bool   `json:"over_limit_file_zero_prompts"`
	OverLimitFileError       string `json:"over_limit_file_error"`
}

type throughputChecks struct {
	UnlockP95Pass bool `json:"unlock_p95_pass"`
	UnlockMaxPass bool `json:"unlock_max_pass"`
	CreateP95Pass bool `json:"create_p95_pass"`
	CreateMaxPass bool `json:"create_max_pass"`
	RotateP95Pass bool `json:"rotate_p95_pass"`
	RotateMaxPass bool `json:"rotate_max_pass"`
	PeakRSSPass   bool `json:"peak_rss_pass"`
	ArtifactPass  bool `json:"artifact_size_pass"`
	GrowthPass    bool `json:"growth_pass"`
	AllPass       bool `json:"all_pass"`
}

type fullResult struct {
	Env        envInfo          `json:"env"`
	Derivation derivationResult `json:"derivation"`
	Create     opResult         `json:"create"`
	Unlock     opResult         `json:"unlock"`
	Rotate     opResult         `json:"rotate"`
	SelfTest   opResult         `json:"selftest"`
	Growth     growthResult     `json:"growth"`
	Checks     throughputChecks `json:"checks"`
}

type constrainedChecks struct {
	DerivationP95Pass bool `json:"derivation_p95_pass"`
	CreateLatencyPass bool `json:"create_latency_pass"`
	PeakRSSPass       bool `json:"peak_rss_pass"`
	NoOOM             bool `json:"no_oom"`
	AllPass           bool `json:"all_pass"`
}

type constrainedResult struct {
	Env             envInfo           `json:"env"`
	CgroupAfter     cgroupInfo        `json:"cgroup_after"`
	Derivation      derivationResult  `json:"derivation"`
	Create          opResult          `json:"create"`
	Unlock          opResult          `json:"unlock"`
	MaxRSSCreateMiB float64           `json:"max_rss_create_mib"`
	MaxRSSUnlockMiB float64           `json:"max_rss_unlock_mib"`
	MaxRSSPeakMiB   float64           `json:"max_rss_peak_mib"`
	Checks          constrainedChecks `json:"checks"`
}

func main() {
	cliPath := flag.String("cli", "", "path to familyvault CLI binary (built with CGO_ENABLED=0 if empty)")
	mode := flag.String("mode", "full", "benchmark mode: full or constrained")
	samples := flag.Int("samples", benchSamplesDefault, "measured samples per CLI operation (full mode)")
	warmup := flag.Int("warmup", benchWarmupDefault, "warm-up runs per operation")
	jsonPath := flag.String("json", "", "optional path to write full JSON results")
	opTimeout := flag.Duration("op-timeout", 180*time.Second, "timeout per CLI operation")
	flag.Parse()

	if *samples < 1 || *warmup < 0 {
		fmt.Fprintln(os.Stderr, "error: samples must be >=1 and warmup >=0")
		os.Exit(2)
	}
	cleanup, bin, err := resolveCLI(*cliPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer cleanup()

	loadBefore := readLoadAvg()
	env, err := collectEnv(bin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: collect environment: %v\n", err)
		os.Exit(1)
	}
	env.LoadAvgBefore = loadBefore
	env.CgroupBefore = readCgroupMemory()

	exitCode := 0
	switch *mode {
	case "full":
		if !platformPTYSupported() {
			fmt.Fprintln(os.Stderr, "error: full CLI benchmark requires Linux PTY support")
			os.Exit(1)
		}
		res, err := runFull(bin, *samples, *warmup, *opTimeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		res.Env = env
		res.Env.LoadAvgAfter = readLoadAvg()
		printFull(res)
		if *jsonPath != "" {
			if err := writeJSON(*jsonPath, res); err != nil {
				fmt.Fprintf(os.Stderr, "error: write json: %v\n", err)
				os.Exit(1)
			}
		}
		if !res.Checks.AllPass {
			exitCode = 1
		}
	case "constrained":
		if !platformPTYSupported() {
			fmt.Fprintln(os.Stderr, "error: constrained CLI benchmark requires Linux PTY support")
			os.Exit(1)
		}
		res, err := runConstrained(bin, *warmup, *opTimeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		res.Env = env
		res.Env.LoadAvgAfter = readLoadAvg()
		res.CgroupAfter = readCgroupMemory()
		printConstrained(res)
		if *jsonPath != "" {
			if err := writeJSON(*jsonPath, res); err != nil {
				fmt.Fprintf(os.Stderr, "error: write json: %v\n", err)
				os.Exit(1)
			}
		}
		if !res.Checks.AllPass {
			exitCode = 1
		}
	default:
		fmt.Fprintf(os.Stderr, "error: unknown mode %q (want full or constrained)\n", *mode)
		exitCode = 2
	}
	os.Exit(exitCode)
}

func resolveCLI(path string) (func(), string, error) {
	if path != "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return func() {}, "", err
		}
		if _, err := os.Stat(abs); err != nil {
			return func() {}, "", fmt.Errorf("cli binary %s: %w", abs, err)
		}
		return func() {}, abs, nil
	}
	dir, err := os.MkdirTemp("", "familyvault-bench-cli-")
	if err != nil {
		return func() {}, "", err
	}
	bin := filepath.Join(dir, "familyvault")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/familyvault")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(dir)
		return func() {}, "", fmt.Errorf("build familyvault CLI: %w: %s", err, out)
	}
	return func() { _ = os.RemoveAll(dir) }, bin, nil
}

func collectEnv(cliPath string) (envInfo, error) {
	host, _ := os.Hostname()
	env := envInfo{
		TimestampUTC:  time.Now().UTC().Format(time.RFC3339),
		Hostname:      host,
		OS:            readOSName(),
		Kernel:        runQuiet("uname", "-r"),
		CPUModel:      readCPUModel(),
		LogicalCPUs:   runtime.NumCPU(),
		MemTotalKiB:   readMemInfoField("MemTotal:"),
		SwapTotalKiB:  readMemInfoField("SwapTotal:"),
		GoVersion:     runtime.Version(),
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		BuildSettings: map[string]string{},
		CLIPath:       cliPath,
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			env.BuildSettings[s.Key] = s.Value
		}
	}
	if env.BuildSettings["vcs.revision"] != "" {
		env.GitCommit = env.BuildSettings["vcs.revision"]
	}
	if env.BuildSettings["vcs.modified"] == "true" {
		env.GitDirty = true
	}
	if out, err := exec.Command("git", "rev-parse", "HEAD").Output(); err == nil {
		env.GitCommit = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("git", "status", "--porcelain").Output(); err == nil {
		lines := 0
		for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
			if strings.TrimSpace(line) != "" {
				lines++
			}
		}
		env.GitDirtyLines = lines
		env.GitDirty = lines > 0
	}
	data, err := os.ReadFile(cliPath)
	if err != nil {
		return env, err
	}
	sum := sha256.Sum256(data)
	env.CLISHA256 = hex.EncodeToString(sum[:])
	env.CLISizeBytes = int64(len(data))
	return env, nil
}

func readOSName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return runtime.GOOS
}

func readCPUModel() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "model name") {
			if i := strings.Index(line, ":"); i >= 0 {
				return strings.TrimSpace(line[i+1:])
			}
		}
	}
	return ""
}

func readMemInfoField(field string) int64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, field) {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				var v int64
				if _, err := fmt.Sscanf(fields[1], "%d", &v); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

func readLoadAvg() string {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func runQuiet(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}

func deterministicSecret() []byte {
	b := make([]byte, benchSecretBytes)
	for i := range b {
		b[i] = byte((i*131 + 7) & 0xff)
	}
	return b
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// runOneDerivation performs one real pinned scrypt derivation and clears the
// derived key before returning. The caller invokes runtime.GC() afterwards to
// mirror releaseDerivedKey.
func runOneDerivation(pass, salt []byte) (time.Duration, error) {
	t0 := time.Now()
	key, err := scrypt.Key(pass, salt, vault.ScryptN, vault.ScryptR, vault.ScryptP, vault.ScryptKeyLen)
	d := time.Since(t0)
	if key != nil {
		zeroBytes(key)
	}
	return d, err
}

func runDerivations(warmup, samples int) (derivationResult, error) {
	res := derivationResult{Warmup: warmup, Samples: samples}
	pass := []byte("familyvault benchmark derivation dummy passphrase")
	baseSalt := []byte("fvbench-salt-001")
	if len(baseSalt) != vault.SaltBytes {
		return res, fmt.Errorf("internal: salt len %d", len(baseSalt))
	}
	for i := 0; i < warmup+samples; i++ {
		var salt [vault.SaltBytes]byte
		copy(salt[:], baseSalt)
		salt[len(salt)-1] ^= byte(i)
		d, err := runOneDerivation(pass, salt[:])
		if err != nil {
			return res, fmt.Errorf("scrypt derivation: %w", err)
		}
		// Mirror production releaseDerivedKey: collect, then return unused
		// spans to the OS so consecutive sequential derivations do not retain
		// previous 128 MiB scratch pages.
		runtime.GC()
		debug.FreeOSMemory()
		rss, hwm, ok := readSelfMemory()
		if !ok {
			return res, errors.New("cannot read /proc/self/status memory fields")
		}
		if hwm > res.VmHWMKiB {
			res.VmHWMKiB = hwm
		}
		if i >= warmup {
			res.Seconds = append(res.Seconds, d.Seconds())
			res.PostGCRSSKiB = append(res.PostGCRSSKiB, rss)
		}
	}
	res.P95Seconds = nearestRankP95(res.Seconds)
	res.MaxSeconds = maxFloat(res.Seconds)
	res.MinSeconds = minFloat(res.Seconds)
	res.VmHWMMiB = float64(res.VmHWMKiB) / 1024.0
	if len(res.PostGCRSSKiB) > 0 {
		res.MinPostGCRSSKiB = minInt64(res.PostGCRSSKiB)
		res.MaxPostGCRSSKiB = maxInt64(res.PostGCRSSKiB)
		res.LastPostGCRSSKiB = res.PostGCRSSKiB[len(res.PostGCRSSKiB)-1]
	}
	return res, nil
}

func nearestRankP95(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sorted := append([]float64(nil), vals...)
	sort.Float64s(sorted)
	rank := int(math.Ceil(0.95 * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

func maxFloat(vals []float64) float64 {
	m := 0.0
	for _, v := range vals {
		if v > m {
			m = v
		}
	}
	return m
}

func minFloat(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	m := vals[0]
	for _, v := range vals[1:] {
		if v < m {
			m = v
		}
	}
	return m
}

func minInt64(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	m := vals[0]
	for _, v := range vals[1:] {
		if v < m {
			m = v
		}
	}
	return m
}

func maxInt64(vals []int64) int64 {
	m := int64(0)
	for _, v := range vals {
		if v > m {
			m = v
		}
	}
	return m
}

func maxFloatSlice(vals []float64) float64 {
	m := 0.0
	for _, v := range vals {
		if v > m {
			m = v
		}
	}
	return m
}

func summarizeOp(op string, warmup time.Duration, totals, afterPrompt, rssMiB []float64, maxArtifact int64) opResult {
	res := opResult{
		Operation:              op,
		Samples:                len(totals),
		WarmupSeconds:          warmup.Seconds(),
		TotalSeconds:           totals,
		AfterLastPromptSeconds: afterPrompt,
		P95TotalSeconds:        nearestRankP95(totals),
		MaxTotalSeconds:        maxFloatSlice(totals),
		MinTotalSeconds:        minFloat(totals),
		P95AfterPromptSeconds:  nearestRankP95(afterPrompt),
		MaxAfterPromptSeconds:  maxFloatSlice(afterPrompt),
		MaxRSSAllMiB:           maxFloatSlice(rssMiB),
		MaxRSSMiB:              rssMiB,
		MaxArtifactBytes:       maxArtifact,
	}
	first10 := rssMiB
	if len(first10) > 10 {
		first10 = first10[:10]
	}
	res.MaxRSSFirst10MiB = maxFloatSlice(first10)
	return res
}

func benchmarkPassphrases(prefix string) [3]string {
	return [3]string{
		prefix + " alpha one",
		prefix + " bravo two",
		prefix + " charlie three",
	}
}

func createPrompts(passes [3]string) []cliPrompt {
	var prompts []cliPrompt
	for i := 0; i < 3; i++ {
		member := i + 1
		prompts = append(prompts,
			cliPrompt{Expect: fmt.Sprintf("New passphrase for member %d: ", member), Send: passes[i]},
			cliPrompt{Expect: fmt.Sprintf("Confirm passphrase for member %d: ", member), Send: passes[i]},
		)
	}
	return prompts
}

func unlockPrompts(members []int, passes []string) []cliPrompt {
	var prompts []cliPrompt
	for i, m := range members {
		prompts = append(prompts, cliPrompt{
			Expect: fmt.Sprintf("Passphrase for member %d (attempt 1 of 3): ", m),
			Send:   passes[i],
		})
	}
	return prompts
}

func selfTestPrompts(passes [3]string) []cliPrompt {
	var prompts []cliPrompt
	for i := 0; i < 3; i++ {
		prompts = append(prompts, cliPrompt{
			Expect: fmt.Sprintf("Passphrase for member %d: ", i+1),
			Send:   passes[i],
		})
	}
	return prompts
}

func rotatePrompts(oldPass, newPass [3]string) []cliPrompt {
	prompts := []cliPrompt{
		{Expect: "Passphrase for member 1 (attempt 1 of 3): ", Send: oldPass[0]},
		{Expect: "Passphrase for member 2 (attempt 1 of 3): ", Send: oldPass[1]},
	}
	for i := 0; i < 3; i++ {
		member := i + 1
		prompts = append(prompts,
			cliPrompt{Expect: fmt.Sprintf("New passphrase for member %d: ", member), Send: newPass[i]},
			cliPrompt{Expect: fmt.Sprintf("Confirm passphrase for member %d: ", member), Send: newPass[i]},
		)
	}
	return prompts
}

func threePaths(dir string) [3]string {
	return [3]string{
		filepath.Join(dir, "member1.json"),
		filepath.Join(dir, "member2.json"),
		filepath.Join(dir, "member3.json"),
	}
}

func validateArtifacts(paths [3]string, wantGeneration uint64, wantSecretLen int) (maxSize int64, cipherLen int, err error) {
	for i, p := range paths {
		info, statErr := os.Stat(p)
		if statErr != nil {
			return 0, 0, fmt.Errorf("artifact %d: %w", i+1, statErr)
		}
		if info.Mode().Perm() != 0o600 {
			return 0, 0, fmt.Errorf("artifact %d mode %o want 600", i+1, info.Mode().Perm())
		}
		if info.Size() > maxSize {
			maxSize = info.Size()
		}
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return 0, 0, readErr
		}
		a, parseErr := vault.ParseArtifact(raw)
		if parseErr != nil {
			return 0, 0, fmt.Errorf("artifact %d parse: %w", i+1, parseErr)
		}
		if a.Generation != wantGeneration || a.MemberIndex != i+1 {
			return 0, 0, fmt.Errorf("artifact %d gen/index=%d/%d", i+1, a.Generation, a.MemberIndex)
		}
		if len(a.Payload.Ciphertext) != wantSecretLen+vault.TagBytes {
			return 0, 0, fmt.Errorf("artifact %d ciphertext len %d want %d", i+1, len(a.Payload.Ciphertext), wantSecretLen+vault.TagBytes)
		}
		cipherLen = len(a.Payload.Ciphertext)
	}
	return maxSize, cipherLen, nil
}

func runCreateOnce(bin, secretPath string, outs [3]string, passes [3]string, timeout time.Duration) (cliRunResult, error) {
	args := []string{"create", "--secret", secretPath,
		"--out", outs[0], "--out", outs[1], "--out", outs[2]}
	return runCLI(bin, args, nil, createPrompts(passes), timeout)
}

func requireCLI(r cliRunResult, wantStdout bool, stderrContains ...string) error {
	if r.ExitCode != 0 {
		return fmt.Errorf("exit code %d, stderr=%q", r.ExitCode, r.Stderr)
	}
	if !wantStdout && len(r.Stdout) != 0 {
		return fmt.Errorf("unexpected stdout %d bytes", len(r.Stdout))
	}
	for _, s := range stderrContains {
		if !strings.Contains(r.Stderr, s) {
			return fmt.Errorf("stderr %q missing %q", r.Stderr, s)
		}
	}
	return nil
}

func validateUnlockOutput(r cliRunResult, secretHash [32]byte, secretLen int) error {
	if err := requireCLI(r, true, "Advisory: consider rotating after recovery"); err != nil {
		return err
	}
	if len(r.Stdout) != secretLen {
		return fmt.Errorf("unlock stdout len %d want %d", len(r.Stdout), secretLen)
	}
	sum := sha256.Sum256(r.Stdout)
	if sum != secretHash {
		return errors.New("unlock stdout does not match original secret bytes")
	}
	return nil
}

func runFull(bin string, samples, warmup int, timeout time.Duration) (fullResult, error) {
	res := fullResult{}
	root, err := os.MkdirTemp("", "familyvault-bench-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(root)

	// 1. Per-derivation microbenchmark and inter-derivation GC/RSS tracking.
	deriv, err := runDerivations(warmup, samples)
	if err != nil {
		return res, err
	}
	res.Derivation = deriv

	secret := deterministicSecret()
	secretHash := sha256.Sum256(secret)
	secretPath := filepath.Join(root, "secret-1mib.bin")
	if err := os.WriteFile(secretPath, secret, 0o600); err != nil {
		return res, err
	}
	createPass := benchmarkPassphrases("benchmark create phrase")
	rotatePass := benchmarkPassphrases("benchmark rotated phrase")

	// Fixture create doubles as the create warm-up and published 1 MiB set.
	fixtureDir := filepath.Join(root, "fixture")
	if err := os.Mkdir(fixtureDir, 0o700); err != nil {
		return res, err
	}
	fixtureOut := threePaths(fixtureDir)
	warmStart := time.Now()
	warmRun, err := runCreateOnce(bin, secretPath, fixtureOut, createPass, timeout)
	if err != nil {
		return res, fmt.Errorf("create warmup: %w", err)
	}
	if err := requireCLI(warmRun, false, "Created vault generation 1: wrote 3 member artifacts."); err != nil {
		return res, fmt.Errorf("create warmup: %w", err)
	}
	createWarmup := time.Since(warmStart)
	fixtureMaxSize, fixtureCipherLen, err := validateArtifacts(fixtureOut, 1, benchSecretBytes)
	if err != nil {
		return res, fmt.Errorf("fixture artifacts: %w", err)
	}
	fixtureBytes := make([][]byte, 3)
	for i, p := range fixtureOut {
		b, err := os.ReadFile(p)
		if err != nil {
			return res, err
		}
		fixtureBytes[i] = b
	}

	// 2. Create: warm-up already completed above; run measured samples.
	var createTotals, createAfter, createRSS []float64
	maxArtifactSize := fixtureMaxSize
	for i := 0; i < samples; i++ {
		dir := filepath.Join(root, fmt.Sprintf("create-%02d", i))
		if err := os.Mkdir(dir, 0o700); err != nil {
			return res, err
		}
		outs := threePaths(dir)
		r, err := runCreateOnce(bin, secretPath, outs, createPass, timeout)
		if err != nil {
			return res, fmt.Errorf("create sample %d: %w", i+1, err)
		}
		if err := requireCLI(r, false, "Created vault generation 1: wrote 3 member artifacts."); err != nil {
			return res, fmt.Errorf("create sample %d: %w", i+1, err)
		}
		maxSize, _, err := validateArtifacts(outs, 1, benchSecretBytes)
		if err != nil {
			return res, fmt.Errorf("create sample %d artifacts: %w", i+1, err)
		}
		if maxSize > maxArtifactSize {
			maxArtifactSize = maxSize
		}
		createTotals = append(createTotals, r.Total.Seconds())
		createAfter = append(createAfter, r.AfterLastPrompt.Seconds())
		createRSS = append(createRSS, float64(r.MaxRSSKiB)/1024.0)
		_ = os.RemoveAll(dir)
	}
	res.Create = summarizeOp("create", createWarmup, createTotals, createAfter, createRSS, maxArtifactSize)

	// 3. Unlock pair 1-2 (fixture).
	var unlockTotals, unlockAfter, unlockRSS []float64
	unlockArgs := []string{"unlock", "--artifact", fixtureOut[0], "--artifact", fixtureOut[1]}
	unlockP := unlockPrompts([]int{1, 2}, []string{createPass[0], createPass[1]})
	warmStart = time.Now()
	wr, err := runCLI(bin, unlockArgs, nil, unlockP, timeout)
	if err != nil {
		return res, fmt.Errorf("unlock warmup: %w", err)
	}
	if err := validateUnlockOutput(wr, secretHash, benchSecretBytes); err != nil {
		return res, fmt.Errorf("unlock warmup: %w", err)
	}
	unlockWarmup := time.Since(warmStart)
	unlockExact := true
	for i := 0; i < samples; i++ {
		r, err := runCLI(bin, unlockArgs, nil, unlockP, timeout)
		if err != nil {
			return res, fmt.Errorf("unlock sample %d: %w", i+1, err)
		}
		if err := validateUnlockOutput(r, secretHash, benchSecretBytes); err != nil {
			unlockExact = false
			return res, fmt.Errorf("unlock sample %d: %w", i+1, err)
		}
		unlockTotals = append(unlockTotals, r.Total.Seconds())
		unlockAfter = append(unlockAfter, r.AfterLastPrompt.Seconds())
		unlockRSS = append(unlockRSS, float64(r.MaxRSSKiB)/1024.0)
	}
	res.Unlock = summarizeOp("unlock", unlockWarmup, unlockTotals, unlockAfter, unlockRSS, fixtureMaxSize)

	// 4. Selftest all three fixture artifacts (permuted order).
	selfArgs := []string{"selftest", "--artifact", fixtureOut[2], "--artifact", fixtureOut[0], "--artifact", fixtureOut[1]}
	selfP := selfTestPrompts(createPass)
	warmStart = time.Now()
	wr, err = runCLI(bin, selfArgs, nil, selfP, timeout)
	if err != nil {
		return res, fmt.Errorf("selftest warmup: %w", err)
	}
	if err := requireCLI(wr, false, "pair 1-2: pass", "pair 1-3: pass", "pair 2-3: pass", "selftest: all 3 pairs passed."); err != nil {
		return res, fmt.Errorf("selftest warmup: %w", err)
	}
	selfWarmup := time.Since(warmStart)
	var selfTotals, selfAfter, selfRSS []float64
	for i := 0; i < samples; i++ {
		r, err := runCLI(bin, selfArgs, nil, selfP, timeout)
		if err != nil {
			return res, fmt.Errorf("selftest sample %d: %w", i+1, err)
		}
		if err := requireCLI(r, false, "pair 1-2: pass", "pair 1-3: pass", "pair 2-3: pass", "selftest: all 3 pairs passed."); err != nil {
			return res, fmt.Errorf("selftest sample %d: %w", i+1, err)
		}
		selfTotals = append(selfTotals, r.Total.Seconds())
		selfAfter = append(selfAfter, r.AfterLastPrompt.Seconds())
		selfRSS = append(selfRSS, float64(r.MaxRSSKiB)/1024.0)
	}
	res.SelfTest = summarizeOp("selftest", selfWarmup, selfTotals, selfAfter, selfRSS, fixtureMaxSize)

	// 5. Rotate fixture pair 1-2 to fresh generation-2 outputs.
	rotP := rotatePrompts(createPass, rotatePass)
	var rotateTotals, rotateAfter, rotateRSS []float64
	runRotateSample := func(dir string) (cliRunResult, error) {
		outs := threePaths(dir)
		args := []string{"rotate", "--artifact", fixtureOut[0], "--artifact", fixtureOut[1],
			"--out", outs[0], "--out", outs[1], "--out", outs[2]}
		r, err := runCLI(bin, args, nil, rotP, timeout)
		if err != nil {
			return r, err
		}
		if err := requireCLI(r, false, "Rotation reminder:", "Rotated vault generation 2: wrote 3 member artifacts; old artifacts were not modified.", "Advisory: consider rotating after recovery"); err != nil {
			return r, err
		}
		maxSize, _, err := validateArtifacts(outs, 2, benchSecretBytes)
		if err != nil {
			return r, err
		}
		if int64(maxSize) > maxArtifactSize {
			maxArtifactSize = int64(maxSize)
		}
		return r, nil
	}
	warmDir := filepath.Join(root, "rotate-warmup")
	if err := os.Mkdir(warmDir, 0o700); err != nil {
		return res, err
	}
	warmStart = time.Now()
	wr, err = runRotateSample(warmDir)
	if err != nil {
		return res, fmt.Errorf("rotate warmup: %w", err)
	}
	rotateWarmup := time.Since(warmStart)
	_ = os.RemoveAll(warmDir)
	for i := 0; i < samples; i++ {
		dir := filepath.Join(root, fmt.Sprintf("rotate-%02d", i))
		if err := os.Mkdir(dir, 0o700); err != nil {
			return res, err
		}
		r, err := runRotateSample(dir)
		if err != nil {
			return res, fmt.Errorf("rotate sample %d: %w", i+1, err)
		}
		rotateTotals = append(rotateTotals, r.Total.Seconds())
		rotateAfter = append(rotateAfter, r.AfterLastPrompt.Seconds())
		rotateRSS = append(rotateRSS, float64(r.MaxRSSKiB)/1024.0)
		_ = os.RemoveAll(dir)
	}
	res.Rotate = summarizeOp("rotate", rotateWarmup, rotateTotals, rotateAfter, rotateRSS, maxArtifactSize)
	// Ensure old fixture artifacts were never modified by rotations.
	for i, p := range fixtureOut {
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, fixtureBytes[i]) {
			return res, fmt.Errorf("old fixture artifact %d changed during rotation benchmark", i+1)
		}
	}

	// 6. Growth boundary: 1 MiB + 1 must be rejected before any prompt/encryption
	// with zero output paths created.
	growth := growthResult{
		OneMiBCreateSucceeded:    true,
		OneMiBUnlockExact:        unlockExact,
		CiphertextBytes:          fixtureCipherLen,
		ExpectedCiphertextBytes:  benchSecretBytes + vault.TagBytes,
		MaxArtifactBytes:         maxArtifactSize,
		TargetArtifactBytes:      artifactTargetBytes,
		FormatMaxArtifactBytes:   vault.MaxArtifactBytes,
		ArtifactSizeWithinTarget: maxArtifactSize <= artifactTargetBytes,
		ArtifactSizeWithinFormat: maxArtifactSize <= vault.MaxArtifactBytes,
	}
	overDir := filepath.Join(root, "overlimit")
	if err := os.Mkdir(overDir, 0o700); err != nil {
		return res, err
	}
	overSecret := append(deterministicSecret(), 0x5a)
	overSecretPath := filepath.Join(root, "secret-1mib-plus-1.bin")
	if err := os.WriteFile(overSecretPath, overSecret, 0o600); err != nil {
		return res, err
	}
	overOut := threePaths(overDir)
	overArgs := []string{"create", "--secret", overSecretPath,
		"--out", overOut[0], "--out", overOut[1], "--out", overOut[2]}
	overRun, err := runCLI(bin, overArgs, nil, nil, 30*time.Second)
	if err != nil {
		return res, fmt.Errorf("over-limit rejection run: %w", err)
	}
	zeroFiles := true
	for _, p := range overOut {
		if _, statErr := os.Lstat(p); statErr == nil {
			zeroFiles = false
		}
	}
	entries, _ := os.ReadDir(overDir)
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".familyvault-") && strings.HasSuffix(name, ".tmp") {
			zeroFiles = false
		}
	}
	growth.OverLimitFileRejected = overRun.ExitCode != 0 && len(overRun.Stdout) == 0 && strings.Contains(overRun.Stderr, "1048576")
	growth.OverLimitFileExitCode = overRun.ExitCode
	growth.OverLimitFileZeroFiles = zeroFiles
	growth.OverLimitFileZeroPrompts = overRun.TTYLen == 0
	growth.OverLimitFileError = strings.TrimSpace(overRun.Stderr)
	res.Growth = growth

	// Checks against targets.
	checks := throughputChecks{
		UnlockP95Pass: res.Unlock.P95TotalSeconds <= unlockP95TargetSeconds,
		UnlockMaxPass: res.Unlock.MaxTotalSeconds <= unlockMaxTargetSeconds,
		CreateP95Pass: res.Create.P95TotalSeconds <= createP95TargetSeconds,
		CreateMaxPass: res.Create.MaxTotalSeconds <= createMaxTargetSeconds,
		RotateP95Pass: res.Rotate.P95TotalSeconds <= rotateP95TargetSeconds,
		RotateMaxPass: res.Rotate.MaxTotalSeconds <= rotateMaxTargetSeconds,
		PeakRSSPass:   maxOfFloat(res.Create.MaxRSSFirst10MiB, res.Unlock.MaxRSSFirst10MiB) <= peakRSSTargetMiB,
		ArtifactPass:  growth.ArtifactSizeWithinTarget && growth.ArtifactSizeWithinFormat,
		GrowthPass: growth.OneMiBCreateSucceeded && growth.OneMiBUnlockExact &&
			growth.CiphertextBytes == growth.ExpectedCiphertextBytes &&
			growth.OverLimitFileRejected && growth.OverLimitFileZeroFiles && growth.OverLimitFileZeroPrompts,
	}
	checks.AllPass = checks.UnlockP95Pass && checks.UnlockMaxPass && checks.CreateP95Pass && checks.CreateMaxPass &&
		checks.RotateP95Pass && checks.RotateMaxPass && checks.PeakRSSPass && checks.ArtifactPass && checks.GrowthPass
	res.Checks = checks
	return res, nil
}

func runConstrained(bin string, warmup int, timeout time.Duration) (constrainedResult, error) {
	res := constrainedResult{}
	root, err := os.MkdirTemp("", "familyvault-bench-constrained-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(root)

	deriv, err := runDerivations(warmup, benchConstrainedRuns)
	if err != nil {
		return res, err
	}
	res.Derivation = deriv

	secret := deterministicSecret()
	secretHash := sha256.Sum256(secret)
	secretPath := filepath.Join(root, "secret-1mib.bin")
	if err := os.WriteFile(secretPath, secret, 0o600); err != nil {
		return res, err
	}
	passes := benchmarkPassphrases("constrained benchmark phrase")
	dir := filepath.Join(root, "artifacts")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return res, err
	}
	outs := threePaths(dir)
	cr, err := runCreateOnce(bin, secretPath, outs, passes, timeout)
	if err != nil {
		return res, err
	}
	if err := requireCLI(cr, false, "Created vault generation 1: wrote 3 member artifacts."); err != nil {
		return res, fmt.Errorf("constrained create: %w", err)
	}
	maxSize, cipherLen, err := validateArtifacts(outs, 1, benchSecretBytes)
	if err != nil {
		return res, fmt.Errorf("constrained create artifacts: %w", err)
	}
	if cipherLen != benchSecretBytes+vault.TagBytes {
		return res, fmt.Errorf("constrained ciphertext len %d", cipherLen)
	}
	res.Create = summarizeOp("create", 0, []float64{cr.Total.Seconds()}, []float64{cr.AfterLastPrompt.Seconds()}, []float64{float64(cr.MaxRSSKiB) / 1024.0}, maxSize)

	unlockArgs := []string{"unlock", "--artifact", outs[0], "--artifact", outs[1]}
	ur, err := runCLI(bin, unlockArgs, nil, unlockPrompts([]int{1, 2}, []string{passes[0], passes[1]}), timeout)
	if err != nil {
		return res, err
	}
	if err := validateUnlockOutput(ur, secretHash, benchSecretBytes); err != nil {
		return res, fmt.Errorf("constrained unlock: %w", err)
	}
	res.Unlock = summarizeOp("unlock", 0, []float64{ur.Total.Seconds()}, []float64{ur.AfterLastPrompt.Seconds()}, []float64{float64(ur.MaxRSSKiB) / 1024.0}, maxSize)

	cgAfter := readCgroupMemory()
	res.CgroupAfter = cgAfter
	res.MaxRSSCreateMiB = res.Create.MaxRSSFirst10MiB
	res.MaxRSSUnlockMiB = res.Unlock.MaxRSSFirst10MiB
	peak := maxOfFloat(res.MaxRSSCreateMiB, res.MaxRSSUnlockMiB)
	if deriv.VmHWMMiB > peak {
		peak = deriv.VmHWMMiB
	}
	// The cgroup memory.peak includes the parent harness plus any child CLI
	// process; use it as a conservative envelope when available.
	if cgAfter.MemoryPeakMiB > peak {
		peak = cgAfter.MemoryPeakMiB
	}
	res.MaxRSSPeakMiB = peak
	// If the process survived to this point with no CLI failures, no OOM kill
	// occurred. The cgroup memory.events oom_kill counter (when readable) must
	// also be zero.
	noOOM := cgAfter.OOMKillEvents == 0
	checks := constrainedChecks{
		DerivationP95Pass: deriv.P95Seconds <= oldestP95TargetSeconds,
		CreateLatencyPass: res.Create.MaxTotalSeconds <= oldestCreateMaxSeconds,
		PeakRSSPass:       peak <= oldestRSSMaxMiB,
		NoOOM:             noOOM,
	}
	checks.AllPass = checks.DerivationP95Pass && checks.CreateLatencyPass && checks.PeakRSSPass && checks.NoOOM
	res.Checks = checks
	return res, nil
}

func maxOfFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func printEnv(e envInfo) {
	fmt.Println("== Environment ==")
	fmt.Printf("date_utc: %s\n", e.TimestampUTC)
	fmt.Printf("hostname: %s\n", e.Hostname)
	fmt.Printf("os: %s\n", e.OS)
	fmt.Printf("kernel: %s\n", e.Kernel)
	fmt.Printf("cpu_model: %s\n", e.CPUModel)
	fmt.Printf("logical_cpus: %d\n", e.LogicalCPUs)
	fmt.Printf("mem_total_kib: %d (%.2f GiB)\n", e.MemTotalKiB, float64(e.MemTotalKiB)/1024/1024)
	fmt.Printf("swap_total_kib: %d (%.2f GiB)\n", e.SwapTotalKiB, float64(e.SwapTotalKiB)/1024/1024)
	fmt.Printf("go_version: %s\n", e.GoVersion)
	fmt.Printf("goos/goarch: %s/%s\n", e.GOOS, e.GOARCH)
	fmt.Printf("git_commit: %s\n", e.GitCommit)
	fmt.Printf("git_dirty: %v (porcelain lines=%d)\n", e.GitDirty, e.GitDirtyLines)
	fmt.Printf("cli_path: %s\n", e.CLIPath)
	fmt.Printf("cli_sha256: %s\n", e.CLISHA256)
	fmt.Printf("cli_size_bytes: %d\n", e.CLISizeBytes)
	fmt.Printf("loadavg_before: %s\n", e.LoadAvgBefore)
	fmt.Printf("loadavg_after: %s\n", e.LoadAvgAfter)
	fmt.Printf("build_settings:\n")
	keys := make([]string, 0, len(e.BuildSettings))
	for k := range e.BuildSettings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %s=%s\n", k, e.BuildSettings[k])
	}
	if e.CgroupBefore.MemoryMaxRaw != "" {
		fmt.Printf("cgroup_before: path=%s memory.max=%s swap.max=%s\n", e.CgroupBefore.Path, e.CgroupBefore.MemoryMaxRaw, e.CgroupBefore.SwapMaxRaw)
	}
}

func printDerivation(d derivationResult) {
	fmt.Println("\n== Sequential scrypt derivations (N=131072 r=8 p=1 keyLen=32) ==")
	fmt.Printf("warmup=%d samples=%d min=%.6fs p95_nearest_rank=%.6fs max=%.6fs\n",
		d.Warmup, d.Samples, d.MinSeconds, d.P95Seconds, d.MaxSeconds)
	fmt.Printf("post-GC RSS (KiB): min=%d max=%d last=%d; process VmHWM=%d KiB (%.2f MiB)\n",
		d.MinPostGCRSSKiB, d.MaxPostGCRSSKiB, d.LastPostGCRSSKiB, d.VmHWMKiB, d.VmHWMMiB)
	fmt.Printf("post-GC RSS sequence (KiB): %v\n", d.PostGCRSSKiB)
}

func printOp(o opResult) {
	fmt.Printf("\n== %s (warmup=1, samples=%d) ==\n", o.Operation, o.Samples)
	fmt.Printf("total wall-clock: p95_nearest_rank=%.6fs max=%.6fs min=%.6fs\n",
		o.P95TotalSeconds, o.MaxTotalSeconds, o.MinTotalSeconds)
	fmt.Printf("after-last-prompt: p95_nearest_rank=%.6fs max=%.6fs\n",
		o.P95AfterPromptSeconds, o.MaxAfterPromptSeconds)
	fmt.Printf("peak RSS: first10_max=%.2f MiB all_max=%.2f MiB\n", o.MaxRSSFirst10MiB, o.MaxRSSAllMiB)
	if o.MaxArtifactBytes > 0 {
		fmt.Printf("max artifact size: %d bytes\n", o.MaxArtifactBytes)
	}
}

func printFull(r fullResult) {
	printEnv(r.Env)
	printDerivation(r.Derivation)
	printOp(r.Create)
	printOp(r.Unlock)
	printOp(r.Rotate)
	printOp(r.SelfTest)
	g := r.Growth
	fmt.Println("\n== 1 MiB growth/size boundary ==")
	fmt.Printf("1MiB create succeeded=%v unlock exact bytes=%v ciphertext=%d expected=%d\n",
		g.OneMiBCreateSucceeded, g.OneMiBUnlockExact, g.CiphertextBytes, g.ExpectedCiphertextBytes)
	fmt.Printf("max artifact size=%d bytes (%.2f MiB); target <=%d bytes (1.5 MiB)=%v; format max <=%d bytes (2 MiB)=%v\n",
		g.MaxArtifactBytes, float64(g.MaxArtifactBytes)/1048576.0, g.TargetArtifactBytes, g.ArtifactSizeWithinTarget, g.FormatMaxArtifactBytes, g.ArtifactSizeWithinFormat)
	fmt.Printf("1MiB+1 rejected=%v exit=%d zero_files=%v zero_prompts=%v error=%q\n",
		g.OverLimitFileRejected, g.OverLimitFileExitCode, g.OverLimitFileZeroFiles, g.OverLimitFileZeroPrompts, g.OverLimitFileError)
	printThroughputChecks(r)
}

func printThroughputChecks(r fullResult) {
	c := r.Checks
	fmt.Println("\n== Target checks ==")
	fmt.Printf("TGT-01 unlock p95 %.3fs <= %.1fs: %v; max %.3fs <= %.1fs: %v\n",
		r.Unlock.P95TotalSeconds, unlockP95TargetSeconds, c.UnlockP95Pass, r.Unlock.MaxTotalSeconds, unlockMaxTargetSeconds, c.UnlockMaxPass)
	fmt.Printf("TGT-02 create p95 %.3fs <= %.1fs: %v; max %.3fs <= %.1fs: %v\n",
		r.Create.P95TotalSeconds, createP95TargetSeconds, c.CreateP95Pass, r.Create.MaxTotalSeconds, createMaxTargetSeconds, c.CreateMaxPass)
	fmt.Printf("TGT-02b rotate p95 %.3fs <= %.1fs: %v; max %.3fs <= %.1fs: %v\n",
		r.Rotate.P95TotalSeconds, rotateP95TargetSeconds, c.RotateP95Pass, r.Rotate.MaxTotalSeconds, rotateMaxTargetSeconds, c.RotateMaxPass)
	fmt.Printf("TGT-03 peak RSS first10 max(create=%.2f, unlock=%.2f) MiB <= %.1f MiB: %v\n",
		r.Create.MaxRSSFirst10MiB, r.Unlock.MaxRSSFirst10MiB, peakRSSTargetMiB, c.PeakRSSPass)
	fmt.Printf("TGT-04 artifact size <= 1.5 MiB target and <= 2 MiB format max: %v\n", c.ArtifactPass)
	fmt.Printf("QAS-GROWTH-01 1 MiB growth/size boundary: %v\n", c.GrowthPass)
	fmt.Printf("ALL_PASS=%v\n", c.AllPass)
}

func printConstrained(r constrainedResult) {
	printEnv(r.Env)
	fmt.Println("\n== Constrained memory cgroup ==")
	fmt.Printf("cgroup_before: path=%s memory.max=%s (%d bytes, %.1f MiB) swap.max=%s (%s)\n",
		r.Env.CgroupBefore.Path, r.Env.CgroupBefore.MemoryMaxRaw, r.Env.CgroupBefore.MemoryMaxBytes,
		r.Env.CgroupBefore.MemoryMaxMiB, r.Env.CgroupBefore.SwapMaxRaw, r.Env.CgroupBefore.SwapMaxRaw)
	fmt.Printf("cgroup_after: memory.peak=%d bytes (%.2f MiB) oom_kill_events=%d\n",
		r.CgroupAfter.MemoryPeakBytes, r.CgroupAfter.MemoryPeakMiB, r.CgroupAfter.OOMKillEvents)
	printDerivation(r.Derivation)
	printOp(r.Create)
	printOp(r.Unlock)
	fmt.Printf("\nPeak RSS summary: create=%.2f MiB unlock=%.2f MiB derivation_vmhwm=%.2f MiB peak=%.2f MiB <= %.1f MiB\n",
		r.MaxRSSCreateMiB, r.MaxRSSUnlockMiB, r.Derivation.VmHWMMiB, r.MaxRSSPeakMiB, oldestRSSMaxMiB)
	c := r.Checks
	fmt.Println("\n== Constrained target checks ==")
	fmt.Printf("TGT-06 derivation p95 %.3fs <= %.1fs: %v\n", r.Derivation.P95Seconds, oldestP95TargetSeconds, c.DerivationP95Pass)
	fmt.Printf("AD-003 create max %.3fs <= %.1fs: %v\n", r.Create.MaxTotalSeconds, oldestCreateMaxSeconds, c.CreateLatencyPass)
	fmt.Printf("TGT-06/QAS-PERF-04 peak RSS %.2f MiB <= %.1f MiB: %v\n", r.MaxRSSPeakMiB, oldestRSSMaxMiB, c.PeakRSSPass)
	fmt.Printf("no OOM (process survived; cgroup oom_kill=0): %v\n", c.NoOOM)
	fmt.Printf("ALL_PASS=%v\n", c.AllPass)
}

//go:build !linux

package main

import (
	"errors"
	"time"
)

func platformPTYSupported() bool { return false }

func runCLI(bin string, args []string, stdin []byte, prompts []cliPrompt, timeout time.Duration) (cliRunResult, error) {
	return cliRunResult{}, errors.New("CLI PTY benchmark is supported on Linux only")
}

func readSelfMemory() (rssKiB, hwmKiB int64, ok bool) {
	return 0, 0, false
}

func readCgroupMemory() cgroupInfo {
	return cgroupInfo{}
}

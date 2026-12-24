//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

func platformPTYSupported() bool { return true }

type ptyReader struct {
	master *os.File
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
	done   chan struct{}
}

func newPTYReader(master *os.File) *ptyReader {
	r := &ptyReader{
		master: master,
		notify: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	go func() {
		defer close(r.done)
		tmp := make([]byte, 4096)
		for {
			n, err := master.Read(tmp)
			if n > 0 {
				r.mu.Lock()
				r.buf.Write(tmp[:n])
				r.mu.Unlock()
				select {
				case r.notify <- struct{}{}:
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return r
}

func (r *ptyReader) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.buf.Bytes()...)
}

func (r *ptyReader) len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Len()
}

func (r *ptyReader) contains(substr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Contains(r.buf.Bytes(), []byte(substr))
}

func openPTY() (*os.File, string, error) {
	fd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, "", fmt.Errorf("open /dev/ptmx: %w", err)
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCSPTLCK), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		syscall.Close(fd)
		return nil, "", fmt.Errorf("TIOCSPTLCK: %v", errno)
	}
	var ptn uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCGPTN), uintptr(unsafe.Pointer(&ptn))); errno != 0 {
		syscall.Close(fd)
		return nil, "", fmt.Errorf("TIOCGPTN: %v", errno)
	}
	return os.NewFile(uintptr(fd), "ptmx"), fmt.Sprintf("/dev/pts/%d", ptn), nil
}

func openSlave(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("open slave %s: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

type waitHolder struct {
	ch       chan error
	done     bool
	err      error
	proc     *os.Process
	waitTime time.Duration
}

func (w *waitHolder) wait() error {
	if w.done {
		return nil
	}
	timer := time.NewTimer(w.waitTime)
	defer timer.Stop()
	select {
	case w.err = <-w.ch:
		w.done = true
		return nil
	case <-timer.C:
		_ = w.proc.Kill()
		w.err = <-w.ch
		w.done = true
		return fmt.Errorf("timed out after %s", w.waitTime)
	}
}

// runCLI starts the CLI with a pseudo-terminal as controlling terminal (fd 3),
// drives the expected prompt sequence, and returns wall-clock timings and child
// peak RSS from wait4 rusage (Maxrss KiB on Linux).
func runCLI(bin string, args []string, stdin []byte, prompts []cliPrompt, timeout time.Duration) (cliRunResult, error) {
	var res cliRunResult
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	master, slavePath, err := openPTY()
	if err != nil {
		return res, err
	}
	defer master.Close()
	slave, err := openSlave(slavePath)
	if err != nil {
		return res, err
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd := exec.Command(bin, args...)
	cmd.ExtraFiles = []*os.File{slave}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	start := time.Now()
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		return res, fmt.Errorf("start CLI: %w", err)
	}
	_ = slave.Close()
	reader := newPTYReader(master)
	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()
	wait := &waitHolder{ch: exitCh, proc: cmd.Process, waitTime: timeout}

	var afterLast time.Time
	for i, pr := range prompts {
		deadline := time.NewTimer(timeout)
		for {
			if reader.contains(pr.Expect) {
				deadline.Stop()
				break
			}
			select {
			case <-reader.notify:
			case werr := <-exitCh:
				wait.done = true
				wait.err = werr
				deadline.Stop()
				res.Total = time.Since(start)
				res.ExitCode = exitCodeOf(werr)
				res.Stdout = append([]byte(nil), stdoutBuf.Bytes()...)
				res.Stderr = stderrBuf.String()
				res.TTYLen = reader.len()
				return res, fmt.Errorf("process exited before prompt %d (%q): exit=%d stderr=%q", i+1, pr.Expect, res.ExitCode, res.Stderr)
			case <-deadline.C:
				_ = cmd.Process.Kill()
				wait.err = <-exitCh
				wait.done = true
				res.Total = time.Since(start)
				res.ExitCode = exitCodeOf(wait.err)
				res.Stderr = stderrBuf.String()
				return res, fmt.Errorf("timed out waiting for prompt %d (%q); stderr=%q", i+1, pr.Expect, res.Stderr)
			}
		}
		if _, err := io.WriteString(master, pr.Send+"\n"); err != nil {
			_ = cmd.Process.Kill()
			return res, fmt.Errorf("write prompt response %d: %w", i+1, err)
		}
		if i == len(prompts)-1 {
			afterLast = time.Now()
		}
	}
	if err := wait.wait(); err != nil {
		res.Total = time.Since(start)
		res.ExitCode = exitCodeOf(wait.err)
		res.Stdout = append([]byte(nil), stdoutBuf.Bytes()...)
		res.Stderr = stderrBuf.String()
		return res, err
	}
	end := time.Now()
	res.Total = end.Sub(start)
	if !afterLast.IsZero() {
		res.AfterLastPrompt = end.Sub(afterLast)
	}
	_ = afterLast
	res.ExitCode = exitCodeOf(wait.err)
	res.Stdout = append([]byte(nil), stdoutBuf.Bytes()...)
	res.Stderr = stderrBuf.String()
	if cmd.ProcessState != nil {
		if usage, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok {
			res.MaxRSSKiB = usage.Maxrss
		}
	}
	// Let the PTY reader drain after the child closes its slave side.
	select {
	case <-reader.done:
	case <-time.After(2 * time.Second):
		_ = master.Close()
		<-reader.done
	}
	res.TTYLen = reader.len()
	return res, nil
}

func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

func readSelfMemory() (rssKiB, hwmKiB int64, ok bool) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			rssKiB = parseStatusKB(line)
		case strings.HasPrefix(line, "VmHWM:"):
			hwmKiB = parseStatusKB(line)
		}
	}
	return rssKiB, hwmKiB, hwmKiB > 0
}

func parseStatusKB(line string) int64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	v, _ := strconv.ParseInt(fields[1], 10, 64)
	return v
}

func readCgroupMemory() cgroupInfo {
	var info cgroupInfo
	data, err := os.ReadFile("/proc/self/cgroup")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "0::") {
				info.Path = strings.TrimPrefix(line, "0::")
				break
			}
		}
	}
	if info.Path == "" {
		return info
	}
	base := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(info.Path, "/"))
	info.MemoryMaxRaw = strings.TrimSpace(readFileString(filepath.Join(base, "memory.max")))
	info.SwapMaxRaw = strings.TrimSpace(readFileString(filepath.Join(base, "memory.swap.max")))
	info.MemoryMaxBytes = parseCgroupLimit(info.MemoryMaxRaw)
	if info.MemoryMaxBytes > 0 {
		info.MemoryMaxMiB = float64(info.MemoryMaxBytes) / 1048576.0
	}
	info.SwapMaxBytes = parseCgroupLimit(info.SwapMaxRaw)
	info.MemoryPeakBytes = parseInt64Trim(readFileString(filepath.Join(base, "memory.peak")))
	info.MemoryPeakMiB = float64(info.MemoryPeakBytes) / 1048576.0
	if events := readFileString(filepath.Join(base, "memory.events")); events != "" {
		for _, line := range strings.Split(events, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "oom_kill" {
				info.OOMKillEvents = parseInt64Trim(fields[1])
			}
		}
	}
	return info
}

func readFileString(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func parseCgroupLimit(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" || s == "max" {
		return -1
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return -1
	}
	return v
}

func parseInt64Trim(s string) int64 {
	v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return v
}

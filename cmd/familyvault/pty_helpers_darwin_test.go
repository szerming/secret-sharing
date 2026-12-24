//go:build darwin

package main

import (
	"os"
	"syscall"
	"testing"
	"unsafe"
)

// openPTY opens a macOS pseudo-terminal via /dev/ptmx and the
// TIOCPTYGRANT/TIOCPTYUNLK/TIOCPTYGNAME ioctls. It is compile-checked on
// darwin/arm64 here and executed by the macOS CI job.
func openPTY(t *testing.T) (*os.File, string) {
	t.Helper()
	fd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("cannot open /dev/ptmx: %v", err)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCPTYGRANT), 0); errno != 0 {
		syscall.Close(fd)
		t.Skipf("TIOCPTYGRANT: %v", errno)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCPTYUNLK), 0); errno != 0 {
		syscall.Close(fd)
		t.Fatalf("TIOCPTYUNLK: %v", errno)
	}
	var name [128]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCPTYGNAME), uintptr(unsafe.Pointer(&name[0]))); errno != 0 {
		syscall.Close(fd)
		t.Fatalf("TIOCPTYGNAME: %v", errno)
	}
	n := 0
	for n < len(name) && name[n] != 0 {
		n++
	}
	slavePath := string(name[:n])
	if slavePath == "" {
		syscall.Close(fd)
		t.Fatal("TIOCPTYGNAME returned empty slave path")
	}
	return os.NewFile(uintptr(fd), "ptmx"), slavePath
}

func disableOutputProcessing(t *testing.T, f *os.File) {
	t.Helper()
	var tio syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&tio))); errno != 0 {
		t.Fatalf("TIOCGETA: %v", errno)
	}
	tio.Oflag &^= 0x1 // OPOST
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCSETA), uintptr(unsafe.Pointer(&tio))); errno != 0 {
		t.Fatalf("TIOCSETA: %v", errno)
	}
}

func slaveEchoEnabled(t *testing.T, slavePath string) bool {
	t.Helper()
	f := openSlave(t, slavePath)
	defer f.Close()
	var tio syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&tio))); errno != 0 {
		t.Fatalf("TIOCGETA: %v", errno)
	}
	return tio.Lflag&syscall.ECHO != 0
}

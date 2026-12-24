//go:build darwin

package termui

import (
	"os"
	"syscall"
	"testing"
	"unsafe"
)

// openTestPTY opens a macOS pseudo-terminal via /dev/ptmx and the
// TIOCPTYGRANT/TIOCPTYUNLK/TIOCPTYGNAME ioctls. It compiles on darwin/arm64 and
// runs in the macOS CI job; Linux-local verification cannot execute it.
func openTestPTY(t *testing.T) (master *os.File, slave *os.File) {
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
	slaveFD, err := syscall.Open(slavePath, syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		syscall.Close(fd)
		t.Fatalf("open pty slave %q: %v", slavePath, err)
	}
	master = os.NewFile(uintptr(fd), "ptmx")
	slave = os.NewFile(uintptr(slaveFD), "pts")
	t.Cleanup(func() {
		_ = master.Close()
		_ = slave.Close()
	})
	return master, slave
}

func slaveEcho(t *testing.T, slave *os.File) bool {
	t.Helper()
	var tio syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&tio))); errno != 0 {
		t.Fatalf("TIOCGETA: %v", errno)
	}
	return tio.Lflag&syscall.ECHO != 0
}

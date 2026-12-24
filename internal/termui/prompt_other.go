//go:build !unix && !windows

package termui

import (
	"errors"
	"os"
)

func interruptSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

// Open fails closed on platforms without a controlling-terminal adapter.
func Open() (*TTY, error) {
	return nil, errors.New("controlling terminal prompting is unsupported on this platform")
}

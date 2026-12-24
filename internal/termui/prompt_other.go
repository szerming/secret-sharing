//go:build !unix && !windows

package termui

import (
	"errors"
	"os"
)

type ttyState struct{}

func makeRawState(int) (ttyState, error) {
	return ttyState{}, errors.New("controlling terminal raw mode is unsupported on this platform")
}

func restoreState(int, ttyState) error {
	return errors.New("controlling terminal restore is unsupported on this platform")
}

func interruptSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

func (t *TTY) readRawLine() ([]byte, error) {
	return nil, errors.New("controlling terminal reading is unsupported on this platform")
}

// Open fails closed on platforms without a controlling-terminal adapter.
func Open() (*TTY, error) {
	return nil, errors.New("controlling terminal prompting is unsupported on this platform")
}

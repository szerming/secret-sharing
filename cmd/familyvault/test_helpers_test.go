package main

import (
	"path/filepath"
	"testing"
)

var (
	vecPass1 = "correct horse battery staple one"
	vecPass2 = "correct horse battery staple two"
	vecPass3 = "correct horse battery staple three"
	vecBin   = []byte{0x00, 0x01, 0x02, 'A', 'B', 0x00, 0x0a, 0xff}
)

func threePathsFor(dir string) [3]string {
	return [3]string{
		filepath.Join(dir, "m1.json"),
		filepath.Join(dir, "m2.json"),
		filepath.Join(dir, "m3.json"),
	}
}

func tempThreeOutputs(t *testing.T) [3]string {
	t.Helper()
	return threePathsFor(t.TempDir())
}

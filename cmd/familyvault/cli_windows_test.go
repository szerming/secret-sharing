//go:build windows

package main

import (
	"strings"
	"testing"

	"familyvault/internal/termui"
)

// TestWindowsTermUIAdapterOpenFailsClosedOrClosesCleanly checks that the real
// Windows console opener either obtains CONIN$/CONOUT$ both as terminals and
// closes idempotently, or returns the explicit controlling-console error and
// never falls back to stdin. Full hidden-prompt behavior is covered by the
// termui fake-console unit tests and requires an interactive Windows console
// for manual verification (see docs/cross-platform.md).
func TestWindowsTermUIAdapterOpenFailsClosedOrClosesCleanly(t *testing.T) {
	tty, err := termui.Open()
	if err != nil {
		if !strings.Contains(err.Error(), "CONIN$") && !strings.Contains(err.Error(), "console") {
			t.Fatalf("unexpected Open error (must explain console requirement): %v", err)
		}
		return
	}
	if err := tty.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := tty.Close(); err != nil {
		t.Fatalf("idempotent Close: %v", err)
	}
}

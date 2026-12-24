// Command familyvault is the thin CLI entry point for the family recovery
// vault. Cryptography, parsing, normalization, and policy live in the vault
// package; terminal prompting lives in internal/termui; bounded file handling
// and no-clobber publication live in internal/storage.
package main

import (
	"os"

	"familyvault/internal/storage"
	"familyvault/internal/termui"
)

func main() {
	openTTY := func() (termui.Prompter, error) { return termui.Open() }
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, storage.IsTerminal(os.Stdout), openTTY))
}

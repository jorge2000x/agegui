//go:build linux

package secmem

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestHardenMakesProcessNonDumpable(t *testing.T) {
	if err := Harden(); err != nil {
		t.Fatalf("Harden: %v", err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dumpable != 0 {
		t.Fatalf("PR_GET_DUMPABLE = %d, want 0", dumpable)
	}
}

func TestNewWithPlatformProtections(t *testing.T) {
	b, err := New(64)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	// MADV_DONTDUMP foi aplicado sem erro (protectPages retornou nil em New).
	if !b.Locked() {
		t.Fatal("buffer não travado")
	}
}

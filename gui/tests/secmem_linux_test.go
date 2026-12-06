//go:build linux

package tests

import (
	"github.com/jorge2000x/agegui/gui/internal/secmem"
	"testing"

	"golang.org/x/sys/unix"
)

// TestHardenMakesProcessNonDumpable confere que Harden deixa o processo não dumpable
// (PR_GET_DUMPABLE = 0). Isso bloqueia core dump com a memória do processo e limita
// o acesso de outros processos a ela. Não protege contra root.
func TestHardenMakesProcessNonDumpable(t *testing.T) {
	if err := secmem.Harden(); err != nil {
		t.Fatalf("secmem.Harden: %v", err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dumpable != 0 {
		t.Fatalf("PR_GET_DUMPABLE = %d, want 0", dumpable)
	}
}

// TestNewWithPlatformProtections confere que secmem.New funciona no Linux e trava o buffer.
// Este teste NÃO verifica MADV_DONTDUMP. Essa flag não pode ser lida de volta,
// então o teste não prova que ela foi aplicada.
func TestNewWithPlatformProtections(t *testing.T) {
	b, err := secmem.New(64)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()
	// Aqui só o travamento (mlock) é checado.
	if !b.Locked() {
		t.Fatal("buffer não travado")
	}
}

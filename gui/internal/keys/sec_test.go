//go:build linux

package keys

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Vulnerabilidade: LoadIdentities abre o arquivo de chave com os.Open ANTES de
// checar se é regular. Um FIFO no lugar da chave trava a carga para sempre.
// Esperado: ErrNotRegular, sem bloquear.
// Mutação que detecta: mover a checagem de tipo para depois do os.Open.
func TestSecLoadIdentitiesFIFODoesNotHang(t *testing.T) {
	p := filepath.Join(t.TempDir(), "chave.txt")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	type result struct {
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, _, err := LoadIdentities(p)
		done <- result{err}
	}()
	select {
	case r := <-done:
		if !errors.Is(r.err, ErrNotRegular) {
			t.Fatalf("esperado ErrNotRegular, veio %v", r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("LoadIdentities travou ao abrir um FIFO")
	}
}

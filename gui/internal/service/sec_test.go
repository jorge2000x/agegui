//go:build linux

package service

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/awnumar/memguard"
)

// secMkfifo cria um FIFO em um diretório temporário. Um FIFO sem escritor faz
// open(O_RDONLY) bloquear até alguém escrever, então é a forma barata de provar
// que o código abre o arquivo antes de checar se ele é regular.
func secMkfifo(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	return p
}

// Vulnerabilidade: InspectFile abre o arquivo com os.Open ANTES de checar o tipo.
// Um FIFO no lugar de um arquivo age trava a chamada para sempre. Esperado: a
// função recusa com ErrNotRegular, sem bloquear. Quem chama é a GUI, que fica
// ocupada e não deixa a janela fechar.
// Mutação que detecta: voltar a checar o tipo só depois do os.Open.
func TestSecInspectFIFODoesNotHang(t *testing.T) {
	fifo := secMkfifo(t)
	done := make(chan error, 1)
	go func() {
		_, err := InspectFile(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("esperado ErrNotRegular, veio %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("InspectFile travou ao abrir um FIFO (open bloqueia antes da checagem de tipo)")
	}
}

// Mesma vulnerabilidade em transform, usado por cifragem e descriptografia: a
// origem é aberta antes de checar se é regular.
func TestSecEncryptFIFOSourceDoesNotHang(t *testing.T) {
	fifo := secMkfifo(t)
	dst := filepath.Join(t.TempDir(), "saida.age")
	pass := memguard.NewBufferFromBytes([]byte("senha de teste longa"))
	defer pass.Destroy()

	done := make(chan error, 1)
	go func() {
		done <- EncryptFile(fifo, dst, pass, Options{})
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("esperado ErrNotRegular, veio %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("EncryptFile travou ao abrir um FIFO como origem")
	}
}

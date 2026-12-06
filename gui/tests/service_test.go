package tests

import (
	"bytes"
	"errors"
	"github.com/jorge2000x/agegui/gui/internal/service"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/jorge2000x/agegui/gui/internal/secmem"
)

const pass = "senha-do-teste-123"

// fixture cria um arquivo criptografado uma única vez (scrypt é caro) e o reutiliza.
var (
	fixOnce  sync.Once
	fixDir   string
	fixEnc   string
	fixPlain []byte
	fixErr   error
)

func fixture(t *testing.T) (enc string, plain []byte) {
	t.Helper()
	fixOnce.Do(func() {
		fixDir, fixErr = os.MkdirTemp("", "service-fixture-")
		if fixErr != nil {
			return
		}
		fixPlain = []byte("conteúdo do arquivo de teste\n")
		src := filepath.Join(fixDir, "plain.txt")
		if fixErr = os.WriteFile(src, fixPlain, 0o600); fixErr != nil {
			return
		}
		fixEnc = filepath.Join(fixDir, "plain.txt.age")
		p, err := secmem.FromBytes([]byte(pass))
		if err != nil {
			fixErr = err
			return
		}
		fixErr = service.EncryptFile(src, fixEnc, p, service.Options{})
		p.Destroy()
	})
	if fixErr != nil {
		t.Fatalf("fixture: %v", fixErr)
	}
	return fixEnc, fixPlain
}

// pwBuf cria um buffer protegido com a senha, como a GUI faz. Destruído ao fim do teste.
func pwBuf(t *testing.T, s string) *secmem.Buffer {
	t.Helper()
	b, err := secmem.FromBytes([]byte(s))
	if err != nil {
		t.Fatalf("secmem.FromBytes: %v", err)
	}
	t.Cleanup(b.Destroy)
	return b
}

func TestMain(m *testing.M) {
	code := m.Run()
	if fixDir != "" {
		_ = os.RemoveAll(fixDir)
	}
	os.Exit(code)
}

func TestRoundTripFile(t *testing.T) {
	enc, plain := fixture(t)
	dst := filepath.Join(t.TempDir(), "saida.txt")
	if err := service.DecryptFile(enc, dst, pwBuf(t, pass), service.Options{}); err != nil {
		t.Fatalf("service.DecryptFile: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("conteúdo diferente: %q", got)
	}
	info, _ := os.Stat(dst)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissão do destino = %v, want 0600", info.Mode().Perm())
	}
}

func TestWrongPassphraseLeavesNoFile(t *testing.T) {
	enc, _ := fixture(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "saida.txt")
	if err := service.DecryptFile(enc, dst, pwBuf(t, "senha-errada-xyz"), service.Options{}); err == nil {
		t.Fatal("senha errada deveria falhar")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("sobrou arquivo após falha: %v", entries)
	}
}

func TestSameFileRejectedBeforeCrypto(t *testing.T) {
	enc, _ := fixture(t)
	err := service.DecryptFile(enc, enc, pwBuf(t, pass), service.Options{Overwrite: true})
	if !errors.Is(err, service.ErrSameFile) {
		t.Fatalf("got %v, want service.ErrSameFile", err)
	}
}

func TestExistingDestinationNeedsOverwrite(t *testing.T) {
	enc, _ := fixture(t)
	dst := filepath.Join(t.TempDir(), "existe.txt")
	if err := os.WriteFile(dst, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := service.DecryptFile(enc, dst, pwBuf(t, pass), service.Options{})
	if !errors.Is(err, service.ErrExists) {
		t.Fatalf("got %v, want service.ErrExists", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "original" {
		t.Fatal("destino existente foi alterado sem confirmação")
	}
}

func TestDirectoryAsSourceRejected(t *testing.T) {
	dir := t.TempDir()
	err := service.DecryptFile(dir, filepath.Join(t.TempDir(), "x"), pwBuf(t, pass), service.Options{})
	if !errors.Is(err, service.ErrNotRegular) {
		t.Fatalf("got %v, want service.ErrNotRegular", err)
	}
}

// Erro antecipado (origem inexistente): o serviço não deve alterar a senha emprestada.
func TestPassphraseNotChangedOnServiceError(t *testing.T) {
	p := pwBuf(t, "senha-que-nao-deve-mudar")
	_ = service.DecryptFile(filepath.Join(t.TempDir(), "nao-existe"), "x", p, service.Options{})
	if string(p.Bytes()) != "senha-que-nao-deve-mudar" {
		t.Fatal("service alterou a senha emprestada em erro antecipado")
	}
}

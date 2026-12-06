package service

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
		fixErr = EncryptFile(src, fixEnc, []byte(pass), Options{})
	})
	if fixErr != nil {
		t.Fatalf("fixture: %v", fixErr)
	}
	return fixEnc, fixPlain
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
	if err := DecryptFile(enc, dst, []byte(pass), Options{}); err != nil {
		t.Fatalf("DecryptFile: %v", err)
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
	if err := DecryptFile(enc, dst, []byte("senha-errada-xyz"), Options{}); err == nil {
		t.Fatal("senha errada deveria falhar")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("sobrou arquivo após falha: %v", entries)
	}
}

func TestSameFileRejectedBeforeCrypto(t *testing.T) {
	enc, _ := fixture(t)
	err := DecryptFile(enc, enc, []byte(pass), Options{Overwrite: true})
	if !errors.Is(err, ErrSameFile) {
		t.Fatalf("got %v, want ErrSameFile", err)
	}
}

func TestExistingDestinationNeedsOverwrite(t *testing.T) {
	enc, _ := fixture(t)
	dst := filepath.Join(t.TempDir(), "existe.txt")
	if err := os.WriteFile(dst, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := DecryptFile(enc, dst, []byte(pass), Options{})
	if !errors.Is(err, ErrExists) {
		t.Fatalf("got %v, want ErrExists", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "original" {
		t.Fatal("destino existente foi alterado sem confirmação")
	}
}

func TestDirectoryAsSourceRejected(t *testing.T) {
	dir := t.TempDir()
	err := DecryptFile(dir, filepath.Join(t.TempDir(), "x"), []byte(pass), Options{})
	if !errors.Is(err, ErrNotRegular) {
		t.Fatalf("got %v, want ErrNotRegular", err)
	}
}

func TestPassphraseWipedOnServiceError(t *testing.T) {
	p := []byte("senha-que-deve-sumir")
	_ = DecryptFile(filepath.Join(t.TempDir(), "nao-existe"), "x", p, Options{})
	if strings.Trim(string(p), "\x00") != "" {
		t.Fatal("senha não foi zerada em erro antecipado")
	}
}

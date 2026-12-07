package keys

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awnumar/memguard"

	"github.com/jorge2000x/agegui/gui/internal/service"
)

func TestGenerateHybridIsDefaultFormat(t *testing.T) {
	pub, file, err := Generate(Hybrid)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Destroy()
	if !strings.HasPrefix(pub, "age1pq1") {
		t.Fatalf("chave pública híbrida esperada, veio %q", pub[:8])
	}
	if !bytes.Contains(file.Bytes(), []byte("AGE-SECRET-KEY-PQ-1")) {
		t.Fatal("arquivo sem chave privada híbrida")
	}
	got, ok := PublicKey(file.Bytes())
	if !ok || got != pub {
		t.Fatal("comentário '# public key:' não bate com a chave devolvida")
	}
}

func TestGenerateClassic(t *testing.T) {
	pub, file, err := Generate(Classic)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Destroy()
	if !strings.HasPrefix(pub, "age1") || strings.HasPrefix(pub, "age1pq1") {
		t.Fatalf("chave clássica esperada, veio %q", pub[:8])
	}
}

func TestWriteFileIsPrivateAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "chave.txt")
	_, file, err := Generate(Classic)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Destroy()

	if err := WriteFile(dst, file); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissão %o, esperado 600", info.Mode().Perm())
	}
	if err := WriteFile(dst, file); !errors.Is(err, service.ErrExists) {
		t.Fatalf("não deveria sobrescrever, veio %v", err)
	}
}

func TestLoadIdentitiesWarnsOnLoosePerms(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "chave.txt")
	_, file, err := Generate(Hybrid)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Destroy()
	if err := os.WriteFile(dst, file.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	ids, loose, err := LoadIdentities(dst)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("esperada 1 identidade, veio %d", len(ids))
	}
	if !loose {
		t.Fatal("arquivo 0644 deveria gerar aviso")
	}
}

func TestParseSecretRejectsWithoutEcho(t *testing.T) {
	garbage := []byte("AGE-SECRET-KEY-1 isto-nao-e-valido")
	_, err := ParseSecret(garbage)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("esperado ErrInvalidKey, veio %v", err)
	}
	if strings.Contains(err.Error(), "isto-nao-e-valido") {
		t.Fatal("o erro não pode ecoar a chave")
	}
}

func TestLoadIdentitiesRejectsDirectory(t *testing.T) {
	if _, _, err := LoadIdentities(t.TempDir()); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("esperado ErrNotRegular, veio %v", err)
	}
}

// Garante que o buffer protegido é destruível, como o resto do app.
func TestGeneratedBufferIsMemguard(t *testing.T) {
	_, file, err := Generate(Hybrid)
	if err != nil {
		t.Fatal(err)
	}
	if file.Size() == 0 {
		t.Fatal("buffer vazio")
	}
	file.Destroy()
	var _ *memguard.LockedBuffer = file
}

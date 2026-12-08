package keys

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	ids, err := ParseIdentityContent(file.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pubs, err := PublicKeys(ids)
	if err != nil || len(pubs) != 1 || pubs[0] != pub {
		t.Fatalf("chave pública derivada da privada não bate com a devolvida: %v", pubs)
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

// Um conteúdo inválido não pode aparecer na mensagem de erro: a biblioteca pode
// citar a linha, então o erro original é trocado por ErrInvalidKey.
func TestParseIdentityContentRejectsWithoutEcho(t *testing.T) {
	garbage := []byte("AGE-SECRET-KEY-1 isto-nao-e-valido")
	_, err := ParseIdentityContent(garbage)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("esperado ErrInvalidKey, veio %v", err)
	}
	if strings.Contains(err.Error(), "isto-nao-e-valido") {
		t.Fatal("o erro não pode ecoar a chave")
	}
}

// O conteúdo de Generate tem que ser lido de volta pelo mesmo caminho que o
// LoadIdentities usa: é o teste de ida e volta do arquivo de chave.
func TestGeneratedContentParsesBack(t *testing.T) {
	pub, file, err := Generate(Classic)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Destroy()
	ids, err := ParseIdentityContent(file.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 {
		t.Fatalf("esperada 1 identidade, veio %d", len(ids))
	}
	pubs, err := PublicKeys(ids)
	if err != nil || len(pubs) != 1 || pubs[0] != pub {
		t.Fatalf("chave pública derivada não bate com a devolvida: %v", pubs)
	}
}

func TestLoadIdentitiesRejectsDirectory(t *testing.T) {
	if _, _, err := LoadIdentities(t.TempDir()); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("esperado ErrNotRegular, veio %v", err)
	}
}

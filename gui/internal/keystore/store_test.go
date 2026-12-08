package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func testPub(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

// Ida e volta: o que foi gravado é lido igual, e o arquivo sai com 0600.
func TestRoundTripAndPermission(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	s := Open(path)
	pub := testPub(t)

	if err := s.AddPrivate(pub, "minha chave"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddContact(pub, "Ana"); err != nil {
		t.Fatal(err)
	}
	idx, err := Open(path).List()
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Private) != 1 || idx.Private[0].Pub != pub || idx.Private[0].Label != "minha chave" {
		t.Fatalf("privada não bate: %+v", idx.Private)
	}
	if len(idx.Contacts) != 1 || idx.Contacts[0].Label != "Ana" {
		t.Fatalf("contato não bate: %+v", idx.Contacts)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissão %o, esperado 600", info.Mode().Perm())
	}
}

// Chave inválida (incluindo chave privada e texto com controle) não entra no índice.
// Mutação que detecta: remover a validação em AddPrivate/AddContact.
func TestInvalidKeysRejected(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "keys.json"))
	for _, bad := range []string{"AGE-SECRET-KEY-1ABC", "age1\x1bmal", "lixo", ""} {
		if err := s.AddPrivate(bad, "x"); err == nil {
			t.Fatalf("AddPrivate aceitou %q", bad)
		}
		if err := s.AddContact(bad, "x"); err == nil {
			t.Fatalf("AddContact aceitou %q", bad)
		}
	}
	idx, err := s.List()
	if err != nil || len(idx.Private)+len(idx.Contacts) != 0 {
		t.Fatalf("índice deveria estar vazio: %+v %v", idx, err)
	}
}

// Rótulo é limpo: sem quebra de linha, sem ESC, sem espaço nas pontas, com limite
// de tamanho, e nome padrão quando fica vazio.
func TestCleanLabel(t *testing.T) {
	if got := Clean("  Ana\x1b[31m\nSilva  "); got != "Ana[31mSilva" {
		t.Fatalf("controle não removido: %q", got)
	}
	if got := Clean(strings.Repeat("á", MaxLabel+10)); len([]rune(got)) != MaxLabel {
		t.Fatalf("limite de rótulo: %d caracteres", len([]rune(got)))
	}
	if got := Clean(" \t\n "); got != "(sem nome)" {
		t.Fatalf("vazio deveria virar nome padrão: %q", got)
	}
}

// Mesma chave duas vezes troca o rótulo em vez de duplicar a entrada.
func TestUpsertDoesNotDuplicate(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "keys.json"))
	pub := testPub(t)
	_ = s.AddContact(pub, "primeiro")
	_ = s.AddContact(pub, "segundo")
	idx, _ := s.List()
	if len(idx.Contacts) != 1 || idx.Contacts[0].Label != "segundo" {
		t.Fatalf("duplicou ou não trocou o rótulo: %+v", idx.Contacts)
	}
}

// Remover é idempotente: remover o que não existe não é erro.
func TestRemoveIsIdempotent(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "keys.json"))
	pub := testPub(t)
	if err := s.RemovePrivate(pub); err != nil {
		t.Fatalf("remover ausente deu erro: %v", err)
	}
	_ = s.AddPrivate(pub, "x")
	if err := s.RemovePrivate(pub); err != nil {
		t.Fatal(err)
	}
	idx, _ := s.List()
	if len(idx.Private) != 0 {
		t.Fatalf("não removeu: %+v", idx.Private)
	}
}

// Índice corrompido ou com chave pública inválida é recusado, não ignorado.
// Mutação que detecta: tratar erro de JSON como índice vazio.
func TestCorruptIndexIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, []byte("{não é json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path).List(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("JSON inválido: esperado ErrCorrupt, veio %v", err)
	}

	bad := `{"private":[{"pub":"age1\u001b","label":"x"}],"contacts":[]}`
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path).List(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("chave pública inválida: esperado ErrCorrupt, veio %v", err)
	}
}

// Arquivo inexistente é índice vazio, não erro (primeiro uso).
func TestMissingFileIsEmpty(t *testing.T) {
	idx, err := Open(filepath.Join(t.TempDir(), "nao-existe.json")).List()
	if err != nil || len(idx.Private)+len(idx.Contacts) != 0 {
		t.Fatalf("primeiro uso deveria ser vazio: %+v %v", idx, err)
	}
}

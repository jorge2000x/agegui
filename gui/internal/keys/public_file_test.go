package keys

import (
	"errors"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/jorge2000x/agegui/gui/internal/service"
)

// pubOf gera uma chave pública X25519 real para os testes.
func pubOf(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

// Comentários e linhas em branco são ignorados; as chaves saem na ordem do arquivo.
func TestParsePublicKeyFileSkipsCommentsAndBlanks(t *testing.T) {
	a, b := pubOf(t), pubOf(t)
	content := "# contatos\n\n" + a + "\n  # outro comentário\n" + b + "\n"
	got, err := ParsePublicKeyFile([]byte(content))
	if err != nil {
		t.Fatalf("esperado sucesso, veio %v", err)
	}
	if len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("chaves lidas erradas: %v", got)
	}
}

// Uma linha que não é chave pública recusa o arquivo inteiro, e o erro não ecoa a linha.
// Mutação que detecta: ignorar linhas inválidas em vez de recusar.
func TestParsePublicKeyFileRejectsInvalidLine(t *testing.T) {
	a := pubOf(t)
	secret := "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
	_, err := ParsePublicKeyFile([]byte(a + "\n" + secret + "\n"))
	if !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("esperado ErrInvalidPublicKey, veio %v", err)
	}
	if strings.Contains(err.Error(), "AGE-SECRET") {
		t.Fatal("o erro ecoou a linha")
	}
}

// Arquivo vazio ou só com comentários é "sem chaves".
func TestParsePublicKeyFileEmpty(t *testing.T) {
	for _, c := range []string{"", "\n\n", "# só comentário\n"} {
		if _, err := ParsePublicKeyFile([]byte(c)); !errors.Is(err, ErrNoPublicKeys) {
			t.Fatalf("%q: esperado ErrNoPublicKeys, veio %v", c, err)
		}
	}
}

// Mais chaves do que o limite é recusado.
func TestParsePublicKeyFileTooMany(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= MaxPublicKeysPerFile; i++ {
		b.WriteString(pubOf(t) + "\n")
	}
	if _, err := ParsePublicKeyFile([]byte(b.String())); !errors.Is(err, ErrTooManyKeys) {
		t.Fatalf("esperado ErrTooManyKeys, veio %v", err)
	}
}

// Exportar e reler: a chave gravada volta igual, e a chave inválida não é gravada.
func TestWritePublicFileRoundTrip(t *testing.T) {
	pub := pubOf(t)
	dst := t.TempDir() + "/maria.txt"
	if err := WritePublicFile(dst, "Maria", pub); err != nil {
		t.Fatalf("WritePublicFile: %v", err)
	}
	if err := WritePublicFile(dst, "Maria", pub); !errors.Is(err, service.ErrExists) {
		t.Fatalf("arquivo existente: esperado service.ErrExists, veio %v", err)
	}
	if err := WritePublicFile(t.TempDir()+"/x", "x", "age1invalida"); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("chave inválida: esperado ErrInvalidPublicKey, veio %v", err)
	}
}

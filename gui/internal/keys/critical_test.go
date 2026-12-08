package keys

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/jorge2000x/agegui/gui/internal/service"
)

// critRecipient converte a chave pública de Generate no destinatário da biblioteca.
// O prefixo age1pq1 identifica a híbrida; o resto é X25519.
func critRecipient(t *testing.T, pub string) age.Recipient {
	t.Helper()
	if strings.HasPrefix(pub, "age1pq1") {
		r, err := age.ParseHybridRecipient(pub)
		if err != nil {
			t.Fatalf("ParseHybridRecipient: %v", err)
		}
		return r
	}
	r, err := age.ParseX25519Recipient(pub)
	if err != nil {
		t.Fatalf("ParseX25519Recipient: %v", err)
	}
	return r
}

// critPadComments devolve exatamente n bytes de linhas de comentário (começando
// com #). As linhas são curtas, para não depender de limite de linha do leitor
// do age. Requer n >= 2.
func critPadComments(n int) []byte {
	b := make([]byte, 0, n)
	for len(b) < n {
		rem := n - len(b)
		size := min(rem, 1000)
		if rem-size == 1 {
			size = rem - 2 // evita deixar 1 byte sobrando para a próxima linha
		}
		b = append(b, '#')
		b = append(b, bytes.Repeat([]byte{'x'}, size-2)...)
		b = append(b, '\n')
	}
	return b
}

// TestCritGeneratedKeyPairMatches cifra para a chave pública devolvida por
// Generate e decifra com as identidades lidas do buffer do arquivo. Só passa se
// pública e privada forem do mesmo par.
// Falharia se a pública viesse de outro par, ou se o segredo gravado fosse de
// outra geração (o teste de comentário, sozinho, não pega isso).
func TestCritGeneratedKeyPairMatches(t *testing.T) {
	for _, kind := range []Kind{Hybrid, Classic} {
		pub, file, err := Generate(kind)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Destroy()

		ids, err := ParseIdentityContent(file.Bytes())
		if err != nil {
			t.Fatalf("kind=%d: conteúdo gerado não reabre: %v", kind, err)
		}

		var ct bytes.Buffer
		w, err := age.Encrypt(&ct, critRecipient(t, pub))
		if err != nil {
			t.Fatalf("kind=%d: age.Encrypt: %v", kind, err)
		}
		if _, err := io.WriteString(w, "par"); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}

		r, err := age.Decrypt(&ct, ids...)
		if err != nil {
			t.Fatalf("kind=%d: a chave privada do arquivo não abre a pública devolvida: %v", kind, err)
		}
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != "par" {
			t.Fatalf("kind=%d: texto claro %q", kind, out)
		}
	}
}

// TestCritGeneratedFileFormat confere o formato do arquivo gerado, linha a linha:
// cabeçalho "# created:" com RFC3339 em UTC, depois "# public key:" igual à
// chave devolvida, depois o segredo, e fim de linha no final.
// Falharia se a ordem das linhas mudasse ou se o timestamp saísse em outro formato
// (o age-keygen e o keychain dependem desse layout).
func TestCritGeneratedFileFormat(t *testing.T) {
	pub, file, err := Generate(Classic)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Destroy()

	content := string(file.Bytes())
	lines := strings.Split(content, "\n")
	if len(lines) != 4 || lines[3] != "" {
		t.Fatalf("esperadas 3 linhas e quebra final, veio %d linhas: %q", len(lines), lines[0])
	}
	const createdPrefix = "# created: "
	if !strings.HasPrefix(lines[0], createdPrefix) {
		t.Fatalf("primeira linha sem '# created:': %q", lines[0])
	}
	if _, err := time.Parse(time.RFC3339, strings.TrimPrefix(lines[0], createdPrefix)); err != nil {
		t.Fatalf("timestamp fora de RFC3339: %v", err)
	}
	if lines[1] != "# public key: "+pub {
		t.Fatalf("linha de chave pública não bate com a devolvida: %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "AGE-SECRET-KEY-1") {
		t.Fatal("terceira linha não é o segredo X25519")
	}
}

// TestCritWriteFileKeepsExistingKey confere que, com um arquivo de chave já
// existente, WriteFile recusa e deixa o conteúdo antigo byte a byte, sem
// temporário na pasta. Falharia se a gravação recusada trocasse ou deixasse
// lixo ao lado da chave original (ex.: um .tmp com segredo).
func TestCritWriteFileKeepsExistingKey(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "chave.txt")

	_, first, err := Generate(Classic)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Destroy()
	_, second, err := Generate(Classic)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Destroy()

	if err := WriteFile(dst, first); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}

	if err := WriteFile(dst, second); !errors.Is(err, service.ErrExists) {
		t.Fatalf("segunda gravação: got %v, want service.ErrExists", err)
	}
	after, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || !bytes.Equal(after, first.Bytes()) {
		t.Fatal("a chave existente foi alterada por uma gravação recusada")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "chave.txt" {
		t.Fatalf("sobrou arquivo na pasta: %v", entries)
	}
}

// TestCritLoadIdentitiesSizeLimitIsExact confere o limite de tamanho no ponto
// exato: MaxKeyFileSize bytes é aceito; MaxKeyFileSize+1 dá ErrTooLarge. Os dois
// arquivos têm conteúdo válido, com padding de comentário, então só o tamanho
// decide. Falharia se o buffer de leitura ou a checagem ficassem com off-by-one.
func TestCritLoadIdentitiesSizeLimitIsExact(t *testing.T) {
	_, file, err := Generate(Classic)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Destroy()

	base := file.Bytes()
	exact := append(append([]byte(nil), base...), critPadComments(MaxKeyFileSize-len(base))...)
	over := append(append([]byte(nil), base...), critPadComments(MaxKeyFileSize+1-len(base))...)
	if len(exact) != MaxKeyFileSize || len(over) != MaxKeyFileSize+1 {
		t.Fatalf("fixture com tamanhos %d e %d", len(exact), len(over))
	}

	dir := t.TempDir()
	exactPath := filepath.Join(dir, "exata.txt")
	overPath := filepath.Join(dir, "grande.txt")
	if err := os.WriteFile(exactPath, exact, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overPath, over, 0o600); err != nil {
		t.Fatal(err)
	}

	ids, _, err := LoadIdentities(exactPath)
	if err != nil {
		t.Fatalf("arquivo de exatamente MaxKeyFileSize recusado: %v", err)
	}
	if len(ids) != 1 {
		t.Fatalf("esperada 1 identidade, veio %d", len(ids))
	}

	if _, _, err := LoadIdentities(overPath); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("arquivo de MaxKeyFileSize+1: got %v, want ErrTooLarge", err)
	}
}

// TestCritLoadIdentitiesGarbageNotEchoed confere que um arquivo com chave privada
// inválida devolve ErrInvalidKey e não repete o conteúdo na mensagem de erro.
// Falharia se LoadIdentities deixasse passar o erro original da biblioteca, que
// pode citar a linha.
func TestCritLoadIdentitiesGarbageNotEchoed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lixo.txt")
	content := "# comentário\nAGE-SECRET-KEY-1CRITLIXOSEGREDOXYZ\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := LoadIdentities(path)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("chave inválida: got %v, want ErrInvalidKey", err)
	}
	if strings.Contains(err.Error(), "CRITLIXO") {
		t.Fatalf("o erro repetiu o conteúdo da chave: %v", err)
	}
}

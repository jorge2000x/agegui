// Package keys gera pares de chaves do age e lê chaves privadas do disco.
//
// Segurança: a chave privada é sempre tratada como segredo. Ela só existe em
// memória protegida (memguard) ou em arquivo 0600 criado sem sobrescrever. Nunca
// vai para a tela nem para o QML: a interface só recebe a chave pública.
//
// Limite: a biblioteca age cria a chave como string no heap do Go
// (String/ParseX25519Identity). Essa cópia não pode ser zerada daqui; a cópia
// que controlamos (o arquivo montado e o buffer de leitura) é protegida.
package keys

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"filippo.io/age"
	"github.com/awnumar/memguard"

	"github.com/jorge2000x/agegui/gui/internal/service"
)

// Kind escolhe o tipo de chave a gerar.
type Kind int

const (
	// Hybrid é o padrão: X25519 + ML-KEM-768 (pós-quântico). Ver a decisão no README.
	Hybrid Kind = iota
	// Classic é só X25519. Use apenas por compatibilidade com age antigo.
	Classic
)

// MaxKeyFileSize limita o arquivo de chave lido. Uma chave tem poucos KB; o limite
// evita carregar arquivos enormes para a memória.
const MaxKeyFileSize = 64 << 10

var (
	ErrUnknownKind = errors.New("tipo de chave desconhecido")
	ErrNotRegular  = errors.New("o arquivo de chave não é um arquivo comum")
	ErrTooLarge    = errors.New("o arquivo de chave é grande demais")
	ErrInvalidKey  = errors.New("o arquivo não contém uma chave privada do age válida")
)

// Generate cria um par de chaves do tipo kind. Devolve a chave pública (para
// mostrar e copiar) e o conteúdo do arquivo de chave, em memória protegida. Quem
// chama deve gravar com WriteFile ou guardar no keychain, e depois destruir o
// buffer com Destroy.
func Generate(kind Kind) (public string, file *memguard.LockedBuffer, err error) {
	var pub, secret string
	switch kind {
	case Hybrid:
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			return "", nil, fmt.Errorf("gerando chave: %w", err)
		}
		pub, secret = id.Recipient().String(), id.String()
	case Classic:
		id, err := age.GenerateX25519Identity()
		if err != nil {
			return "", nil, fmt.Errorf("gerando chave: %w", err)
		}
		pub, secret = id.Recipient().String(), id.String()
	default:
		return "", nil, ErrUnknownKind
	}

	// Mesmo formato do age-keygen, para o arquivo funcionar com o CLI.
	content := fmt.Sprintf("# created: %s\n# public key: %s\n%s\n",
		time.Now().UTC().Format(time.RFC3339), pub, secret)
	data := []byte(content)
	file = memguard.NewBufferFromBytes(data)
	memguard.WipeBytes(data)
	return pub, file, nil
}

// WriteFile grava o conteúdo da chave em dst com permissão 0600, sem sobrescrever
// um arquivo existente (ver service.WriteNew).
func WriteFile(dst string, file *memguard.LockedBuffer) error {
	return service.WriteNew(dst, func(w io.Writer) error {
		_, err := w.Write(file.Bytes())
		return err
	})
}

// LoadIdentities lê um arquivo de chave privada e devolve as identidades. Também
// informa se o arquivo tem permissão para grupo ou outros (a GUI deve avisar).
func LoadIdentities(path string) (ids []age.Identity, loosePerms bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, fmt.Errorf("abrindo a chave: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("lendo a chave: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, ErrNotRegular
	}
	if info.Size() > MaxKeyFileSize {
		return nil, false, ErrTooLarge
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxKeyFileSize+1))
	defer memguard.WipeBytes(data)
	if err != nil {
		return nil, false, fmt.Errorf("lendo a chave: %w", err)
	}
	if len(data) > MaxKeyFileSize {
		return nil, false, ErrTooLarge
	}

	ids, err = ParseSecret(data)
	if err != nil {
		return nil, false, err
	}
	return ids, info.Mode().Perm()&0o077 != 0, nil
}

// ParseSecret converte o conteúdo de um arquivo de chave (bytes) em identidades.
// Os bytes são copiados para memória protegida e o original é zerado. Os erros
// nunca incluem o conteúdo da chave.
func ParseSecret(data []byte) ([]age.Identity, error) {
	buf := memguard.NewBufferFromBytes(data)
	memguard.WipeBytes(data)
	defer buf.Destroy()

	ids, err := age.ParseIdentities(bytes.NewReader(buf.Bytes()))
	if err != nil {
		return nil, ErrInvalidKey
	}
	return ids, nil
}

// PublicKey devolve a chave pública de um conteúdo de chave, lendo o comentário
// "# public key:" que Generate grava. Usado para indexar o keychain.
func PublicKey(file []byte) (string, bool) {
	for _, line := range bytes.Split(file, []byte("\n")) {
		const prefix = "# public key: "
		if bytes.HasPrefix(line, []byte(prefix)) {
			return string(line[len(prefix):]), true
		}
	}
	return "", false
}

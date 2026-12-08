// Package keys gera pares de chaves do age e lê chaves privadas do disco.
//
// Regra de segurança do pacote: a chave privada é um segredo e só existe em
// memória protegida (memguard) ou em arquivo 0600 criado sem sobrescrever. Ela
// nunca vai para a tela nem para o QML. A interface recebe só a chave pública.
//
// Limite conhecido: a biblioteca age cria a chave como string no heap do Go
// (X25519Identity.String, ParseIdentities, ParseX25519Identity). Essas cópias não
// podem ser zeradas daqui. Controlamos as cópias que criamos: o arquivo montado
// (Generate) e o buffer de leitura (LoadIdentities). Ver SECURITY.md.
package keys

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/awnumar/memguard"

	"github.com/jorge2000x/agegui/gui/internal/service"
)

// Kind escolhe o tipo de chave a gerar.
type Kind int

const (
	// Hybrid é o padrão: X25519 + ML-KEM-768 (pós-quântico). Chaves e
	// destinatários de cerca de 2 KB. Só abre com age que suporte o modo híbrido.
	//
	// Alternativa rejeitada como padrão: só X25519. Ela é mais curta e mais
	// compatível, mas não resiste a um computador quântico que decifre
	// gravações feitas hoje ("harvest now, decrypt later").
	Hybrid Kind = iota

	// Classic é só X25519. Existe para compatibilidade com age antigo; a GUI
	// deve avisar ao usar.
	Classic
)

// MaxKeyFileSize é o tamanho máximo de um arquivo de chave. Uma chave tem poucos
// KB; o limite impede carregar arquivos enormes para a memória protegida, que é
// um recurso escasso (RLIMIT_MEMLOCK).
const MaxKeyFileSize = 64 << 10

var (
	// ErrUnknownKind: tipo de chave fora de Hybrid e Classic.
	ErrUnknownKind = errors.New("tipo de chave desconhecido")
	// ErrNotRegular: o caminho aponta para diretório, dispositivo ou similar.
	ErrNotRegular = errors.New("o arquivo de chave não é um arquivo comum")
	// ErrTooLarge: o arquivo passa de MaxKeyFileSize.
	ErrTooLarge = errors.New("o arquivo de chave é grande demais")
	// ErrInvalidKey: o conteúdo não é uma chave privada do age. A mensagem não
	// inclui o conteúdo, para não vazar a chave em logs ou na tela.
	ErrInvalidKey = errors.New("o arquivo não contém uma chave privada do age válida")
)

// Generate cria um par de chaves do tipo kind.
//
// Devolve a chave pública (para mostrar e copiar) e o conteúdo do arquivo de
// chave em memória protegida, no mesmo formato do age-keygen. Quem chama grava
// com WriteFile ou guarda no keychain, e depois destrói o buffer com Destroy.
//
// Como funciona: a biblioteca gera a chave e devolve as duas strings. Montamos
// o arquivo em um único []byte já com o tamanho exato, sem append, porque um
// crescimento de slice deixaria cópias antigas da chave no heap. Esse []byte vai
// para memguard.NewBufferFromBytes, que copia para memória travada e zera a
// origem (documentado no pacote memguard).
//
// Alternativas: montar com fmt.Sprintf (mais simples, mas cria mais cópias da
// chave em strings); ou usar só o CLI age-keygen via exec (não há como ler o
// segredo sem passá-lo por um pipe, e o app perderia o controle da memória).
func Generate(kind Kind) (string, *memguard.LockedBuffer, error) {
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

	header := "# created: " + time.Now().UTC().Format(time.RFC3339) +
		"\n# public key: " + pub + "\n"
	data := make([]byte, len(header)+len(secret)+1)
	n := copy(data, header)
	n += copy(data[n:], secret)
	data[n] = '\n'

	// NewBufferFromBytes zera a origem depois de copiar (documentado pelo memguard),
	// então data não precisa de WipeBytes aqui.
	return pub, memguard.NewBufferFromBytes(data), nil
}

// WriteFile grava o conteúdo de uma chave em dst, com permissão 0600, sem
// sobrescrever um arquivo existente.
//
// Por que service.WriteNew: ele usa temporário no mesmo diretório e publicação
// atômica sem sobrescrever (link ou renameat2). Se a gravação falhar, não sobra
// arquivo de chave parcial nem arquivo com permissão aberta.
//
// Limite: o temporário fica no diretório de destino. Se esse diretório for
// sincronizado (Dropbox, Nextcloud), o temporário pode ser enviado à nuvem por
// alguns instantes. Por isso a GUI deve sugerir um destino local.
func WriteFile(dst string, file *memguard.LockedBuffer) error {
	return service.WriteNew(dst, func(w io.Writer) error {
		_, err := w.Write(file.Bytes())
		return err
	})
}

// LoadIdentities lê um arquivo de chave privada e devolve as identidades. Também
// informa se o arquivo tem permissão para grupo ou outros (loosePerms), para a
// GUI avisar, como o ssh faz.
//
// Como funciona: abre o arquivo e confere pelo descritor aberto (Stat após
// Open), não pelo caminho, para não ser enganado por troca de arquivo no meio.
// Lê os bytes direto para memória protegida (memguard.NewBuffer), sem
// io.ReadAll, que deixaria cópias antigas no heap ao crescer.
//
// Só um limite de tamanho, o do buffer: ele tem 1 byte a mais que MaxKeyFileSize.
// Se o arquivo for maior, a leitura enche o buffer e a função recusa. Não há Stat
// de tamanho separado, então não existe janela entre a checagem e a leitura.
//
// Alternativa rejeitada: io.ReadAll (vaza cópias do segredo ao crescer) e
// bufio.Scanner por linha (copia cada linha para o heap).
func LoadIdentities(path string) (ids []age.Identity, loosePerms bool, err error) {
	// O_NONBLOCK: um FIFO sem escritor não bloqueia aqui; a checagem de tipo abaixo recusa.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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

	// memguard.NewBuffer não devolve erro: em falha de alocação ele entra em pânico,
	// e isso é o comportamento desejado (sem buffer protegido, não há operação segura).
	buf := memguard.NewBuffer(MaxKeyFileSize + 1)
	defer buf.Destroy()

	// ReadFull devolve ErrUnexpectedEOF quando o arquivo é menor que o buffer:
	// é o caso normal, não um erro.
	n, err := io.ReadFull(f, buf.Bytes())
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, false, fmt.Errorf("lendo a chave: %w", err)
	}
	if n > MaxKeyFileSize {
		return nil, false, ErrTooLarge
	}

	ids, err = ParseIdentityContent(buf.Bytes()[:n])
	if err != nil {
		return nil, false, err
	}
	loosePerms = info.Mode().Perm()&0o077 != 0
	return ids, loosePerms, nil
}

// ParseIdentityContent converte o conteúdo de um arquivo de chave em identidades.
//
// content deve ser um trecho de memória protegida (LockedBuffer.Bytes). A função
// não copia para o heap por conta própria, mas a biblioteca age copia cada linha
// como string ao analisar (limite conhecido, ver o comentário do pacote).
//
// Os erros nunca incluem o conteúdo: a biblioteca pode citar a linha, então o
// erro original é descartado e substituído por ErrInvalidKey.
func ParseIdentityContent(content []byte) ([]age.Identity, error) {
	ids, err := age.ParseIdentities(bytes.NewReader(content))
	if err != nil {
		return nil, ErrInvalidKey
	}
	return ids, nil
}

// PublicKey devolve a chave pública gravada no comentário "# public key:" do
// conteúdo de uma chave (o formato que Generate escreve). A chave pública não é
// segredo, então pode ser devolvida como string. Usada para indexar o keychain.
//
// Alternativa: derivar a chave pública da privada com age.Identity.Recipient().
// Mais segura contra arquivos adulterados, mas exige analisar a chave inteira.
// Como o keychain usa só o índice, o comentário basta; a análise completa fica
// para quando a chave for carregada.
func PublicKey(content []byte) (string, bool) {
	const prefix = "# public key: "
	for _, line := range bytes.Split(content, []byte("\n")) {
		if bytes.HasPrefix(line, []byte(prefix)) {
			return string(line[len(prefix):]), true
		}
	}
	return "", false
}

// Package keys gera pares de chaves do age e lê chaves privadas do disco.
//
// Regra de segurança do pacote: a chave privada é um segredo e só existe em
// memória protegida (memguard) ou em arquivo 0600 criado sem sobrescrever. Ela
// nunca vai para a tela nem para o QML. A interface recebe só a chave pública.
//
// Limite conhecido: a biblioteca age cria a chave como string no heap do Go
// (X25519Identity.String, ParseIdentities, ParseX25519Identity). Essas cópias não
// podem ser zeradas daqui. Controlamos as cópias que criamos: o arquivo montado
// (Generate) e o buffer de leitura (ReadKeyFile). Ver SECURITY.md.
package keys

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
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
// um recurso escasso (RLIMIT_MEMLOCK). O keychain usa o mesmo limite, porque o
// conteúdo guardado é o arquivo de chave inteiro.
const MaxKeyFileSize = 64 << 10

// MaxPublicKeysPerFile limita quantas chaves públicas um arquivo de destinatários
// pode trazer. Igual ao limite de destinatários da cifragem (agecrypt.MaxRecipients).
const MaxPublicKeysPerFile = 100

// maxPublicKeyLen cobre a maior chave pública prevista: a híbrida, de cerca de 2 KB.
const maxPublicKeyLen = 4096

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
	// ErrInvalidPublicKey: o texto não é uma chave pública do age válida. Vale para
	// chave X25519 (age1…) e híbrida (age1pq1…). Não ecoa o texto.
	ErrInvalidPublicKey = errors.New("a chave informada não é uma chave pública do age (age1…)")
	// ErrNoPublicKeys: o arquivo não tem nenhuma chave pública (só vazio ou comentários).
	ErrNoPublicKeys = errors.New("o arquivo não tem chaves públicas")
	// ErrTooManyKeys: o arquivo tem mais chaves do que MaxPublicKeysPerFile.
	ErrTooManyKeys = errors.New("o arquivo tem chaves públicas demais")
)

// ValidPublicKey confere se pub é uma chave pública do age de verdade, usando o
// próprio parser da biblioteca (que valida o formato bech32 e o tamanho).
//
// Por que não só um prefixo: uma chave com caracteres de controle ou com a forma
// certa mas conteúdo inválido não pode chegar ao keychain nem ao índice. Chave
// privada (AGE-SECRET-KEY…) é recusada pelo prefixo, antes do parser.
func ValidPublicKey(pub string) error {
	if len(pub) > maxPublicKeyLen || !strings.HasPrefix(pub, "age1") {
		return ErrInvalidPublicKey
	}
	var err error
	if strings.HasPrefix(pub, "age1pq1") {
		_, err = age.ParseHybridRecipient(pub)
	} else {
		_, err = age.ParseX25519Recipient(pub)
	}
	if err != nil {
		return ErrInvalidPublicKey
	}
	return nil
}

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

// WriteSecretFile grava um conteúdo de chave já validado (vindo do keychain) em dst,
// com permissão 0600 e sem sobrescrever. Recebe o []byte do callback de keychain.Load;
// quem chama garante que o conteúdo é uma chave válida antes.
func WriteSecretFile(dst string, secret []byte) error {
	return service.WriteNew(dst, func(w io.Writer) error {
		_, err := w.Write(secret)
		return err
	})
}

// ParsePublicKeyFile lê um arquivo de destinatários: uma chave pública por linha,
// com linhas em branco e comentários (começando com #) ignorados. É o mesmo formato
// que o age aceita para destinatários.
//
// Regra: uma linha que não é chave pública recusa o arquivo inteiro. Assim o
// usuário não importa só parte dele sem saber. O erro não ecoa a linha.
//
// As chaves públicas não são segredo, então aqui não há memória protegida.
func ParsePublicKeyFile(content []byte) ([]string, error) {
	var out []string
	for _, raw := range bytes.Split(content, []byte("\n")) {
		line := strings.TrimSpace(string(raw))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := ValidPublicKey(line); err != nil {
			return nil, err
		}
		if len(out) == MaxPublicKeysPerFile {
			return nil, ErrTooManyKeys
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, ErrNoPublicKeys
	}
	return out, nil
}

// Fingerprint devolve uma impressão digital curta da chave pública: os 4 primeiros
// bytes do SHA-256 dela, em hexadecimal maiúsculo, no formato XXXX-XXXX.
//
// Para que serve: reconhecer a chave de relance na lista, sem ocupar a tela com
// os ~2 KB de uma chave híbrida. Não é verificação de segurança: quem precisa
// confirmar uma chave compara a chave completa (botão "Ver chave pública").
// Alternativa rejeitada: mostrar a chave inteira na lista, que fica ilegível.
func Fingerprint(pub string) string {
	sum := sha256.Sum256([]byte(pub))
	h := hex.EncodeToString(sum[:4])
	return strings.ToUpper(h[:4] + "-" + h[4:])
}

// WritePublicFile grava uma chave pública em um arquivo novo, no formato de
// destinatários: um comentário com o rótulo e a chave em uma linha. Não sobrescreve.
//
// A chave é validada antes; o rótulo vem de keystore.Clean (sem caracteres de controle).
func WritePublicFile(dst, label, pub string) error {
	if err := ValidPublicKey(pub); err != nil {
		return err
	}
	return service.WriteNew(dst, func(w io.Writer) error {
		_, err := io.WriteString(w, "# "+label+"\n"+pub+"\n")
		return err
	})
}

// ReadKeyFile lê um arquivo de chave e devolve o conteúdo em memória protegida,
// com o tamanho exato do arquivo. Também informa se o arquivo tem permissão para
// grupo ou outros (loosePerms), para a GUI avisar, como o ssh faz.
//
// Como funciona: abre o arquivo com O_NONBLOCK e confere o tipo pelo descritor
// aberto (Stat após Open), não pelo caminho. Assim um FIFO não trava a abertura e
// não há troca de arquivo entre a checagem e a leitura. A leitura vai direto para
// memória protegida (memguard.NewBuffer), sem io.ReadAll, que deixaria cópias
// antigas no heap ao crescer.
//
// O buffer tem 1 byte a mais que MaxKeyFileSize: se o arquivo for maior, a
// leitura enche o buffer e a função recusa. Não há Stat de tamanho separado, então
// não existe janela entre a checagem e a leitura.
//
// Ao final, o conteúdo é copiado para um buffer do tamanho exato. A cópia é
// protegida e zera o buffer temporário, então o temporário de tamanho máximo não
// fica com o conteúdo.
func ReadKeyFile(path string) (*memguard.LockedBuffer, bool, error) {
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
	if n == 0 {
		return nil, false, ErrInvalidKey
	}

	out := memguard.NewBufferFromBytes(buf.Bytes()[:n])
	return out, info.Mode().Perm()&0o077 != 0, nil
}

// LoadIdentities lê um arquivo de chave privada e devolve as identidades e o aviso
// de permissão. Usa ReadKeyFile, depois analisa o conteúdo e destrói o buffer.
func LoadIdentities(path string) ([]age.Identity, bool, error) {
	content, loose, err := ReadKeyFile(path)
	if err != nil {
		return nil, false, err
	}
	defer content.Destroy()

	ids, err := ParseIdentityContent(content.Bytes())
	if err != nil {
		return nil, false, err
	}
	return ids, loose, nil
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

// PublicKeys devolve as chaves públicas das identidades, derivadas da própria
// chave privada com Recipient(). Não lê comentário do arquivo: um arquivo
// adulterado não consegue fazer o índice do keychain apontar para outra chave.
//
// Alternativa rejeitada: ler o comentário "# public key:" do arquivo. É texto
// controlado por quem fez o arquivo, então não prova que a chave bate com o segredo.
func PublicKeys(ids []age.Identity) ([]string, error) {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		switch v := id.(type) {
		case *age.X25519Identity:
			out = append(out, v.Recipient().String())
		case *age.HybridIdentity:
			out = append(out, v.Recipient().String())
		default:
			return nil, ErrInvalidKey
		}
	}
	return out, nil
}

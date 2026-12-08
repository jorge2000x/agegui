// Package keychain guarda a chave privada no keychain do sistema (Secret Service:
// KWallet ou GNOME Keyring), pelo utilitário secret-tool (libsecret).
//
// Por que secret-tool e não uma biblioteca Go: evita uma dependência nova que não
// pôde ser verificada ao escrever este código. Dá para trocar depois por
// github.com/zalando/go-keyring, mantendo esta mesma API.
//
// Regras de segurança:
//   - o segredo nunca vai na linha de comando, que fica visível a outros usuários
//     em /proc e no ps. Entra pelo stdin e sai pelo stdout;
//   - a escrita e a leitura passam direto pela memória protegida (memguard), sem
//     cópias intermediárias do exec no heap (ver Save e Load);
//   - mensagens de erro nunca incluem a saída do secret-tool, que pode citar o
//     segredo.
//
// Só Linux. macOS e Windows não são suportados nesta versão (ver SECURITY.md).
package keychain

import (
	"errors"
	"io"
	"os/exec"
	"strings"

	"github.com/awnumar/memguard"
)

// attrService é o atributo "service" usado para achar as chaves do app.
const attrService = "agegui"

// maxSecretSize é o mesmo limite de keys.MaxKeyFileSize. Não importamos o pacote
// keys para não criar dependência circular entre keys, service e keychain.
const maxSecretSize = 64 << 10

var (
	// ErrUnavailable: secret-tool não está instalado, o serviço de senhas não
	// responde ou a operação falhou por motivo do sistema.
	ErrUnavailable = errors.New("keychain do sistema indisponível (instale libsecret-tools e tenha um serviço de senhas ativo)")

	// ErrNotFound: nenhuma chave guardada para a chave pública informada.
	ErrNotFound = errors.New("chave não encontrada no keychain")

	// ErrTooLarge: o conteúdo guardado passa de maxSecretSize.
	ErrTooLarge = errors.New("conteúdo grande demais para o keychain")

	// ErrInvalidPublicKey: o texto não tem a forma de uma chave pública do age.
	// Recusado antes de chamar o secret-tool, porque a chave vira argumento de
	// linha de comando. Uma chave PRIVADA colada aqui iria para o argv, visível
	// a outros usuários em /proc.
	ErrInvalidPublicKey = errors.New("a chave informada não é uma chave pública do age (age1…)")

	// ErrDeleteFailed: o secret-tool não removeu o item. A documentação dele não
	// distingue "não existe" de "serviço indisponível", então a mensagem cobre os dois.
	ErrDeleteFailed = errors.New("não foi possível remover a chave do keychain: ela pode não existir, ou o serviço de senhas está indisponível")
)

// maxPublicKeyLen cobre a maior chave pública prevista: a híbrida, de cerca de 2 KB.
const maxPublicKeyLen = 4096

// checkPublicKey aceita só texto com a forma de uma chave pública do age: começa
// com "age1" e não tem espaço nem quebra de linha. Nenhum prefixo de chave privada
// ("AGE-SECRET-KEY") passa. Roda antes de qualquer chamada ao secret-tool.
func checkPublicKey(pub string) error {
	if !strings.HasPrefix(pub, "age1") || len(pub) > maxPublicKeyLen || strings.ContainsAny(pub, " \t\r\n") {
		return ErrInvalidPublicKey
	}
	return nil
}

// tool devolve o caminho absoluto do secret-tool, resolvido pelo PATH.
//
// Por que LookPath e não um caminho fixo: a distribuição pode instalar em lugares
// diferentes. Limite: quem controla o PATH já controla o app; isso não é uma
// fronteira de segurança nova.
func tool() (string, error) {
	p, err := exec.LookPath("secret-tool")
	if err != nil {
		return "", ErrUnavailable
	}
	return p, nil
}

// Save guarda o conteúdo da chave (secret) no keychain, indexado pela chave
// pública pub. Se já existir um item com a mesma chave pública, o secret-tool
// substitui o anterior.
//
// Como funciona: abre o secret-tool com StdinPipe e escreve os bytes direto da
// memória protegida no pipe. A alternativa cmd.Stdin = bytes.NewReader(...) faz o
// exec copiar os dados por um buffer de 32 KiB no heap, que não é zerado.
//
// A saída do secret-tool é descartada (Stdout e Stderr nil): ela não deve conter
// o segredo, mas não queremos o risco de ecoá-lo na interface.
func Save(pub string, secret []byte) error {
	if len(secret) > maxSecretSize {
		return ErrTooLarge
	}
	if err := checkPublicKey(pub); err != nil {
		return err
	}
	t, err := tool()
	if err != nil {
		return err
	}
	cmd := exec.Command(t, "store", "--label=agegui "+pub,
		"service", attrService, "public-key", pub)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return ErrUnavailable
	}
	if err := cmd.Start(); err != nil {
		return ErrUnavailable
	}
	// O secret-tool lê até o fim do stdin. Fechar o pipe é o sinal de fim.
	_, werr := stdin.Write(secret)
	cerr := stdin.Close()
	if err := cmd.Wait(); err != nil || werr != nil || cerr != nil {
		return ErrUnavailable
	}
	return nil
}

// Load entrega o conteúdo da chave guardada para pub ao callback use, em memória
// protegida. O buffer é criado e destruído aqui dentro: use recebe um slice que só
// vale durante a chamada e não pode guardá-lo. Quem chama nunca tem a posse do buffer.
//
// Como funciona: lê a saída do secret-tool com StdoutPipe direto para um buffer
// de memória protegida de tamanho máximo + 1. Se a saída for maior que o limite,
// mata o processo antes de esperar por ele (sem isso, o secret-tool ficaria
// bloqueado escrevendo num pipe cheio e o Wait nunca retornaria). Depois do Wait,
// use recebe só os bytes lidos, sem copiá-los para um segundo buffer.
//
// Por que callback: a versão anterior devolvia um buffer novo, copiando o segredo
// de um buffer protegido para outro. Com o callback há um único dono da memória,
// e o escopo do segredo fica visível no código de quem o usa.
//
// Alternativa rejeitada: cmd.Stdout = &bytes.Buffer. Ele cresce por cópia (deixa
// cópias antigas no heap) e o exec copia por um buffer intermediário.
func Load(pub string, use func(secret []byte) error) error {
	if err := checkPublicKey(pub); err != nil {
		return err
	}
	t, err := tool()
	if err != nil {
		return err
	}
	// Buffer protegido antes de iniciar o processo: se a alocação falhar, nenhum
	// secret-tool chega a rodar. memguard.NewBuffer não devolve erro (entra em
	// pânico em falha de alocação).
	raw := memguard.NewBuffer(maxSecretSize + 1)
	defer raw.Destroy()

	cmd := exec.Command(t, "lookup", "service", attrService, "public-key", pub)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return ErrUnavailable
	}
	if err := cmd.Start(); err != nil {
		return ErrUnavailable
	}

	n, rerr := io.ReadFull(stdout, raw.Bytes())
	if n > maxSecretSize {
		_ = cmd.Process.Kill() // ver o comentário de Load: evita travar o Wait
	}
	werr := cmd.Wait()

	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return ErrUnavailable
	}
	if n > maxSecretSize {
		return ErrTooLarge
	}
	// secret-tool sai com erro quando não acha o item; também tratamos saída vazia.
	if werr != nil || n == 0 {
		return ErrNotFound
	}
	return use(raw.Bytes()[:n])
}

// Delete remove a chave guardada para pub. Não remove o arquivo de chave que
// possa existir no disco: isso é responsabilidade de quem chama.
//
// Não lê o segredo: usa só "clear", que remove os itens que casam com os atributos.
// Limite: o secret-tool não remove itens bloqueados e não diz isso no código de
// saída; por isso o app não promete remoção que não pode confirmar.
func Delete(pub string) error {
	if err := checkPublicKey(pub); err != nil {
		return err
	}
	t, err := tool()
	if err != nil {
		return err
	}
	if err := exec.Command(t, "clear", "service", attrService, "public-key", pub).Run(); err != nil {
		return ErrDeleteFailed
	}
	return nil
}

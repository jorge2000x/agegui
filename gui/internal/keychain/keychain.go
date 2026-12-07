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
	"fmt"
	"io"
	"os/exec"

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
)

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

// Load devolve o conteúdo da chave guardada para pub, em memória protegida. Quem
// chama deve destruir o buffer com Destroy.
//
// Como funciona: lê a saída do secret-tool com StdoutPipe direto para um buffer
// de memória protegida de tamanho máximo + 1. Se a saída for maior que o limite,
// mata o processo antes de esperar por ele (sem isso, o secret-tool ficaria
// bloqueado escrevendo num pipe cheio e o Wait nunca retornaria). No fim copia o
// conteúdo para um buffer do tamanho exato e destrói o temporário.
//
// Alternativa rejeitada: cmd.Stdout = &bytes.Buffer. Ele cresce por cópia (deixa
// cópias antigas no heap) e o exec copia por um buffer intermediário.
func Load(pub string) (*memguard.LockedBuffer, error) {
	t, err := tool()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(t, "lookup", "service", attrService, "public-key", pub)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := cmd.Start(); err != nil {
		return nil, ErrUnavailable
	}

	raw, err := memguard.NewBuffer(maxSecretSize + 1)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("reservando memória protegida: %w", err)
	}
	defer raw.Destroy()

	n, rerr := io.ReadFull(stdout, raw.Bytes())
	if n > maxSecretSize {
		_ = cmd.Process.Kill() // ver o comentário de Load: evita travar o Wait
	}
	werr := cmd.Wait()

	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return nil, ErrUnavailable
	}
	if n > maxSecretSize {
		return nil, ErrTooLarge
	}
	// secret-tool sai com erro quando não acha o item; também tratamos saída vazia.
	if werr != nil || n == 0 {
		return nil, ErrNotFound
	}

	out, err := memguard.NewBuffer(n)
	if err != nil {
		return nil, fmt.Errorf("reservando memória protegida: %w", err)
	}
	copy(out.Bytes(), raw.Bytes()[:n])
	return out, nil
}

// Delete remove a chave guardada para pub. Não remove o arquivo de chave que
// possa existir no disco: isso é responsabilidade de quem chama.
func Delete(pub string) error {
	t, err := tool()
	if err != nil {
		return err
	}
	if err := exec.Command(t, "clear", "service", attrService, "public-key", pub).Run(); err != nil {
		return ErrNotFound
	}
	return nil
}

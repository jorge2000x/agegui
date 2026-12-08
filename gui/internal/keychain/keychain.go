//go:build linux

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
//   - toda operação tem contexto: um serviço de senhas bloqueado ou um prompt de
//     desbloqueio não pode travar o app para sempre;
//   - mensagens de erro nunca incluem a saída do secret-tool, que pode citar o
//     segredo.
//
// Só Linux: o arquivo tem build tag linux, então o cross-compile para outro SO
// falha alto, em vez de compilar um keychain que não funciona.
package keychain

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"time"

	"github.com/awnumar/memguard"

	"github.com/jorge2000x/agegui/gui/internal/keys"
)

// attrService é o atributo "service" usado para achar as chaves do app.
const attrService = "agegui"

// MaxSecretSize é o limite do conteúdo guardado. É o mesmo de keys.MaxKeyFileSize,
// porque o conteúdo guardado é o arquivo de chave inteiro. Uma constante só, para
// os dois limites não divergirem.
const MaxSecretSize = keys.MaxKeyFileSize

// waitDelay: depois que o contexto é cancelado e o processo é morto, o exec espera
// este tempo pelos pipes antes de fechá-los à força. Evita que um filho que não
// lê ou não escreve deixe o Wait preso.
const waitDelay = 5 * time.Second

var (
	// ErrUnavailable: secret-tool não está instalado ou não foi possível iniciá-lo.
	ErrUnavailable = errors.New("keychain do sistema indisponível (instale libsecret-tools e tenha um serviço de senhas ativo)")

	// ErrNotFound: a leitura funcionou e não há nenhuma chave para a chave pública.
	ErrNotFound = errors.New("chave não encontrada no keychain")

	// ErrLookupFailed: a leitura falhou. O secret-tool não distingue "item não existe"
	// de "serviço bloqueado ou indisponível", então a mensagem cobre os dois casos.
	ErrLookupFailed = errors.New("não foi possível ler a chave do keychain: ela pode não existir, ou o serviço de senhas está bloqueado ou indisponível")

	// ErrTooLarge: o conteúdo guardado passa de MaxSecretSize.
	ErrTooLarge = errors.New("conteúdo grande demais para o keychain")

	// ErrEmptySecret: conteúdo vazio não é guardado; um item vazio seria lido como "não encontrado".
	ErrEmptySecret = errors.New("conteúdo vazio não pode ser guardado no keychain")

	// ErrInvalidPublicKey: a chave pública não é válida. Recusada antes de chamar o
	// secret-tool, porque a chave vira argumento de linha de comando. Uma chave
	// PRIVADA colada aqui iria para o argv, visível a outros usuários em /proc.
	ErrInvalidPublicKey = keys.ErrInvalidPublicKey

	// ErrDeleteFailed: o secret-tool não confirmou a remoção. Ver Delete.
	ErrDeleteFailed = errors.New("o keychain não confirmou a remoção: a chave pode não existir, ou o serviço está bloqueado")

	// ErrTimedOut: o serviço de senhas não respondeu dentro do prazo. Pode estar
	// esperando o usuário desbloquear a carteira.
	ErrTimedOut = errors.New("o serviço de senhas não respondeu a tempo (pode estar esperando o desbloqueio)")
)

// checkPublicKey confere a chave pública com o parser do age (ver keys.ValidPublicKey).
func checkPublicKey(pub string) error {
	return keys.ValidPublicKey(pub)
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

// ctxError troca o erro genérico por ErrTimedOut quando o motivo foi o contexto.
// Assim quem chama sabe que o problema é prazo, não falha do sistema.
func ctxError(ctx context.Context, fallback error) error {
	if ctx.Err() != nil {
		return ErrTimedOut
	}
	return fallback
}

// Save guarda o conteúdo da chave (secret) no keychain, indexado pela chave
// pública pub. Se já existir um item com a mesma chave pública, o secret-tool
// substitui o anterior.
//
// Como funciona: abre o secret-tool com StdinPipe e escreve os bytes direto da
// memória protegida no pipe. A alternativa cmd.Stdin = bytes.NewReader(...) faz o
// exec copiar os dados por um buffer no heap, que não é zerado.
//
// A saída do secret-tool é descartada (Stdout e Stderr nil): ela não deve conter
// o segredo, mas não queremos o risco de ecoá-lo na interface.
func Save(ctx context.Context, pub string, secret []byte) error {
	if len(secret) == 0 {
		return ErrEmptySecret
	}
	if len(secret) > MaxSecretSize {
		return ErrTooLarge
	}
	if err := checkPublicKey(pub); err != nil {
		return err
	}
	t, err := tool()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, t, "store", "--label=agegui "+pub,
		"service", attrService, "public-key", pub)
	cmd.WaitDelay = waitDelay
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
		return ctxError(ctx, ErrUnavailable)
	}
	return nil
}

// Load entrega o conteúdo da chave guardada para pub ao callback use, em memória
// protegida. O buffer é criado e destruído aqui dentro: use recebe um slice que só
// vale durante a chamada e não pode guardá-lo. Quem chama nunca tem a posse do buffer.
//
// Como funciona: lê a saída do secret-tool com StdoutPipe direto para um buffer
// protegido de tamanho máximo + 1. Se a saída for maior que o limite, mata o
// processo antes de esperar por ele (sem isso, o secret-tool ficaria bloqueado
// escrevendo num pipe cheio e o Wait nunca retornaria). Depois do Wait, use recebe
// só os bytes lidos, sem copiá-los para um segundo buffer.
//
// Ordem das checagens: prazo, falha de leitura, tamanho, código de saída, vazio.
// Código de saída diferente de zero vira ErrLookupFailed, nunca ErrNotFound: se o
// serviço estiver bloqueado, o app não pode concluir "a chave não existe".
func Load(ctx context.Context, pub string, use func(secret []byte) error) error {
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
	raw := memguard.NewBuffer(MaxSecretSize + 1)
	defer raw.Destroy()

	cmd := exec.CommandContext(ctx, t, "lookup", "service", attrService, "public-key", pub)
	cmd.WaitDelay = waitDelay
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return ErrUnavailable
	}
	if err := cmd.Start(); err != nil {
		return ErrUnavailable
	}

	n, rerr := io.ReadFull(stdout, raw.Bytes())
	if n > MaxSecretSize {
		_ = cmd.Process.Kill() // evita travar o Wait com o pipe cheio
	}
	werr := cmd.Wait()

	if ctx.Err() != nil {
		return ErrTimedOut
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return ErrUnavailable
	}
	if n > MaxSecretSize {
		return ErrTooLarge
	}
	if werr != nil {
		return ErrLookupFailed
	}
	if n == 0 {
		return ErrNotFound
	}
	return use(raw.Bytes()[:n])
}

// Delete pede ao keychain que remova a chave guardada para pub. Não lê o segredo:
// usa só "clear".
//
// Limite importante: o secret-tool não remove itens bloqueados, e o código de saída
// não diz se algo foi removido ou se nada casou. Por isso o erro ErrDeleteFailed
// significa "não confirmado", e a GUI não deve afirmar que a chave foi apagada com
// certeza. Não remove arquivo de chave que exista no disco.
func Delete(ctx context.Context, pub string) error {
	if err := checkPublicKey(pub); err != nil {
		return err
	}
	t, err := tool()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, t, "clear", "service", attrService, "public-key", pub)
	cmd.WaitDelay = waitDelay
	if err := cmd.Run(); err != nil {
		return ctxError(ctx, ErrDeleteFailed)
	}
	return nil
}

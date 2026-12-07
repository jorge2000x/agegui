// Package service faz as operações de arquivo da GUI: criptografar e
// descriptografar um arquivo de origem para um destino.
//
// A saída vai para um arquivo temporário e só vira o destino no final. Assim,
// um erro não deixa texto claro parcial no lugar do arquivo. Alternativa
// rejeitada: gravar direto no destino, porque um erro no meio deixaria saída
// parcial.
//
// O temporário é criado com renameio (github.com/google/renameio/v2). Se o app
// recebe SIGINT ou SIGTERM antes do fim, RemoveActiveTemps apaga o temporário.
//
// Limite: em sistemas de arquivos sem hard link (ex.: FAT, exFAT), a proteção
// contra sobrescrita sem confirmação volta a ser uma checagem seguida de rename.
// Veja publish.
package service

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/awnumar/memguard"
	"github.com/google/renameio/v2"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
)

// Erros de validação. ErrSameFile impede que a origem seja apagada: se origem e
// destino fossem o mesmo arquivo, a gravação a destruiria.
// ErrExists sai quando o destino já existe e Overwrite é falso.
// ErrNotRegular recusa diretórios, dispositivos e similares.
var (
	ErrSameFile   = errors.New("a origem e o destino são o mesmo arquivo")
	ErrNotRegular = errors.New("a origem não é um arquivo comum")
	ErrExists     = errors.New("o destino já existe; confirme a sobrescrita")
)

// Options controla o comportamento das operações.
// Os campos são opcionais: o valor zero (false) é o comportamento mais seguro.
type Options struct {
	// Overwrite permite substituir um destino existente. Sem isso, um destino
	// existente gera ErrExists. Com isso, a gravação troca o arquivo antigo pelo novo.
	Overwrite bool
	// Armored grava a saída criptografada em armadura ASCII (somente ao criptografar).
	// Ao descriptografar, é ignorado: a armadura é detectada sozinha na leitura.
	Armored bool
}

// Temporários ativos: arquivos criados por transform que ainda não viraram o
// destino. RemoveActiveTemps lê esta lista quando o app recebe um sinal.
var (
	activeMu    sync.Mutex
	activeTemps = map[string]struct{}{}
)

// EncryptFile criptografa src com a senha e grava em dst. pass é emprestado:
// quem criou o buffer da senha o destrói. Aqui nada é zerado.
// A gravação segue as garantias de transform.
func EncryptFile(src, dst string, pass *memguard.LockedBuffer, opts Options) error {
	return transform(src, dst, opts, func(out io.Writer, in io.Reader) error {
		return agecrypt.EncryptStream(out, in, pass, opts.Armored)
	})
}

// DecryptFile descriptografa src com a senha e grava em dst. pass é emprestado:
// quem criou o buffer da senha o destrói. Aqui nada é zerado.
// O age só libera o texto claro depois de autenticar os blocos. Por isso o
// arquivo final só aparece se a operação inteira der certo.
func DecryptFile(src, dst string, pass *memguard.LockedBuffer, opts Options) error {
	return transform(src, dst, opts, func(out io.Writer, in io.Reader) error {
		return agecrypt.DecryptStream(out, in, pass)
	})
}

// RemoveActiveTemps apaga os temporários que ainda estão abertos. main a chama
// dentro do tratador de SIGINT e SIGTERM.
//
// Por que só os.Remove: PendingFile.Cleanup não é thread-safe, e o tratador roda
// em outra goroutine. Remover o arquivo direto basta, porque o processo encerra
// logo depois. Alternativa rejeitada: chamar Cleanup aqui, o que criaria corrida
// com a goroutine que grava.
func RemoveActiveTemps() {
	activeMu.Lock()
	defer activeMu.Unlock()
	for name := range activeTemps {
		_ = os.Remove(name)
	}
}

func trackTemp(name string) {
	activeMu.Lock()
	defer activeMu.Unlock()
	activeTemps[name] = struct{}{}
}

func untrackTemp(name string) {
	activeMu.Lock()
	defer activeMu.Unlock()
	delete(activeTemps, name)
}

// transform aplica fn de src para dst com as garantias do pacote. Passos:
//
//  1. Abre a origem e confere o arquivo aberto (fstat), não o caminho. Assim o
//     que é verificado é o que será lido. Origem que não é arquivo comum
//     gera ErrNotRegular.
//  2. Checagem rápida do destino: não pode ser o mesmo arquivo da origem
//     (ErrSameFile) e, sem Overwrite, não pode existir (ErrExists). Serve para
//     falhar antes de criptografar. A garantia final vem do passo 5.
//  3. Cria o temporário com renameio no MESMO diretório do destino, com
//     permissão 0600.
//  4. Grava com fn.
//  5. publish: troca o temporário pelo destino (ver publish).
//
// Por que o mesmo diretório: rename e link só funcionam dentro do mesmo sistema
// de arquivos. Assim o destino aparece completo ou não aparece.
//
// Por que renameio e não os.CreateTemp: renameio cuida da permissão e da
// limpeza. Alternativa: escrever a limpeza à mão aqui. Não foi feito, para ter
// menos código de arquivo para manter.
//
// Se algo falha antes da publicação, o temporário é fechado e removido. O nome
// do temporário fica registrado enquanto a operação roda, para RemoveActiveTemps.
func transform(src, dst string, opts Options, fn func(out io.Writer, in io.Reader) error) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("abrindo a origem: %w", err)
	}
	defer in.Close()

	srcInfo, err := in.Stat()
	if err != nil {
		return fmt.Errorf("lendo a origem: %w", err)
	}
	if !srcInfo.Mode().IsRegular() {
		return ErrNotRegular
	}

	if dstInfo, err := os.Stat(dst); err == nil {
		if os.SameFile(srcInfo, dstInfo) {
			return ErrSameFile
		}
		if !opts.Overwrite {
			return ErrExists
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("verificando o destino: %w", err)
	}

	tmp, err := renameio.TempFile(filepath.Dir(dst), dst)
	if err != nil {
		return fmt.Errorf("criando o arquivo temporário: %w", err)
	}
	name := tmp.Name()
	trackTemp(name)
	defer untrackTemp(name)

	// Só roda se a publicação não terminou. Depois dela, Cleanup não faz nada.
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Cleanup()
		}
	}()

	if err := fn(tmp, in); err != nil {
		return err
	}
	if err := publish(tmp, dst, opts.Overwrite); err != nil {
		return err
	}
	committed = true
	return nil
}

// publish coloca o temporário no lugar de dst.
//
// Com Overwrite, a troca é um rename atômico (CloseAtomicallyReplace): o destino
// antigo é substituído de uma vez.
//
// Sem Overwrite, usamos link(2) em vez de rename. link falha se dst já existir,
// então um arquivo que apareça durante a criptografia não é substituído. Isso
// fecha a janela de corrida (item 2.2 da revisão). Depois do link, o nome
// temporário é removido; o conteúdo continua em dst.
//
// Limite: link não existe em todo sistema de arquivos (FAT, exFAT). Nesse caso,
// voltamos a checar a existência e a fazer rename. Esse caminho tem a corrida
// descrita em transform.
//
// Se o link dá certo e a remoção do temporário falha, a operação devolve o erro
// mesmo com dst gravado. Cleanup tenta remover o temporário de novo. Caso raro:
// o temporário fica na pasta de destino, com o mesmo conteúdo de dst.
func publish(tmp *renameio.PendingFile, dst string, overwrite bool) error {
	if overwrite {
		if err := tmp.CloseAtomicallyReplace(); err != nil {
			return fmt.Errorf("finalizando o destino: %w", err)
		}
		return nil
	}

	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("gravando no disco: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("fechando o temporário: %w", err)
	}
	name := tmp.Name()

	err := os.Link(name, dst)
	if err == nil {
		if err := os.Remove(name); err != nil {
			return fmt.Errorf("removendo o temporário: %w", err)
		}
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return ErrExists
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EXDEV) {
		// Sem hard link neste sistema de arquivos. Checagem e rename, com a corrida.
		if _, statErr := os.Lstat(dst); statErr == nil {
			return ErrExists
		}
		if err := os.Rename(name, dst); err != nil {
			return fmt.Errorf("finalizando o destino: %w", err)
		}
		return nil
	}
	return fmt.Errorf("finalizando o destino: %w", err)
}

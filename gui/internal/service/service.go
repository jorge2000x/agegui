// Package service faz as operações de arquivo da GUI: criptografar e
// descriptografar um arquivo de origem para um destino.
//
// A saída vai para um arquivo temporário e só vira o destino no final. Assim,
// um erro não deixa texto claro parcial no lugar do arquivo. Alternativa
// rejeitada: gravar direto no destino, porque um erro no meio deixaria saída
// parcial.
//
// Limite: a checagem de existência do destino não é atômica. Veja transform.
package service

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
	"github.com/jorge2000x/agegui/gui/internal/secmem"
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

// EncryptFile criptografa src com a senha e grava em dst. pass é emprestado:
// quem criou o buffer da senha o destrói. Aqui nada é zerado.
// A gravação segue as garantias de transform.
func EncryptFile(src, dst string, pass *secmem.Buffer, opts Options) error {
	return transform(src, dst, opts, func(out io.Writer, in io.Reader) error {
		return agecrypt.EncryptStream(out, in, pass, opts.Armored)
	})
}

// DecryptFile descriptografa src com a senha e grava em dst. pass é emprestado:
// quem criou o buffer da senha o destrói. Aqui nada é zerado.
// O age só libera o texto claro depois de autenticar os blocos. Por isso o
// arquivo final só aparece se a operação inteira der certo.
func DecryptFile(src, dst string, pass *secmem.Buffer, opts Options) error {
	return transform(src, dst, opts, func(out io.Writer, in io.Reader) error {
		return agecrypt.DecryptStream(out, in, pass)
	})
}

// transform aplica fn de src para dst com as garantias do pacote. Passos:
//
//  1. Checa a origem: deve ser arquivo comum (ErrNotRegular, se não for).
//  2. Checa o destino: não pode ser o mesmo arquivo da origem (ErrSameFile)
//     e, sem Overwrite, não pode existir (ErrExists).
//  3. Grava num temporário (permissão 0600) no MESMO diretório do destino.
//  4. Sync, para garantir que os dados foram para o disco.
//  5. Rename do temporário para o destino.
//
// Por que o mesmo diretório: rename só é atômico dentro do mesmo sistema de
// arquivos. Assim o destino aparece completo ou não aparece.
//
// Limite conhecido (item 2.2 da revisão, ainda pendente): a checagem de
// existência acontece antes da gravação e não é atômica. Se alguém criar o
// destino durante a operação, o Rename o substitui sem aviso.
//
// Se algo falha antes do Rename, o temporário é fechado e removido.
func transform(src, dst string, opts Options, fn func(out io.Writer, in io.Reader) error) error {
	srcInfo, err := os.Stat(src)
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

	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("abrindo a origem: %w", err)
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".agegui-*.tmp")
	if err != nil {
		return fmt.Errorf("criando o arquivo temporário: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := fn(tmp, in); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("gravando no disco: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("fechando o temporário: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("finalizando o destino: %w", err)
	}
	committed = true
	return nil
}

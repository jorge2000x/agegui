// Package service implementa as operações de arquivo da GUI: criptografar e
// descriptografar arquivos com segurança para o destino. Não depende do Qt.
//
// Garantias:
//   - a saída é escrita num arquivo temporário (0600) no mesmo diretório do destino
//     e só vira o destino final depois de Sync e Rename atômico;
//   - em qualquer erro o temporário é removido, então texto claro parcial não
//     fica no destino;
//   - origem e destino não podem ser o mesmo arquivo;
//   - o destino não é sobrescrito sem Options.Overwrite;
//   - a senha é zerada pelo pacote, mesmo em erro (ver agecrypt).
//
// Limitação: se o processo for morto no meio, o temporário `.agegui-*.tmp` pode
// sobrar no diretório. Remover um arquivo não apaga seus blocos do disco.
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

var (
	ErrSameFile   = errors.New("a origem e o destino são o mesmo arquivo")
	ErrNotRegular = errors.New("a origem não é um arquivo comum")
	ErrExists     = errors.New("o destino já existe; confirme a sobrescrita")
)

// Options controla o comportamento das operações.
type Options struct {
	// Overwrite permite substituir um destino existente.
	Overwrite bool
	// Armored grava a saída criptografada em armadura ASCII (somente ao criptografar).
	Armored bool
}

// EncryptFile criptografa src com a senha e grava em dst. pass é zerado.
func EncryptFile(src, dst string, pass []byte, opts Options) error {
	defer secmem.WipeSlice(pass)
	return transform(src, dst, opts, func(out io.Writer, in io.Reader) error {
		return agecrypt.EncryptStream(out, in, pass, opts.Armored)
	})
}

// DecryptFile descriptografa src com a senha e grava em dst. pass é zerado.
func DecryptFile(src, dst string, pass []byte, opts Options) error {
	defer secmem.WipeSlice(pass)
	return transform(src, dst, opts, func(out io.Writer, in io.Reader) error {
		return agecrypt.DecryptStream(out, in, pass)
	})
}

// transform aplica fn de src para dst com as garantias do pacote.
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

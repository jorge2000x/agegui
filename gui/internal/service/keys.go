package service

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
	"github.com/google/renameio/v2"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
)

// EncryptFileTo cifra src para as chaves públicas rs e grava em dst, com as mesmas
// garantias de EncryptFile: temporário no mesmo diretório, sem saída parcial.
func EncryptFileTo(src, dst string, rs []age.Recipient, opts Options) error {
	return transform(src, dst, opts, func(out io.Writer, in io.Reader) error {
		return agecrypt.EncryptToRecipients(out, in, rs, opts.Armored)
	})
}

// DecryptFileWith descriptografa src com as chaves privadas ids. O arquivo final
// só aparece se a operação inteira der certo.
func DecryptFileWith(src, dst string, ids []age.Identity, opts Options) error {
	return transform(src, dst, opts, func(out io.Writer, in io.Reader) error {
		return agecrypt.DecryptWithIdentities(out, in, ids)
	})
}

// WriteNew cria dst com o conteúdo produzido por fn. Usa o mesmo caminho atômico
// de transform: temporário 0600 no mesmo diretório e publicação sem sobrescrever
// (link ou renameat2). Se fn falha, dst não existe.
//
// É para conteúdo que não vem de outro arquivo, como uma chave recém-gerada.
func WriteNew(dst string, fn func(out io.Writer) error) error {
	if _, err := os.Lstat(dst); err == nil {
		return ErrExists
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

	committed := false
	defer func() {
		if !committed {
			_ = tmp.Cleanup()
		}
	}()

	if err := fn(tmp); err != nil {
		return err
	}
	if err := publish(tmp, dst, false); err != nil {
		return err
	}
	committed = true
	return nil
}

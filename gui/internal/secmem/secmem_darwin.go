//go:build darwin

package secmem

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// protectPages aplica a proteção do macOS na região do segredo.
// New chama esta função depois do mlock.
//
// MADV_ZERO_WIRED_PAGES faz o kernel zerar as páginas travadas (wired) quando o
// processo termina. Isso vale mesmo se Destroy não for chamado. A proteção só age
// no fim do processo, então Destroy continua necessário durante a execução.
func protectPages(data []byte) error {
	if err := unix.Madvise(data, unix.MADV_ZERO_WIRED_PAGES); err != nil {
		return fmt.Errorf("secmem: madvise(MADV_ZERO_WIRED_PAGES): %w", err)
	}
	return nil
}

// hardenOS não faz nada no macOS. Não há equivalente seguro a PR_SET_DUMPABLE.
//
// Alternativa rejeitada: PT_DENY_ATTACH. Ele impediria a depuração legítima.
func hardenOS() error {
	return nil
}

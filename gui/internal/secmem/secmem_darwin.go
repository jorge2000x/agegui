//go:build darwin

package secmem

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// protectPages aplica proteções específicas do macOS: as páginas travadas
// (wired) são zeradas pelo kernel quando o processo termina, mesmo que
// Destroy não seja chamado.
func protectPages(data []byte) error {
	if err := unix.Madvise(data, unix.MADV_ZERO_WIRED_PAGES); err != nil {
		return fmt.Errorf("secmem: madvise(MADV_ZERO_WIRED_PAGES): %w", err)
	}
	return nil
}

// hardenOS não tem equivalente seguro no macOS: PT_DENY_ATTACH impediria
// depuração legítima e encerraria o processo se houver depurador anexado.
func hardenOS() error {
	return nil
}

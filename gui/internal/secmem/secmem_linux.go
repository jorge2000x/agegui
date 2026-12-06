//go:build linux

package secmem

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// protectPages aplica proteções específicas do Linux à região do segredo.
func protectPages(data []byte) error {
	// Exclui as páginas de qualquer core dump (inclusive via pipe do systemd-coredump).
	if err := unix.Madvise(data, unix.MADV_DONTDUMP); err != nil {
		return fmt.Errorf("secmem: madvise(MADV_DONTDUMP): %w", err)
	}
	// Processos filhos (ex.: seletores de arquivo abertos pela GUI) recebem páginas zeradas.
	// MADV_WIPEONFORK existe desde o Linux 4.14; em kernels mais antigos é ignorado.
	if err := unix.Madvise(data, unix.MADV_WIPEONFORK); err != nil {
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
			return fmt.Errorf("secmem: madvise(MADV_WIPEONFORK): %w", err)
		}
	}
	return nil
}

// hardenOS impede core dumps mesmo quando core_pattern usa pipe, e bloqueia
// ptrace e leitura de /proc/<pid>/mem por outros processos do mesmo usuário.
func hardenOS() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("secmem: prctl(PR_SET_DUMPABLE): %w", err)
	}
	return nil
}

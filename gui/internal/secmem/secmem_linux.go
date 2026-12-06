//go:build linux

package secmem

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// protectPages aplica as proteções do Linux na região do segredo.
// New chama esta função depois do mlock.
func protectPages(data []byte) error {
	// MADV_DONTDUMP tira as páginas do segredo de qualquer core dump. Vale também
	// quando core_pattern usa pipe, como o systemd-coredump.
	if err := unix.Madvise(data, unix.MADV_DONTDUMP); err != nil {
		return fmt.Errorf("secmem: madvise(MADV_DONTDUMP): %w", err)
	}
	// MADV_WIPEONFORK faz os filhos criados por fork receberem essas páginas zeradas.
	// Exemplo: seletores de arquivo abertos pela GUI. Existe desde o Linux 4.14.
	// Em kernels mais antigos o pedido é ignorado (EINVAL ou ENOSYS), por isso
	// esses dois erros não são tratados como falha.
	if err := unix.Madvise(data, unix.MADV_WIPEONFORK); err != nil {
		if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
			return fmt.Errorf("secmem: madvise(MADV_WIPEONFORK): %w", err)
		}
	}
	return nil
}

// hardenOS aplica as proteções do Linux no processo inteiro. Harden chama esta função.
//
// PR_SET_DUMPABLE = 0 faz três coisas:
//   - impede core dump, mesmo quando core_pattern usa pipe;
//   - impede ptrace por outros processos do mesmo usuário;
//   - impede que esses processos leiam /proc/<pid>/mem.
//
// Root continua conseguindo ler a memória.
//
// unix.Prctl existe só no Linux. Por isso este código fica num arquivo separado.
func hardenOS() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("secmem: prctl(PR_SET_DUMPABLE): %w", err)
	}
	return nil
}

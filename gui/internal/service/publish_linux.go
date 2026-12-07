//go:build linux

package service

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// publishNoOverwrite move name para dst sem sobrescrever se dst já existir.
// No Linux usa renameat2(RENAME_NOREPLACE) em uma única chamada atômica; se o
// sistema de arquivos não suportar (ex.: FAT/exFAT), faz fallback para Lstat+Rename.
func publishNoOverwrite(name, dst string) error {
	err := unix.Renameat2(unix.AT_FDCWD, name, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.EEXIST) {
		return ErrExists
	}
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EPERM) {
		if _, statErr := os.Lstat(dst); statErr == nil {
			return ErrExists
		}
		if renameErr := os.Rename(name, dst); renameErr != nil {
			return fmt.Errorf("finalizando o destino: %w", renameErr)
		}
		return nil
	}
	return fmt.Errorf("finalizando o destino: %w", err)
}

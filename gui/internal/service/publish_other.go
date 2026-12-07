//go:build !linux

package service

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// publishNoOverwrite usa link(2) + remove fora do Linux para evitar sobrescrita atômica.
func publishNoOverwrite(name, dst string) error {
	err := os.Link(name, dst)
	if err == nil {
		if rmErr := os.Remove(name); rmErr != nil {
			return fmt.Errorf("removendo o temporário: %w", rmErr)
		}
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return ErrExists
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EXDEV) {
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

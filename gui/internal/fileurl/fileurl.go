// Package fileurl converte o caminho que o FileDialog devolve em caminho local.
// Só aceita arquivos locais.
package fileurl

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
)

// ErrNotLocal indica uma URL que não é um arquivo local (smb://, sftp://, file://host/...).
var ErrNotLocal = errors.New("apenas arquivos locais são suportados")

// ToPath devolve o caminho limpo de s. Uma string vazia devolve "" sem erro.
func ToPath(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if !strings.Contains(s, "://") {
		return filepath.Clean(s), nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "file" {
		return "", ErrNotLocal
	}
	if u.Host != "" && u.Host != "localhost" {
		return "", ErrNotLocal
	}
	return filepath.Clean(u.Path), nil
}

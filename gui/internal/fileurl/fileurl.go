// Package fileurl converte o caminho que o FileDialog devolve em caminho local.
// O FileDialog (KDE/Qt) devolve URLs file://. Este pacote aceita só arquivos
// locais e recusa o resto.
//
// Alternativa rejeitada: usar QUrl do Qt dentro do Go. Sem Qt, este pacote fica
// simples de testar.
package fileurl

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
)

// ErrNotLocal indica uma URL que não é um arquivo local (smb://, sftp://, file://host/...).
// Motivo: um caminho remoto lido como local daria comportamento inesperado.
var ErrNotLocal = errors.New("apenas arquivos locais são suportados")

// ToPath devolve o caminho limpo de s. Uma string vazia devolve "" sem erro.
//
// Texto sem "://" é só limpo com filepath.Clean. Ele não vira caminho absoluto.
// URLs file:// são convertidas. u.Path já vem decodificado (%20 vira espaço).
// "localhost" é aceito como host local. Esquemas que não são file e hosts
// remotos são recusados com ErrNotLocal.
//
// Limite: um caminho local que tenha "://" no nome é tratado como URL e recusado.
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

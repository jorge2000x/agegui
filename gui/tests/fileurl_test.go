package tests

import (
	"errors"
	"github.com/jorge2000x/agegui/gui/internal/fileurl"
	"testing"
)

// TestToPath confere a conversão de texto para caminho local.
// Aceita caminho puro, file:// com ou sem host "localhost", e espaço codificado como %20.
// Texto vazio devolve "" sem erro.
func TestToPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"/home/u/arquivo.txt", "/home/u/arquivo.txt"},
		{"file:///home/u/arquivo.txt", "/home/u/arquivo.txt"},
		{"file://localhost/home/u/a.txt", "/home/u/a.txt"},
		{"file:///home/u/com%20espaco.txt", "/home/u/com espaco.txt"},
	}
	for _, c := range cases {
		got, err := fileurl.ToPath(c.in)
		if err != nil {
			t.Fatalf("fileurl.ToPath(%q): erro %v", c.in, err)
		}
		if got != c.want {
			t.Fatalf("fileurl.ToPath(%q) = %q, quer %q", c.in, got, c.want)
		}
	}
}

// TestRejectsNonLocal confere que URLs que não são arquivo local dão ErrNotLocal.
// Exemplos: smb (compartilhamento de rede), sftp (servidor remoto), file com outro host
// e http. Assim um endereço remoto não é tratado como arquivo do disco.
func TestRejectsNonLocal(t *testing.T) {
	for _, in := range []string{
		"smb://servidor/compartilhado/a.txt",
		"sftp://host/a.txt",
		"file://servidor-remoto/a.txt",
		"http://exemplo.com/a.txt",
	} {
		if _, err := fileurl.ToPath(in); !errors.Is(err, fileurl.ErrNotLocal) {
			t.Fatalf("fileurl.ToPath(%q): quer fileurl.ErrNotLocal, veio %v", in, err)
		}
	}
}

package fileurl

import (
	"errors"
	"testing"
)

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
		got, err := ToPath(c.in)
		if err != nil {
			t.Fatalf("ToPath(%q): erro %v", c.in, err)
		}
		if got != c.want {
			t.Fatalf("ToPath(%q) = %q, quer %q", c.in, got, c.want)
		}
	}
}

func TestRejectsNonLocal(t *testing.T) {
	for _, in := range []string{
		"smb://servidor/compartilhado/a.txt",
		"sftp://host/a.txt",
		"file://servidor-remoto/a.txt",
		"http://exemplo.com/a.txt",
	} {
		if _, err := ToPath(in); !errors.Is(err, ErrNotLocal) {
			t.Fatalf("ToPath(%q): quer ErrNotLocal, veio %v", in, err)
		}
	}
}

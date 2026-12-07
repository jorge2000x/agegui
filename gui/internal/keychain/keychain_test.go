package keychain

import (
	"errors"
	"testing"
)

// Sem secret-tool no PATH, as operações devem falhar com ErrUnavailable e nunca
// tentar gravar ou ler algo. Isto roda em qualquer máquina, sem o serviço de
// senhas real.
func TestUnavailableWithoutSecretTool(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // diretório vazio: nada executável

	if err := Save("age1xyz", []byte("segredo")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Save: esperado ErrUnavailable, veio %v", err)
	}
	if _, err := Load("age1xyz"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Load: esperado ErrUnavailable, veio %v", err)
	}
	if err := Delete("age1xyz"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Delete: esperado ErrUnavailable, veio %v", err)
	}
}

// Um segredo acima do limite é recusado antes de chamar qualquer programa.
func TestSaveRejectsOversizedSecret(t *testing.T) {
	big := make([]byte, maxSecretSize+1)
	if err := Save("age1xyz", big); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("esperado ErrTooLarge, veio %v", err)
	}
}

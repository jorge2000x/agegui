package keychain

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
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
	called := false
	err := Load("age1xyz", func([]byte) error { called = true; return nil })
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Load: esperado ErrUnavailable, veio %v", err)
	}
	if called {
		t.Fatal("Load chamou o callback sem segredo")
	}
	if err := Delete("age1xyz"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Delete: esperado ErrUnavailable, veio %v", err)
	}
}

// Uma chave PRIVADA no lugar da pública é recusada antes de qualquer execução.
// Mesmo sem secret-tool no PATH, o erro tem que ser ErrInvalidPublicKey: isso
// prova que a validação roda antes da busca do programa e antes do argv.
func TestPrivateKeyRejectedBeforeAnyCommand(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	priv := "AGE-SECRET-KEY-1ABCDEF"
	if err := Delete(priv); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("Delete: esperado ErrInvalidPublicKey, veio %v", err)
	}
	if err := Save(priv, []byte("x")); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("Save: esperado ErrInvalidPublicKey, veio %v", err)
	}
	if err := Load("age1 com espaco", func([]byte) error { return nil }); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("Load: esperado ErrInvalidPublicKey, veio %v", err)
	}
}

// Um segredo acima do limite é recusado antes de chamar qualquer programa.
func TestSaveRejectsOversizedSecret(t *testing.T) {
	big := make([]byte, maxSecretSize+1)
	if err := Save("age1xyz", big); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("esperado ErrTooLarge, veio %v", err)
	}
}

// fakeSecretTool cria um secret-tool de mentira em um diretório temporário. Ele
// imprime o conteúdo de payload e sai com código 0. Assim o caminho de Load (leitura
// do pipe, limite de tamanho, Kill) é testado sem o serviço de senhas real.
// Retorna o diretório, para ser usado como PATH.
func fakeSecretTool(t *testing.T, payload []byte) string {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "payload")
	if err := os.WriteFile(data, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nexec /bin/cat '" + data + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "secret-tool"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Saída exatamente no limite: o callback recebe os bytes completos, sem cortes.
func TestLoadAtLimitDeliversFullSecret(t *testing.T) {
	want := bytes.Repeat([]byte("k"), maxSecretSize)
	t.Setenv("PATH", fakeSecretTool(t, want))

	var got []byte
	err := Load("age1xyz", func(s []byte) error {
		got = append([]byte(nil), s...) // cópia só para comparar; o teste não guarda o original
		return nil
	})
	if err != nil {
		t.Fatalf("esperado sucesso, veio %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("conteúdo entregue diferente: %d bytes, esperado %d", len(got), len(want))
	}
}

// Saída acima do limite: ErrTooLarge, e o callback nunca é chamado. Este é o caso
// que exercita o Kill, porque o processo escreveria mais do que o buffer aceita.
func TestLoadOverLimitIsRefused(t *testing.T) {
	t.Setenv("PATH", fakeSecretTool(t, bytes.Repeat([]byte("k"), maxSecretSize+100)))

	called := false
	err := Load("age1xyz", func([]byte) error { called = true; return nil })
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("esperado ErrTooLarge, veio %v", err)
	}
	if called {
		t.Fatal("callback chamado com saída acima do limite")
	}
}

// Saída vazia é tratada como item não encontrado, sem chamar o callback.
func TestLoadEmptyIsNotFound(t *testing.T) {
	t.Setenv("PATH", fakeSecretTool(t, nil))

	called := false
	err := Load("age1xyz", func([]byte) error { called = true; return nil })
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("esperado ErrNotFound, veio %v", err)
	}
	if called {
		t.Fatal("callback chamado com saída vazia")
	}
}

// Um erro do próprio callback volta ao chamador sem ser trocado.
func TestLoadPropagatesCallbackError(t *testing.T) {
	t.Setenv("PATH", fakeSecretTool(t, []byte("conteudo")))

	sentinel := errors.New("sentinela")
	if err := Load("age1xyz", func([]byte) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("esperado o erro do callback, veio %v", err)
	}
}

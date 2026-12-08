//go:build linux

package keychain

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// keychainValidPub gera uma chave pública X25519 real, para os testes que precisam
// de uma chave válida.
func keychainValidPub(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

// fakeTool cria um secret-tool de mentira em um diretório temporário, com o corpo
// de shell informado, e devolve o diretório para usar como PATH. Assim os
// caminhos de Load, Save e Delete são testados sem o serviço de senhas real.
func fakeTool(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(dir, "secret-tool"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// fakePayload escreve payload em um arquivo e devolve o corpo de shell que o
// imprime, seguido de exit code.
func fakePayload(t *testing.T, payload []byte, exit int) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "payload")
	if err := os.WriteFile(file, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	body := "/bin/cat '" + file + "'"
	if exit != 0 {
		body += "\nexit " + string(rune('0'+exit))
	}
	return body
}

// Sem secret-tool no PATH, as operações falham com ErrUnavailable e nunca chamam
// o callback.
func TestUnavailableWithoutSecretTool(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ctx := context.Background()
	pub := keychainValidPub(t)

	if err := Save(ctx, pub, []byte("segredo")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Save: esperado ErrUnavailable, veio %v", err)
	}
	called := false
	err := Load(ctx, pub, func([]byte) error { called = true; return nil })
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Load: esperado ErrUnavailable, veio %v", err)
	}
	if called {
		t.Fatal("Load chamou o callback sem segredo")
	}
	if err := Delete(ctx, pub); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Delete: esperado ErrUnavailable, veio %v", err)
	}
}

// Chave privada e texto com caractere de controle são recusados antes de qualquer
// execução: mesmo sem secret-tool no PATH, o erro é ErrInvalidPublicKey. Isso prova
// que a validação roda antes da busca do programa e antes do argv.
func TestInvalidPublicKeyRejectedBeforeAnyCommand(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ctx := context.Background()
	valid := keychainValidPub(t)

	for _, bad := range []string{
		"AGE-SECRET-KEY-1ABCDEF",
		"age1 com espaco",
		valid + "\x1b[31m",
		valid + "\x00",
		"age1",
	} {
		if err := Delete(ctx, bad); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("Delete(%q): esperado ErrInvalidPublicKey, veio %v", bad, err)
		}
		if err := Save(ctx, bad, []byte("x")); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("Save(%q): esperado ErrInvalidPublicKey, veio %v", bad, err)
		}
		if err := Load(ctx, bad, func([]byte) error { return nil }); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("Load(%q): esperado ErrInvalidPublicKey, veio %v", bad, err)
		}
	}
}

// Conteúdo vazio e acima do limite são recusados antes de chamar o programa.
func TestSaveRejectsEmptyAndOversized(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	ctx := context.Background()
	pub := keychainValidPub(t)

	if err := Save(ctx, pub, nil); !errors.Is(err, ErrEmptySecret) {
		t.Fatalf("vazio: esperado ErrEmptySecret, veio %v", err)
	}
	if err := Save(ctx, pub, make([]byte, MaxSecretSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("grande: esperado ErrTooLarge, veio %v", err)
	}
}

// Saída exatamente no limite: o callback recebe os bytes completos, sem cortes.
func TestLoadAtLimitDeliversFullSecret(t *testing.T) {
	want := bytes.Repeat([]byte("k"), MaxSecretSize)
	t.Setenv("PATH", fakeTool(t, fakePayload(t, want, 0)))

	var got []byte
	err := Load(context.Background(), keychainValidPub(t), func(s []byte) error {
		got = append([]byte(nil), s...) // cópia só para comparar no teste
		return nil
	})
	if err != nil {
		t.Fatalf("esperado sucesso, veio %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("conteúdo entregue diferente: %d bytes, esperado %d", len(got), len(want))
	}
}

// Saída acima do limite: ErrTooLarge, e o callback nunca é chamado. Exercita o Kill,
// porque o processo escreveria mais do que o buffer aceita.
func TestLoadOverLimitIsRefused(t *testing.T) {
	t.Setenv("PATH", fakeTool(t, fakePayload(t, bytes.Repeat([]byte("k"), MaxSecretSize+100), 0)))

	called := false
	err := Load(context.Background(), keychainValidPub(t), func([]byte) error { called = true; return nil })
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("esperado ErrTooLarge, veio %v", err)
	}
	if called {
		t.Fatal("callback chamado com saída acima do limite")
	}
}

// Código de saída diferente de zero é falha de leitura, NUNCA "não encontrada".
// Mutação que detecta: voltar a mapear qualquer werr para ErrNotFound. Um serviço
// bloqueado não pode fazer o app concluir que a chave não existe.
func TestLoadNonZeroExitIsLookupFailedNotNotFound(t *testing.T) {
	t.Setenv("PATH", fakeTool(t, fakePayload(t, []byte("qualquer"), 3)))

	called := false
	err := Load(context.Background(), keychainValidPub(t), func([]byte) error { called = true; return nil })
	if !errors.Is(err, ErrLookupFailed) {
		t.Fatalf("esperado ErrLookupFailed, veio %v", err)
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatal("falha do serviço classificada como chave inexistente")
	}
	if called {
		t.Fatal("callback chamado com falha de leitura")
	}
}

// Saída vazia com código zero é "não encontrada".
func TestLoadEmptyExitZeroIsNotFound(t *testing.T) {
	t.Setenv("PATH", fakeTool(t, fakePayload(t, nil, 0)))

	err := Load(context.Background(), keychainValidPub(t), func([]byte) error { return nil })
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("esperado ErrNotFound, veio %v", err)
	}
}

// Erro do próprio callback volta sem ser trocado.
func TestLoadPropagatesCallbackError(t *testing.T) {
	t.Setenv("PATH", fakeTool(t, fakePayload(t, []byte("conteudo"), 0)))

	sentinel := errors.New("sentinela")
	if err := Load(context.Background(), keychainValidPub(t), func([]byte) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("esperado o erro do callback, veio %v", err)
	}
}

// Timeout em Load: um secret-tool que nunca responde não pode travar o app. Com
// prazo de 300 ms, a chamada tem que voltar em poucos segundos com ErrTimedOut.
// Mutação que detecta: remover CommandContext (o teste trava até o sleep de 30 s).
func TestLoadTimesOut(t *testing.T) {
	t.Setenv("PATH", fakeTool(t, "exec /bin/sleep 30"))

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := Load(ctx, keychainValidPub(t), func([]byte) error { return nil })
	if !errors.Is(err, ErrTimedOut) {
		t.Fatalf("esperado ErrTimedOut, veio %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Load demorou %v depois do prazo", elapsed)
	}
}

// Timeout em Save: o mesmo para a gravação, com um programa que não lê o stdin.
func TestSaveTimesOut(t *testing.T) {
	t.Setenv("PATH", fakeTool(t, "exec /bin/sleep 30"))

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := Save(ctx, keychainValidPub(t), []byte("segredo de teste"))
	if !errors.Is(err, ErrTimedOut) {
		t.Fatalf("esperado ErrTimedOut, veio %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Save demorou %v depois do prazo", elapsed)
	}
}

// Delete com código de saída de falha vira ErrDeleteFailed, nunca sucesso silencioso.
func TestDeleteFailureIsReported(t *testing.T) {
	t.Setenv("PATH", fakeTool(t, "exit 1"))
	if err := Delete(context.Background(), keychainValidPub(t)); !errors.Is(err, ErrDeleteFailed) {
		t.Fatalf("esperado ErrDeleteFailed, veio %v", err)
	}
}

// As mensagens de erro não podem conter a chave pública nem o caminho do programa.
func TestErrorsDoNotEchoInputs(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	pub := keychainValidPub(t)
	err := Delete(context.Background(), pub)
	if err == nil || strings.Contains(err.Error(), pub) {
		t.Fatalf("erro ausente ou ecoando a chave: %v", err)
	}
}

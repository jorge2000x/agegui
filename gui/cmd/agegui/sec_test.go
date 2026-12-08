package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
)

// Vulnerabilidade: describe é a única ponte entre o erro interno e a tela. Um erro
// que não está na lista explícita não pode ser mostrado com o texto original, porque
// esse texto pode conter caminho, chave ou conteúdo. Esperado: mensagem genérica.
// Mutação que detecta: trocar o caso padrão por err.Error().
func TestSecDescribeHidesUnknownErrors(t *testing.T) {
	const leak = "AGE-SECRET-KEY-1CONTEUDOSECRETOQUENAOPODESAIR"
	msg := describe(fmt.Errorf("falha interna ao ler %s", leak))
	if strings.Contains(msg, leak) {
		t.Fatalf("describe vazou o conteúdo do erro: %q", msg)
	}
	if msg == "" {
		t.Fatal("mensagem vazia para erro desconhecido")
	}
}

// Erros conhecidos devem ser mostrados (não viram genérico), para o usuário saber o
// que corrigir. Mutação que detecta: remover o caso de ErrPassphraseTooShort.
func TestSecDescribeKeepsKnownErrors(t *testing.T) {
	msg := describe(agecrypt.ErrPassphraseTooShort)
	if msg == "" || strings.Contains(msg, "A operação falhou") {
		t.Fatalf("erro conhecido não foi descrito de forma útil: %q", msg)
	}
}

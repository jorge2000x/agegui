package main

import (
	"runtime"
	"strings"
)

// goRuntimeVersion devolve a versão do Go em uso, sem o prefixo "go".
//
// Ex.: runtime.Version() = "go1.25.3" vira "1.25.3", e o rodapé mostra "Go 1.25.3".
//
// Correção: a versão anterior cortava os dois primeiros caracteres sem checar
// nada. Isso dava texto errado em builds de desenvolvimento, cujo nome começa
// com "devel ". Agora usamos strings.TrimPrefix: se o prefixo não existe, o
// texto volta intacto. Nesses builds, o rodapé mostra "Go devel go1.x..." em
// vez de um corte errado.
func goRuntimeVersion() string {
	return strings.TrimPrefix(runtime.Version(), "go")
}

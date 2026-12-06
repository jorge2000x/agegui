package main

import "runtime"

// goRuntimeVersion devolve a versão do Go em uso, sem o prefixo "go".
//
// Ex.: runtime.Version() = "go1.25.3" vira "1.25.3". Assim o rodapé mostra
// "Go 1.25.3" sem repetir o prefixo.
//
// Limite: o corte assume que o texto começa com "go", o que o runtime garante.
// Se isso mudasse, o corte devolveria um texto errado sem avisar. Alternativa:
// strings.TrimPrefix, que deixa o texto intacto quando o prefixo falta.
func goRuntimeVersion() string {
	return runtime.Version()[len("go"):]
}

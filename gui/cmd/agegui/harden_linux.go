//go:build linux

package main

import "golang.org/x/sys/unix"

// hardenProcess impede que outros processos leiam a memória do app.
//
// PR_SET_DUMPABLE = 0 faz o kernel recusar ptrace e a leitura de /proc/<pid>/mem
// por outros processos (inclusive do mesmo usuário). Por que aqui e não no
// memguard: o memguard não faz isso (só desativa core dumps, via RLIMIT_CORE).
// Esta é a parte que o secmem antigo cobria e o memguard não cobre.
//
// Alternativas: MADV_DONTDUMP por página, feito pelo secmem antigo. Não cobre
// leitura por ptrace, então não basta. Não foi usada.
//
// Limite: MADV_WIPEONFORK (filhos recebem páginas zeradas) não existe mais.
// Perda aceita: o app não cria filhos com a senha em memória.
func hardenProcess() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

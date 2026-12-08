//go:build !linux

package main

// hardenProcess não faz nada fora do Linux.
//
// Por que vazio: PR_SET_DUMPABLE é Linux. No macOS, o equivalente PT_DENY_ATTACH
// impediria depuração legítima, então não foi usado. A proteção de core dump
// (RLIMIT_CORE) continua ativa pelo memguard em qualquer Unix.
//
// Limite: Windows não é suportado pelo app. Se for, aqui seria o lugar de
// proteger o processo com a API do Windows.
func hardenProcess() error {
	return nil
}

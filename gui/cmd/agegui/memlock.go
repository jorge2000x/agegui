package main

import (
	"fmt"

	"github.com/awnumar/memguard"
)

// checkLockedMemory confirma que o sistema deixa travar memória para a senha.
// Chamada no início, antes da janela abrir.
//
// Por que: quando o travamento (mlock) falha, o memguard não devolve erro. Ele
// entra em pânico: limpa tudo e derruba o processo. Testar no início transforma
// isso numa mensagem clara. O caso comum é RLIMIT_MEMLOCK baixo (ulimit -l).
//
// Alternativa rejeitada: ler RLIMIT_MEMLOCK e comparar com um valor. O limite
// nem sempre diz se o travamento vai dar certo, porque há outras cotas. Testar
// o próprio memguard é mais direto.
func checkLockedMemory() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	memguard.NewBuffer(1).Destroy()
	return nil
}

// protectPassphrase copia raw para memória travada e devolve o buffer.
//
// Se o travamento falha, o memguard entra em pânico. Aqui o pânico vira erro, e a
// senha é destruída só na janela da cópia. Depois de um pânico, o memguard já
// fez Purge: buffers antigos (inclusive a senha pendente) foram destruídos. Quem
// chama deve descartar o ponteiro antigo sem chamar Destroy de novo.
//
// raw é zerado em qualquer caso. Em caso de sucesso, NewBufferFromBytes já o zera.
// Em falha, o memguard não chega a zerar, então zeramos aqui.
func protectPassphrase(raw []byte) (buf *memguard.LockedBuffer, err error) {
	defer memguard.WipeBytes(raw)
	defer func() {
		if r := recover(); r != nil {
			buf = nil
			err = fmt.Errorf("%v", r)
		}
	}()
	return memguard.NewBufferFromBytes(raw), nil
}

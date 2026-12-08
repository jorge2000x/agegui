package service

import (
	"fmt"
	"os"
	"syscall"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
)

// InspectFile lê só o cabeçalho do arquivo src e devolve o resumo dos
// destinatários. Não pede senha nem chave e não lê o corpo cifrado.
//
// Por que checar o tipo do arquivo antes: um diretório ou um dispositivo daria
// erro confuso na leitura. Checamos pelo descritor aberto, como em
// keys.LoadIdentities, para não haver troca de arquivo entre a checagem e a
// leitura.
//
// Alternativa rejeitada: ler o arquivo inteiro e devolver o tamanho. Desperdiça
// I/O e não ajuda o usuário. Só o cabeçalho importa aqui.
func InspectFile(src string) (agecrypt.Header, error) {
	// O_NONBLOCK: um FIFO sem escritor não bloqueia aqui; a checagem de tipo abaixo recusa.
	f, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return agecrypt.Header{}, fmt.Errorf("abrindo o arquivo: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return agecrypt.Header{}, fmt.Errorf("lendo o arquivo: %w", err)
	}
	if !info.Mode().IsRegular() {
		return agecrypt.Header{}, ErrNotRegular
	}
	return agecrypt.InspectHeader(f)
}

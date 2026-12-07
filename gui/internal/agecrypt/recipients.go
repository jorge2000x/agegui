package agecrypt

import (
	"errors"
	"io"

	"filippo.io/age"
)

// MaxRecipients limita quantos destinatários um arquivo pode ter. O cabeçalho do
// age tem teto de 2 MiB, e um destinatário híbrido (ML-KEM) ocupa cerca de 2 KB.
// Sem limite, uma lista enorme colocaria o app perto desse teto.
const MaxRecipients = 100

var (
	ErrNoRecipients      = errors.New("informe pelo menos um destinatário")
	ErrTooManyRecipients = errors.New("destinatários demais para um arquivo")
	ErrNoIdentities      = errors.New("informe pelo menos uma chave privada")

	// ErrNoMatchingKey: a chave informada não abre este arquivo. Só aparece com
	// chaves privadas, não com senha (ver decryptWith).
	ErrNoMatchingKey = errors.New("nenhuma das chaves informadas abre este arquivo")
)

// EncryptToRecipients cifra src para os destinatários (chaves públicas) e grava
// em dst. Qualquer um deles consegue abrir o arquivo com a sua chave privada.
//
// Não há segredo aqui: destinatários são públicos, então nenhum buffer protegido
// é necessário. Também não usa scryptSem, que é só para derivação por senha.
func EncryptToRecipients(dst io.Writer, src io.Reader, rs []age.Recipient, armored bool) error {
	if len(rs) == 0 {
		return ErrNoRecipients
	}
	if len(rs) > MaxRecipients {
		return ErrTooManyRecipients
	}
	return encryptWith(dst, src, rs, armored)
}

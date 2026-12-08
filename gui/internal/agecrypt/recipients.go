package agecrypt

import (
	"errors"
	"io"
	"strings"

	"filippo.io/age"
)

// MaxRecipients limita quantos destinatários um arquivo pode ter.
//
// Por que 100: o cabeçalho do age tem teto de 2 MiB, e um destinatário híbrido
// (ML-KEM-768) ocupa cerca de 2 KB. Com 100, ficamos bem abaixo desse teto. Sem
// limite, uma lista enorme poderia estourar o cabeçalho ou travar a interface.
const MaxRecipients = 100

// maxRecipientsText limita o texto colado pelo usuário em ParseRecipientsText.
// 100 chaves híbridas são cerca de 200 KB; 64 KiB já cobre a lista de 100
// clássicas (~6 KB) com folga, e impede colar um arquivo enorme por engano.
const maxRecipientsText = 64 << 10

var (
	// ErrNoRecipients: nenhum destinatário informado.
	ErrNoRecipients = errors.New("informe pelo menos um destinatário")
	// ErrTooManyRecipients: mais de MaxRecipients destinatários.
	ErrTooManyRecipients = errors.New("destinatários demais para um arquivo")
	// ErrNoIdentities: nenhuma chave privada informada para descriptografar.
	ErrNoIdentities = errors.New("informe pelo menos uma chave privada")

	// ErrNoMatchingKey: a chave informada não abre este arquivo. Só aparece com
	// chaves privadas, nunca com senha (ver decryptCore).
	ErrNoMatchingKey = errors.New("nenhuma das chaves informadas abre este arquivo")

	// ErrRecipientsTextTooLarge: o texto colado passa de maxRecipientsText.
	ErrRecipientsTextTooLarge = errors.New("o texto de destinatários é grande demais")
	// ErrInvalidRecipient: uma linha não é uma chave pública do age. A mensagem
	// não repete a linha, para não ecoar nada que o usuário colou.
	ErrInvalidRecipient = errors.New("uma das linhas não é uma chave pública do age (age1…)")
	// ErrPrivateKeyInRecipients: o usuário colou uma chave PRIVADA no campo de
	// destinatários. É um erro comum e perigoso: a mensagem ajuda a corrigir sem
	// mostrar o segredo.
	ErrPrivateKeyInRecipients = errors.New("isso parece ser uma chave PRIVADA; cole a chave pública (age1…), não a privada")
	// ErrMixedRecipients: clássicos (age1…) e pós-quânticos (age1pq1…) juntos.
	ErrMixedRecipients = errors.New("não misture chaves clássicas e pós-quânticas no mesmo arquivo")
)

// EncryptToRecipients cifra src para os destinatários (chaves públicas) e grava
// em dst. Cada destinatário consegue abrir o arquivo com a sua chave privada.
//
// Como funciona: valida a quantidade e repassa para encryptWith, o mesmo núcleo
// da senha. Não há segredo aqui: destinatários são públicos, então não usamos
// memória protegida nem o semáforo do scrypt (que só existe para a derivação
// por senha, cara em RAM).
//
// Alternativa: aceitar qualquer quantidade e deixar a biblioteca decidir. Rejeitada:
// o teto de cabeçalho do age apareceria como erro genérico, sem explicação.
func EncryptToRecipients(dst io.Writer, src io.Reader, rs []age.Recipient, armored bool) error {
	if len(rs) == 0 {
		return ErrNoRecipients
	}
	if len(rs) > MaxRecipients {
		return ErrTooManyRecipients
	}
	return encryptWith(dst, src, rs, armored)
}

// ParseRecipientsText converte o texto colado pelo usuário (uma chave por linha)
// em destinatários. Devolve também quantas são clássicas, para a GUI avisar.
//
// Regras:
//   - linhas vazias e comentários (#) são ignorados, como no formato do age;
//   - age1pq1… é pós-quântico; age1… é X25519 (clássico). Qualquer outra coisa é
//     recusada;
//   - chave privada (AGE-SECRET-KEY…) é recusada com uma mensagem própria;
//   - clássicos e pós-quânticos não podem ser misturados. A biblioteca recusaria
//     mais tarde, com uma mensagem técnica; checamos antes para avisar com clareza.
//
// Não checa quantidade: texto sem chaves devolve lista vazia, e o limite de
// destinatários é validado uma única vez em EncryptToRecipients.
//
// Por que não usar age.ParseRecipients: essa função está marcada como obsoleta
// pela biblioteca (aceita X25519 sem garantia pós-quântica). Analisamos linha a
// linha com as funções específicas, que deixam explícito o tipo de cada chave.
//
// Os erros nunca repetem a linha colada, para não vazar nada digitado no campo.
func ParseRecipientsText(text string) (rs []age.Recipient, classic int, err error) {
	if len(text) > maxRecipientsText {
		return nil, 0, ErrRecipientsTextTooLarge
	}

	hybrid := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "AGE-SECRET-KEY"):
			return nil, 0, ErrPrivateKeyInRecipients
		case strings.HasPrefix(line, "age1pq1"):
			r, err := age.ParseHybridRecipient(line)
			if err != nil {
				return nil, 0, ErrInvalidRecipient
			}
			rs = append(rs, r)
			hybrid++
		case strings.HasPrefix(line, "age1"):
			r, err := age.ParseX25519Recipient(line)
			if err != nil {
				return nil, 0, ErrInvalidRecipient
			}
			rs = append(rs, r)
			classic++
		default:
			return nil, 0, ErrInvalidRecipient
		}
	}

	if classic > 0 && hybrid > 0 {
		return nil, 0, ErrMixedRecipients
	}
	return rs, classic, nil
}

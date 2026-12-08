package agecrypt

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"filippo.io/age"
)

// ErrNotAge: o início do arquivo não é um cabeçalho age válido.
var ErrNotAge = errors.New("o arquivo não é um arquivo age válido")

// Header resume os destinatários declarados no cabeçalho de um arquivo age.
//
// Não há chave pública nem nome de destinatário aqui: o age não as grava no
// cabeçalho. Só se vê o tipo e a quantidade. Os dados ainda não foram
// autenticados, então valem como "declarado pelo arquivo".
//
// Os tipos desconhecidos (SSH, plugins) são só contados. O texto deles vem do
// arquivo e não é repassado para a tela.
type Header struct {
	Classic int  // destinatários X25519
	Hybrid  int  // destinatários híbridos (ML-KEM-768 + X25519)
	Scrypt  bool // protegido por senha
	Other   int  // outros tipos (SSH, plugins)
}

// InspectHeader lê só o cabeçalho de src, sem senha e sem chave. Aceita o formato
// binário e a armadura ASCII. Não lê o corpo cifrado.
//
// Erro de leitura do disco (ou do próprio src) não é problema do arquivo: volta
// embrulhado, para a GUI não dizer "arquivo inválido" quando o problema é de E/S.
// Só quando nenhuma leitura falhou e o cabeçalho não parsou é que vale ErrNotAge.
func InspectHeader(src io.Reader) (Header, error) {
	rt := &trackingReader{r: src}
	raw, err := age.ExtractHeader(ageInput(rt))
	if err != nil {
		if rt.err != nil {
			return Header{}, fmt.Errorf("lendo o cabeçalho: %w", rt.err)
		}
		return Header{}, ErrNotAge
	}
	return parseStanzas(raw), nil
}

// parseStanzas lê as linhas "-> TIPO ..." do cabeçalho serializado, até a linha
// de MAC ("--- ..."). Só o tipo é lido; os argumentos são descartados.
func parseStanzas(raw []byte) Header {
	var h Header
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("---")) {
			break
		}
		if !bytes.HasPrefix(line, []byte("-> ")) {
			continue
		}
		kind := firstField(line[3:])
		switch string(kind) {
		case "X25519":
			h.Classic++
		case "mlkem768x25519":
			h.Hybrid++
		case "scrypt":
			h.Scrypt = true
		default:
			h.Other++
		}
	}
	return h
}

// firstField devolve o primeiro campo separado por espaço, sem alocar uma lista.
func firstField(b []byte) []byte {
	if i := bytes.IndexByte(b, ' '); i >= 0 {
		return b[:i]
	}
	return b
}

// String resume o cabeçalho em uma frase curta, em português, sem nada vindo do
// arquivo além das contagens.
func (h Header) String() string {
	var parts []string
	if h.Scrypt {
		parts = append(parts, "protegido por senha")
	}
	if h.Hybrid > 0 {
		parts = append(parts, fmt.Sprintf("%d destinatário(s) pós-quântico(s)", h.Hybrid))
	}
	if h.Classic > 0 {
		parts = append(parts, fmt.Sprintf("%d destinatário(s) clássico(s)", h.Classic))
	}
	if h.Other > 0 {
		parts = append(parts, fmt.Sprintf("%d destinatário(s) de outro tipo", h.Other))
	}
	if len(parts) == 0 {
		return "nenhum destinatário declarado"
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += ", " + p
	}
	return out
}

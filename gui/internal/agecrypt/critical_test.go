package agecrypt

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// critCountReader conta os bytes lidos de r. Serve para ver se InspectHeader
// lê só o cabeçalho ou o arquivo inteiro.
type critCountReader struct {
	r io.Reader
	n int64
}

func (c *critCountReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// critFlakyWriter aceita as primeiras ok gravações e depois devolve err.
// Simula disco que falha no meio da operação, e não logo no início.
type critFlakyWriter struct {
	ok  int
	err error
}

func (w *critFlakyWriter) Write(p []byte) (int, error) {
	if w.ok > 0 {
		w.ok--
		return len(p), nil
	}
	return 0, w.err
}

// critEncryptBinary cifra msg em formato binário com a senha, para os testes que
// precisam mexer nos bytes do arquivo.
func critEncryptBinary(t *testing.T, msg []byte, pass string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := EncryptStream(&out, bytes.NewReader(msg), pw(t, pass), false); err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	return out.Bytes()
}

// TestCritPassphraseFailuresAreIdentical confere que senha errada, arquivo
// truncado e arquivo com um byte alterado devolvem o mesmo ErrDecrypt, com a
// mesma mensagem. Falharia se algum desses caminhos ganhasse erro próprio
// (ex.: erro de MAC repassado em vez de ErrDecrypt).
func TestCritPassphraseFailuresAreIdentical(t *testing.T) {
	fastParams(t, 10, 20)
	enc := critEncryptBinary(t, bytes.Repeat([]byte("c"), 200000), testPass)

	if _, err := decryptBytes(enc, pw(t, testPass)); err != nil {
		t.Fatalf("controle: arquivo íntegro deveria abrir: %v", err)
	}

	tampered := append([]byte(nil), enc...)
	tampered[len(tampered)-100] ^= 0x01

	cases := []struct {
		name string
		data []byte
		pass string
	}{
		{"senha errada", enc, "senha-errada-123"},
		{"truncado ao meio", enc[:len(enc)/2], testPass},
		{"um byte alterado", tampered, testPass},
	}
	for _, c := range cases {
		_, err := decryptBytes(c.data, pw(t, c.pass))
		if !errors.Is(err, ErrDecrypt) || err.Error() != ErrDecrypt.Error() {
			t.Errorf("%s: got %v, want exatamente ErrDecrypt (%q)", c.name, err, ErrDecrypt.Error())
		}
	}
}

// TestCritArmoredWrongPassphraseIsGeneric confere que, em armadura, senha errada
// também cai em ErrDecrypt. O controle garante que o arquivo é mesmo armadura,
// para o teste não passar por engano com um formato errado.
// Falharia se a armadura tivesse caminho de erro separado para senha errada.
func TestCritArmoredWrongPassphraseIsGeneric(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := encryptBytes([]byte("armadura com senha errada"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(enc, []byte(armor.Header)) {
		t.Fatal("controle: a saída deveria estar em armadura")
	}
	_, err = decryptBytes(enc, pw(t, "senha-errada-123"))
	if !errors.Is(err, ErrDecrypt) || err.Error() != ErrDecrypt.Error() {
		t.Fatalf("armadura com senha errada: got %v, want ErrDecrypt", err)
	}
}

// TestCritMidStreamReadErrorIsNotWrongPassphrase confere que um erro de leitura
// depois de metade do arquivo continua sendo erro de E/S, e não vira ErrDecrypt.
// Falharia se decryptFailure ignorasse rt.err quando já houve dados válidos.
func TestCritMidStreamReadErrorIsNotWrongPassphrase(t *testing.T) {
	fastParams(t, 10, 20)
	enc := critEncryptBinary(t, bytes.Repeat([]byte("d"), 300000), testPass)

	readErr := errors.New("falha de leitura no meio (teste)")
	src := io.MultiReader(bytes.NewReader(enc[:len(enc)/2]), failReader{readErr})
	err := DecryptStream(io.Discard, src, pw(t, testPass))
	if !errors.Is(err, readErr) || errors.Is(err, ErrDecrypt) {
		t.Fatalf("erro de leitura no meio mascarado: %v", err)
	}
}

// TestCritMidStreamWriteErrorIsNotWrongPassphrase confere que uma falha de
// gravação depois da primeira porção do texto claro não vira ErrDecrypt.
// Falharia se trackingWriter deixasse de registrar o erro de dst.
func TestCritMidStreamWriteErrorIsNotWrongPassphrase(t *testing.T) {
	fastParams(t, 10, 20)
	enc := critEncryptBinary(t, bytes.Repeat([]byte("e"), 300000), testPass)

	writeErr := errors.New("disco cheio no meio (teste)")
	dst := &critFlakyWriter{ok: 1, err: writeErr}
	err := DecryptStream(dst, bytes.NewReader(enc), pw(t, testPass))
	if !errors.Is(err, writeErr) || errors.Is(err, ErrDecrypt) {
		t.Fatalf("erro de gravação no meio mascarado: %v", err)
	}
}

// TestCritEncryptIOErrorsKeepTheirCause confere que, ao criptografar, erro de
// leitura da origem e erro de gravação no destino chegam a quem chamou com a
// causa original (errors.Is). Falharia se o erro fosse trocado ou engolido.
func TestCritEncryptIOErrorsKeepTheirCause(t *testing.T) {
	fastParams(t, 10, 20)

	readErr := errors.New("origem falhou no meio (teste)")
	src := io.MultiReader(bytes.NewReader(bytes.Repeat([]byte("f"), 100000)), failReader{readErr})
	err := EncryptStream(io.Discard, src, pw(t, testPass), false)
	if !errors.Is(err, readErr) {
		t.Fatalf("erro de leitura na criptografia: got %v, want %v", err, readErr)
	}

	writeErr := errors.New("destino falhou no meio (teste)")
	err = EncryptStream(&critFlakyWriter{ok: 3, err: writeErr},
		bytes.NewReader(bytes.Repeat([]byte("g"), 200000)), pw(t, testPass), false)
	if !errors.Is(err, writeErr) {
		t.Fatalf("erro de gravação na criptografia: got %v, want %v", err, writeErr)
	}
}

// TestCritClassicWrongKeyNoMatch confere que chave X25519 que não abre o arquivo
// recebe ErrNoMatchingKey, sem texto claro. Falharia se o erro com chave caísse
// em ErrDecrypt (que é a mensagem de senha).
func TestCritClassicWrongKeyNoMatch(t *testing.T) {
	r, _ := classicPair(t)
	_, other := classicPair(t)
	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, strings.NewReader("x"), []age.Recipient{r}, false); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := DecryptWithIdentities(&out, &ct, []age.Identity{other})
	if !errors.Is(err, ErrNoMatchingKey) || errors.Is(err, ErrDecrypt) {
		t.Fatalf("chave X25519 errada: got %v, want ErrNoMatchingKey", err)
	}
	if out.Len() != 0 {
		t.Fatal("chave errada não pode produzir texto claro")
	}
}

// TestCritEachClassicRecipientOpens confere que cada um de dois destinatários
// X25519 abre o mesmo arquivo com a própria chave. Falharia se só o primeiro
// destinatário fosse gravado no cabeçalho.
func TestCritEachClassicRecipientOpens(t *testing.T) {
	r1, i1 := classicPair(t)
	r2, i2 := classicPair(t)
	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, strings.NewReader("para dois"), []age.Recipient{r1, r2}, false); err != nil {
		t.Fatal(err)
	}
	raw := ct.Bytes()
	for _, id := range []age.Identity{i1, i2} {
		var out bytes.Buffer
		if err := DecryptWithIdentities(&out, bytes.NewReader(raw), []age.Identity{id}); err != nil {
			t.Fatalf("destinatário X25519 não abriu: %v", err)
		}
		if out.String() != "para dois" {
			t.Fatalf("texto claro diferente: %q", out.String())
		}
	}
}

// TestCritKindsDoNotCrossOpen confere que arquivo híbrido não abre com chave
// clássica e o contrário também. Isso é o que a biblioteca garante, e o app
// depende disso para dar ErrNoMatchingKey em vez de erro técnico.
// Falharia se o app passasse a tratar os dois tipos como intercambiáveis.
func TestCritKindsDoNotCrossOpen(t *testing.T) {
	rc, ic := classicPair(t)
	rh, ih := hybridPair(t)

	var hybFile, clsFile bytes.Buffer
	if err := EncryptToRecipients(&hybFile, strings.NewReader("h"), []age.Recipient{rh}, false); err != nil {
		t.Fatal(err)
	}
	if err := EncryptToRecipients(&clsFile, strings.NewReader("c"), []age.Recipient{rc}, false); err != nil {
		t.Fatal(err)
	}

	if err := DecryptWithIdentities(io.Discard, bytes.NewReader(hybFile.Bytes()), []age.Identity{ic}); !errors.Is(err, ErrNoMatchingKey) {
		t.Fatalf("híbrido aberto com chave clássica: got %v, want ErrNoMatchingKey", err)
	}
	if err := DecryptWithIdentities(io.Discard, bytes.NewReader(clsFile.Bytes()), []age.Identity{ih}); !errors.Is(err, ErrNoMatchingKey) {
		t.Fatalf("clássico aberto com chave híbrida: got %v, want ErrNoMatchingKey", err)
	}
}

// TestCritHundredRecipientsAccepted confere que exatamente MaxRecipients (100)
// destinatários são aceitos, e que o último deles consegue abrir o arquivo.
// Falharia se o limite fosse 99 ou se o último destinatário fosse descartado.
func TestCritHundredRecipientsAccepted(t *testing.T) {
	rs := make([]age.Recipient, MaxRecipients)
	var last age.Identity
	for i := range rs {
		r, id := classicPair(t)
		rs[i] = r
		last = id
	}

	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, strings.NewReader("cem"), rs, false); err != nil {
		t.Fatalf("100 destinatários recusados: %v", err)
	}
	var out bytes.Buffer
	if err := DecryptWithIdentities(&out, bytes.NewReader(ct.Bytes()), []age.Identity{last}); err != nil {
		t.Fatalf("último destinatário não abriu: %v", err)
	}
	if out.String() != "cem" {
		t.Fatalf("texto claro diferente: %q", out.String())
	}
}

// TestCritParseRecipientsHasNoQuantityLimit confere o contrato entre as duas
// funções: ParseRecipientsText aceita 101 chaves (não checa quantidade), e é
// EncryptToRecipients que recusa com ErrTooManyRecipients.
// Falharia se o limite fosse movido para o parser sem atualizar o contrato, ou
// se EncryptToRecipients deixasse de checar.
func TestCritParseRecipientsHasNoQuantityLimit(t *testing.T) {
	cls, _ := pubKeys(t)
	text := strings.Repeat(cls+"\n", MaxRecipients+1)

	rs, classic, err := ParseRecipientsText(text)
	if err != nil {
		t.Fatalf("parser recusou por quantidade: %v", err)
	}
	if len(rs) != MaxRecipients+1 || classic != MaxRecipients+1 {
		t.Fatalf("esperados %d clássicos, veio rs=%d classic=%d", MaxRecipients+1, len(rs), classic)
	}
	if err := EncryptToRecipients(io.Discard, strings.NewReader("x"), rs, false); !errors.Is(err, ErrTooManyRecipients) {
		t.Fatalf("101 destinatários: got %v, want ErrTooManyRecipients", err)
	}
}

// TestCritPrivateKeyAfterValidKeyNotEchoed confere que uma chave PRIVADA real,
// colada depois de uma chave pública válida, é recusada sem aparecer na mensagem.
// Falharia se o erro incluísse a linha colada (ex.: "linha inválida: %s").
func TestCritPrivateKeyAfterValidKeyNotEchoed(t *testing.T) {
	x, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	secret := x.String()
	cls, _ := pubKeys(t)

	_, _, err = ParseRecipientsText(cls + "\n   " + secret + "\n")
	if !errors.Is(err, ErrPrivateKeyInRecipients) {
		t.Fatalf("chave privada após pública: got %v, want ErrPrivateKeyInRecipients", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "AGE-SECRET") {
		t.Fatalf("o erro repetiu a chave privada: %v", err)
	}
}

// TestCritInvalidLineAfterValidNotEchoed confere que uma linha "age1..." inválida,
// depois de uma chave válida, não é repetida na mensagem de erro.
// Falharia se ErrInvalidRecipient fosse trocado por um erro com a linha.
func TestCritInvalidLineAfterValidNotEchoed(t *testing.T) {
	cls, _ := pubKeys(t)
	_, _, err := ParseRecipientsText(cls + "\nage1corrompidaCRITMARCA\n")
	if !errors.Is(err, ErrInvalidRecipient) {
		t.Fatalf("linha inválida: got %v, want ErrInvalidRecipient", err)
	}
	if strings.Contains(err.Error(), "CRITMARCA") {
		t.Fatal("o erro repetiu a linha digitada")
	}
}

// TestCritRecipientsTextExactLimitAccepted confere que um texto com exatamente
// maxRecipientsText bytes é aceito. Falharia se o teste de tamanho usasse >= em
// vez de >.
func TestCritRecipientsTextExactLimitAccepted(t *testing.T) {
	text := "#" + strings.Repeat("x", maxRecipientsText-1) // comentário de uma linha só
	if len(text) != maxRecipientsText {
		t.Fatalf("fixture com %d bytes, esperado %d", len(text), maxRecipientsText)
	}
	rs, classic, err := ParseRecipientsText(text)
	if err != nil || len(rs) != 0 || classic != 0 {
		t.Fatalf("texto no limite exato: rs=%d classic=%d err=%v", len(rs), classic, err)
	}
}

// TestCritParseStanzasCountsTypesOnly confere a contagem por tipo do cabeçalho e
// que a leitura para na linha de MAC ("---"). Falharia se o tipo de um
// destinatário fosse contado no tipo errado, ou se as linhas depois do MAC
// fossem lidas como destinatários.
func TestCritParseStanzasCountsTypesOnly(t *testing.T) {
	raw := []byte("age-encryption.org/v1\n" +
		"-> X25519 AAAA\n" +
		"-> ssh-ed25519 BBBB\n" +
		"-> mlkem768x25519 CCCC\n" +
		"-> scrypt DDDD 18\n" +
		"-> X25519 EEEE\n" +
		"--- X25519 FFFF\n")
	got := parseStanzas(raw)
	want := Header{Classic: 2, Hybrid: 1, Scrypt: true, Other: 1}
	if got != want {
		t.Fatalf("parseStanzas: got %+v, want %+v", got, want)
	}
}

// TestCritInspectHeaderDoesNotReadBody confere que InspectHeader não lê o corpo
// cifrado: um arquivo de 2 MiB deve gerar só uma pequena leitura. Vale para
// binário e armadura. Falharia se InspectHeader lesse o arquivo inteiro (ex.:
// io.ReadAll antes de extrair o cabeçalho).
// Premissa não confirmada pelo fonte: age.ExtractHeader ler em blocos pequenos.
func TestCritInspectHeaderDoesNotReadBody(t *testing.T) {
	const limit = 64 << 10
	body := bytes.Repeat([]byte("h"), 2<<20)

	for _, armored := range []bool{false, true} {
		r, _ := classicPair(t)
		var ct bytes.Buffer
		if err := EncryptToRecipients(&ct, bytes.NewReader(body), []age.Recipient{r}, armored); err != nil {
			t.Fatal(err)
		}
		src := &critCountReader{r: bytes.NewReader(ct.Bytes())}
		h, err := InspectHeader(src)
		if err != nil {
			t.Fatalf("armored=%v: %v", armored, err)
		}
		if h.Classic != 1 {
			t.Fatalf("armored=%v: contagem errada: %+v", armored, h)
		}
		if src.n > limit {
			t.Fatalf("armored=%v: InspectHeader leu %d de %d bytes; o corpo não deveria ser lido",
				armored, src.n, ct.Len())
		}
	}
}

// TestCritInspectHeaderIOErrorIsNotNotAge confere que um erro de leitura ao
// inspecionar o cabeçalho chega a quem chamou como erro de E/S, e não como
// "o arquivo não é um arquivo age válido". Erro de disco não é problema do
// arquivo. Hoje InspectHeader troca qualquer erro de age.ExtractHeader por
// ErrNotAge (inspect.go), então este teste deve FALHAR com o código atual.
func TestCritInspectHeaderIOErrorIsNotNotAge(t *testing.T) {
	readErr := errors.New("falha de leitura ao ler o cabeçalho (teste)")
	_, err := InspectHeader(failReader{readErr})
	if errors.Is(err, ErrNotAge) {
		t.Fatalf("erro de E/S classificado como arquivo inválido: %v", err)
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("causa do erro de leitura perdida: got %v, want %v", err, readErr)
	}
}

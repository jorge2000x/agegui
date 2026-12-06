package tests

import (
	"bytes"
	"errors"
	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
	"io"
	"strings"
	"testing"

	"filippo.io/age/armor"

	"github.com/jorge2000x/agegui/gui/internal/secmem"
)

const testPass = "senha-de-teste-longa"

// pw cria um buffer protegido com a senha, como a GUI faz. Destruído ao fim do teste.
func pw(t *testing.T, s string) *secmem.Buffer {
	t.Helper()
	b, err := secmem.FromBytes([]byte(s))
	if err != nil {
		t.Fatalf("secmem.FromBytes: %v", err)
	}
	t.Cleanup(b.Destroy)
	return b
}

// fastParams reduz o custo do scrypt só durante o teste.
func fastParams(t *testing.T, enc, maxDec int) {
	t.Helper()
	t.Cleanup(agecrypt.SetWorkFactorsForTesting(enc, maxDec))
}

func TestRoundTripArmored(t *testing.T) {
	fastParams(t, 10, 20)
	msg := []byte("segredo do agegui")

	enc, err := agecrypt.EncryptBytes(msg, pw(t, testPass))
	if err != nil {
		t.Fatalf("agecrypt.EncryptBytes: %v", err)
	}
	if !bytes.HasPrefix(enc, []byte(armor.Header)) {
		t.Fatalf("saída sem armadura age: %q", enc[:min(len(enc), 40)])
	}

	dec, err := agecrypt.DecryptBytes(enc, pw(t, testPass))
	if err != nil {
		t.Fatalf("agecrypt.DecryptBytes: %v", err)
	}
	if !bytes.Equal(dec, msg) {
		t.Fatalf("round-trip: got %q, want %q", dec, msg)
	}
}

func TestRoundTripBinaryStream(t *testing.T) {
	fastParams(t, 10, 20)
	msg := bytes.Repeat([]byte("dados binários\x00\xff"), 50000) // ~700 KB, vários chunks

	var enc bytes.Buffer
	if err := agecrypt.EncryptStream(&enc, bytes.NewReader(msg), pw(t, testPass), false); err != nil {
		t.Fatalf("agecrypt.EncryptStream: %v", err)
	}
	if bytes.HasPrefix(enc.Bytes(), []byte(armor.Header)) {
		t.Fatal("saída binária não deveria estar em armadura")
	}

	var dec bytes.Buffer
	if err := agecrypt.DecryptStream(&dec, bytes.NewReader(enc.Bytes()), pw(t, testPass)); err != nil {
		t.Fatalf("agecrypt.DecryptStream: %v", err)
	}
	if !bytes.Equal(dec.Bytes(), msg) {
		t.Fatal("round-trip de stream binário falhou")
	}
}

func TestEncryptionIsRandomized(t *testing.T) {
	fastParams(t, 10, 20)
	a, _ := agecrypt.EncryptBytes([]byte("mesma mensagem"), pw(t, testPass))
	b, _ := agecrypt.EncryptBytes([]byte("mesma mensagem"), pw(t, testPass))
	if bytes.Equal(a, b) {
		t.Fatal("duas criptografias idênticas: falta aleatoriedade (salt/nonce)")
	}
}

func TestPassphraseRules(t *testing.T) {
	fastParams(t, 10, 20)

	if _, err := agecrypt.EncryptBytes([]byte("x"), nil); !errors.Is(err, agecrypt.ErrEmptyPassphrase) {
		t.Errorf("senha vazia ao criptografar: got %v", err)
	}
	if _, err := agecrypt.EncryptBytes([]byte("x"), pw(t, "curta")); !errors.Is(err, agecrypt.ErrPassphraseTooShort) {
		t.Errorf("senha curta ao criptografar: got %v", err)
	}
	// Mínimo conta caracteres, não bytes: 12 caracteres acentuados passam.
	if _, err := agecrypt.EncryptBytes([]byte("x"), pw(t, "ação-çãõéèêà")); err != nil {
		t.Errorf("senha de 12 caracteres (multibyte) recusada: %v", err)
	}
	if _, err := agecrypt.DecryptBytes([]byte("x"), nil); !errors.Is(err, agecrypt.ErrEmptyPassphrase) {
		t.Errorf("senha vazia ao descriptografar: got %v", err)
	}
}

func TestWrongPassphraseIsGeneric(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := agecrypt.EncryptBytes([]byte("x"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	dec, err := agecrypt.DecryptBytes(enc, pw(t, "senha-errada-123"))
	if !errors.Is(err, agecrypt.ErrDecrypt) {
		t.Fatalf("senha errada: got %v, want agecrypt.ErrDecrypt", err)
	}
	if dec != nil {
		t.Fatal("senha errada não deve devolver texto claro")
	}
}

func TestTamperedCiphertextRejected(t *testing.T) {
	fastParams(t, 10, 20)
	msg := bytes.Repeat([]byte("a"), 200000)

	var enc bytes.Buffer
	if err := agecrypt.EncryptStream(&enc, bytes.NewReader(msg), pw(t, testPass), false); err != nil {
		t.Fatal(err)
	}
	ct := append([]byte(nil), enc.Bytes()...)
	ct[len(ct)-100] ^= 0x01 // um bit no payload

	dec, err := agecrypt.DecryptBytes(ct, pw(t, testPass))
	if !errors.Is(err, agecrypt.ErrDecrypt) {
		t.Fatalf("payload adulterado: got %v, want agecrypt.ErrDecrypt", err)
	}
	if dec != nil {
		t.Fatal("texto claro não autenticado foi devolvido")
	}
}

func TestTruncatedCiphertextRejected(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := agecrypt.EncryptBytes(bytes.Repeat([]byte("b"), 200000), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	// Corta no meio da armadura: sem o último chunk autenticado.
	cut := enc[:len(enc)/2]
	if _, err := agecrypt.DecryptBytes(cut, pw(t, testPass)); !errors.Is(err, agecrypt.ErrDecrypt) {
		t.Fatalf("arquivo truncado: got %v, want agecrypt.ErrDecrypt", err)
	}
}

func TestWorkFactorCapOnDecrypt(t *testing.T) {
	// Criptografa com trabalho 12 e aceita no máximo 11: deve recusar antes de derivar a chave.
	fastParams(t, 12, 11)
	enc, err := agecrypt.EncryptBytes([]byte("x"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agecrypt.DecryptBytes(enc, pw(t, testPass)); !errors.Is(err, agecrypt.ErrDecrypt) {
		t.Fatalf("trabalho acima do teto: got %v, want agecrypt.ErrDecrypt", err)
	}
}

func TestErrorsDoNotLeakPassphrase(t *testing.T) {
	fastParams(t, 10, 20)
	pass := "senha-super-secreta-xyz"
	_, err := agecrypt.DecryptBytes([]byte("lixo qualquer"), pw(t, pass))
	if err == nil {
		t.Fatal("esperava erro com lixo")
	}
	if strings.Contains(err.Error(), pass) {
		t.Fatalf("mensagem de erro contém a senha: %v", err)
	}
}

// A senha é emprestada: o pacote não pode alterar nem destruir o buffer do chamador.
func TestPassphraseBorrowedNotChanged(t *testing.T) {
	fastParams(t, 10, 20)
	pass := pw(t, testPass)
	enc, err := agecrypt.EncryptBytes([]byte("x"), pass)
	if err != nil {
		t.Fatal(err)
	}
	if string(pass.Bytes()) != testPass {
		t.Fatal("agecrypt.EncryptBytes alterou a senha emprestada")
	}
	if _, err := agecrypt.DecryptBytes(enc, pass); err != nil {
		t.Fatal(err)
	}
	if string(pass.Bytes()) != testPass {
		t.Fatal("agecrypt.DecryptBytes alterou a senha emprestada")
	}
}

func TestPassphraseBorrowedNotChangedOnError(t *testing.T) {
	fastParams(t, 10, 20)
	short := pw(t, "curta")
	if _, err := agecrypt.EncryptBytes([]byte("x"), short); !errors.Is(err, agecrypt.ErrPassphraseTooShort) {
		t.Fatalf("got %v", err)
	}
	if string(short.Bytes()) != "curta" {
		t.Fatal("senha curta alterada após erro")
	}

	wrong := pw(t, "senha-errada-123")
	if _, err := agecrypt.DecryptBytes([]byte("lixo"), wrong); !errors.Is(err, agecrypt.ErrDecrypt) {
		t.Fatalf("got %v", err)
	}
	if string(wrong.Bytes()) != "senha-errada-123" {
		t.Fatal("senha alterada após erro de descriptografia")
	}
}

// Regressão: um buffer do secmem é somente leitura (PROT_READ) depois de
// FromBytes. Antes, o pacote tentava zerá-lo e o processo morria com SIGSEGV.
func TestFrozenBufferFromSecmemWorks(t *testing.T) {
	fastParams(t, 10, 20)
	pass := pw(t, testPass)
	enc, err := agecrypt.EncryptBytes([]byte("regressao"), pass)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := agecrypt.DecryptBytes(enc, pass)
	if err != nil {
		t.Fatal(err)
	}
	if string(dec) != "regressao" {
		t.Fatalf("texto claro incorreto: %q", dec)
	}
}

func TestArmoredWithLeadingWhitespace(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := agecrypt.EncryptBytes([]byte("colado com espaços"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	padded := append([]byte("\n   \t\n\r\n"), enc...) // linhas só de espaço, como o age aceita
	dec, err := agecrypt.DecryptBytes(padded, pw(t, testPass))
	if err != nil {
		t.Fatalf("armadura com espaços iniciais: %v", err)
	}
	if string(dec) != "colado com espaços" {
		t.Fatalf("got %q", dec)
	}
}

func TestBlankAndLongPassphraseRejected(t *testing.T) {
	fastParams(t, 10, 20)
	blank := pw(t, "            ") // 12 espaços
	if _, err := agecrypt.EncryptBytes([]byte("x"), blank); !errors.Is(err, agecrypt.ErrBlankPassphrase) {
		t.Fatalf("senha só de espaços: got %v", err)
	}
	long := bytes.Repeat([]byte("a"), agecrypt.MaxPassphraseLength+1)
	if _, err := agecrypt.EncryptBytes([]byte("x"), pw(t, string(long))); !errors.Is(err, agecrypt.ErrPassphraseTooLong) {
		t.Fatalf("senha longa: got %v", err)
	}
}

// failWriter e failReader simulam falhas de E/S (disco cheio, leitura com erro).
type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

type failReader struct{ err error }

func (r failReader) Read([]byte) (int, error) { return 0, r.err }

// Erros de E/S não podem aparecer como senha incorreta.
func TestIOErrorsNotMaskedAsWrongPassphrase(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := agecrypt.EncryptBytes([]byte("conteudo"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}

	diskFull := errors.New("disco cheio (teste)")
	err = agecrypt.DecryptStream(failWriter{diskFull}, bytes.NewReader(enc), pw(t, testPass))
	if !errors.Is(err, diskFull) || errors.Is(err, agecrypt.ErrDecrypt) {
		t.Fatalf("erro de gravação mascarado: %v", err)
	}

	readErr := errors.New("erro de leitura (teste)")
	err = agecrypt.DecryptStream(io.Discard, failReader{readErr}, pw(t, testPass))
	if !errors.Is(err, readErr) || errors.Is(err, agecrypt.ErrDecrypt) {
		t.Fatalf("erro de leitura mascarado: %v", err)
	}
}

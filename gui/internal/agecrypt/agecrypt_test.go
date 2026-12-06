package agecrypt

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"filippo.io/age/armor"
)

const testPass = "senha-de-teste-longa"

// fastParams reduz o custo do scrypt só durante o teste.
func fastParams(t *testing.T, enc, maxDec int) {
	t.Helper()
	oldEnc, oldMax := encryptWorkFactor, maxDecryptWorkFactor
	encryptWorkFactor, maxDecryptWorkFactor = enc, maxDec
	t.Cleanup(func() { encryptWorkFactor, maxDecryptWorkFactor = oldEnc, oldMax })
}

func TestRoundTripArmored(t *testing.T) {
	fastParams(t, 10, 20)
	msg := []byte("segredo do agegui")

	enc, err := EncryptBytes(msg, []byte(testPass))
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}
	if !bytes.HasPrefix(enc, []byte(armor.Header)) {
		t.Fatalf("saída sem armadura age: %q", enc[:min(len(enc), 40)])
	}

	dec, err := DecryptBytes(enc, []byte(testPass))
	if err != nil {
		t.Fatalf("DecryptBytes: %v", err)
	}
	if !bytes.Equal(dec, msg) {
		t.Fatalf("round-trip: got %q, want %q", dec, msg)
	}
}

func TestRoundTripBinaryStream(t *testing.T) {
	fastParams(t, 10, 20)
	msg := bytes.Repeat([]byte("dados binários\x00\xff"), 50000) // ~700 KB, vários chunks

	var enc bytes.Buffer
	if err := EncryptStream(&enc, bytes.NewReader(msg), []byte(testPass), false); err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if bytes.HasPrefix(enc.Bytes(), []byte(armor.Header)) {
		t.Fatal("saída binária não deveria estar em armadura")
	}

	var dec bytes.Buffer
	if err := DecryptStream(&dec, bytes.NewReader(enc.Bytes()), []byte(testPass)); err != nil {
		t.Fatalf("DecryptStream: %v", err)
	}
	if !bytes.Equal(dec.Bytes(), msg) {
		t.Fatal("round-trip de stream binário falhou")
	}
}

func TestEncryptionIsRandomized(t *testing.T) {
	fastParams(t, 10, 20)
	a, _ := EncryptBytes([]byte("mesma mensagem"), []byte(testPass))
	b, _ := EncryptBytes([]byte("mesma mensagem"), []byte(testPass))
	if bytes.Equal(a, b) {
		t.Fatal("duas criptografias idênticas: falta aleatoriedade (salt/nonce)")
	}
}

func TestPassphraseRules(t *testing.T) {
	fastParams(t, 10, 20)

	if _, err := EncryptBytes([]byte("x"), nil); !errors.Is(err, ErrEmptyPassphrase) {
		t.Errorf("senha vazia ao criptografar: got %v", err)
	}
	if _, err := EncryptBytes([]byte("x"), []byte("curta")); !errors.Is(err, ErrPassphraseTooShort) {
		t.Errorf("senha curta ao criptografar: got %v", err)
	}
	// Mínimo conta caracteres, não bytes: 12 caracteres acentuados passam.
	if _, err := EncryptBytes([]byte("x"), []byte("ação-çãõéèêà")); err != nil {
		t.Errorf("senha de 12 caracteres (multibyte) recusada: %v", err)
	}
	if _, err := DecryptBytes([]byte("x"), nil); !errors.Is(err, ErrEmptyPassphrase) {
		t.Errorf("senha vazia ao descriptografar: got %v", err)
	}
}

func TestWrongPassphraseIsGeneric(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := EncryptBytes([]byte("x"), []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	dec, err := DecryptBytes(enc, []byte("senha-errada-123"))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("senha errada: got %v, want ErrDecrypt", err)
	}
	if dec != nil {
		t.Fatal("senha errada não deve devolver texto claro")
	}
}

func TestTamperedCiphertextRejected(t *testing.T) {
	fastParams(t, 10, 20)
	msg := bytes.Repeat([]byte("a"), 200000)

	var enc bytes.Buffer
	if err := EncryptStream(&enc, bytes.NewReader(msg), []byte(testPass), false); err != nil {
		t.Fatal(err)
	}
	ct := append([]byte(nil), enc.Bytes()...)
	ct[len(ct)-100] ^= 0x01 // um bit no payload

	dec, err := DecryptBytes(ct, []byte(testPass))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("payload adulterado: got %v, want ErrDecrypt", err)
	}
	if dec != nil {
		t.Fatal("texto claro não autenticado foi devolvido")
	}
}

func TestTruncatedCiphertextRejected(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := EncryptBytes(bytes.Repeat([]byte("b"), 200000), []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	// Corta no meio da armadura: sem o último chunk autenticado.
	cut := enc[:len(enc)/2]
	if _, err := DecryptBytes(cut, []byte(testPass)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("arquivo truncado: got %v, want ErrDecrypt", err)
	}
}

func TestWorkFactorCapOnDecrypt(t *testing.T) {
	// Criptografa com trabalho 12 e aceita no máximo 11: deve recusar antes de derivar a chave.
	fastParams(t, 12, 11)
	enc, err := EncryptBytes([]byte("x"), []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	maxDecryptWorkFactor = 11
	if _, err := DecryptBytes(enc, []byte(testPass)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("trabalho acima do teto: got %v, want ErrDecrypt", err)
	}
}

func TestErrorsDoNotLeakPassphrase(t *testing.T) {
	fastParams(t, 10, 20)
	pass := "senha-super-secreta-xyz"
	_, err := DecryptBytes([]byte("lixo qualquer"), []byte(pass))
	if err == nil {
		t.Fatal("esperava erro com lixo")
	}
	if strings.Contains(err.Error(), pass) {
		t.Fatalf("mensagem de erro contém a senha: %v", err)
	}
}

func TestPassphraseWipedAfterUse(t *testing.T) {
	fastParams(t, 10, 20)
	pass := []byte(testPass)
	enc, err := EncryptBytes([]byte("x"), pass)
	if err != nil {
		t.Fatal(err)
	}
	if !allZero(pass) {
		t.Fatal("senha não foi zerada após EncryptBytes")
	}

	pass = []byte(testPass)
	if _, err := DecryptBytes(enc, pass); err != nil {
		t.Fatal(err)
	}
	if !allZero(pass) {
		t.Fatal("senha não foi zerada após DecryptBytes")
	}
}

func TestPassphraseWipedOnError(t *testing.T) {
	fastParams(t, 10, 20)
	short := []byte("curta")
	if _, err := EncryptBytes([]byte("x"), short); !errors.Is(err, ErrPassphraseTooShort) {
		t.Fatalf("got %v", err)
	}
	if !allZero(short) {
		t.Fatal("senha curta não foi zerada após erro")
	}

	wrong := []byte("senha-errada-123")
	if _, err := DecryptBytes([]byte("lixo"), wrong); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v", err)
	}
	if !allZero(wrong) {
		t.Fatal("senha não foi zerada após erro de descriptografia")
	}
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestArmoredWithLeadingWhitespace(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := EncryptBytes([]byte("colado com espaços"), []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	padded := append([]byte("\n   \t\n\r\n"), enc...) // linhas só de espaço, como o age aceita
	dec, err := DecryptBytes(padded, []byte(testPass))
	if err != nil {
		t.Fatalf("armadura com espaços iniciais: %v", err)
	}
	if string(dec) != "colado com espaços" {
		t.Fatalf("got %q", dec)
	}
}

func TestBlankAndLongPassphraseRejected(t *testing.T) {
	fastParams(t, 10, 20)
	blank := []byte("            ") // 12 espaços
	if _, err := EncryptBytes([]byte("x"), blank); !errors.Is(err, ErrBlankPassphrase) {
		t.Fatalf("senha só de espaços: got %v", err)
	}
	long := bytes.Repeat([]byte("a"), MaxPassphraseLength+1)
	if _, err := EncryptBytes([]byte("x"), long); !errors.Is(err, ErrPassphraseTooLong) {
		t.Fatalf("senha longa: got %v", err)
	}
}

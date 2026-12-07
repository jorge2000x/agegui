package agecrypt

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
)

// hybridPair gera um par pós-quântico para os testes.
func hybridPair(t *testing.T) (age.Recipient, age.Identity) {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient(), id
}

func classicPair(t *testing.T) (age.Recipient, age.Identity) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient(), id
}

func TestRecipientsEachKeyDecrypts(t *testing.T) {
	r1, i1 := hybridPair(t)
	r2, i2 := hybridPair(t)
	plain := []byte("mensagem para duas pessoas")

	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, bytes.NewReader(plain), []age.Recipient{r1, r2}, false); err != nil {
		t.Fatal(err)
	}
	for _, id := range []age.Identity{i1, i2} {
		var out bytes.Buffer
		if err := DecryptWithIdentities(&out, bytes.NewReader(ct.Bytes()), []age.Identity{id}); err != nil {
			t.Fatalf("destinatário não conseguiu abrir: %v", err)
		}
		if !bytes.Equal(out.Bytes(), plain) {
			t.Fatal("texto claro diferente do original")
		}
	}
}

func TestRecipientsArmoredRoundTrip(t *testing.T) {
	r, i := classicPair(t)
	plain := []byte("armadura")
	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, bytes.NewReader(plain), []age.Recipient{r}, true); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct.String(), "-----BEGIN AGE ENCRYPTED FILE-----") {
		t.Fatal("saída não está em armadura")
	}
	var out bytes.Buffer
	if err := DecryptWithIdentities(&out, &ct, []age.Identity{i}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatal("texto claro diferente do original")
	}
}

func TestWrongKeyReportsNoMatch(t *testing.T) {
	r, _ := hybridPair(t)
	_, other := hybridPair(t)
	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, strings.NewReader("x"), []age.Recipient{r}, false); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := DecryptWithIdentities(&out, &ct, []age.Identity{other})
	if !errors.Is(err, ErrNoMatchingKey) {
		t.Fatalf("esperado ErrNoMatchingKey, veio %v", err)
	}
	if out.Len() != 0 {
		t.Fatal("chave errada não pode produzir texto claro")
	}
}

func TestNoRecipientsAndTooMany(t *testing.T) {
	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, strings.NewReader("x"), nil, false); !errors.Is(err, ErrNoRecipients) {
		t.Fatalf("lista vazia: %v", err)
	}
	r, _ := classicPair(t)
	many := make([]age.Recipient, MaxRecipients+1)
	for i := range many {
		many[i] = r
	}
	if err := EncryptToRecipients(&ct, strings.NewReader("x"), many, false); !errors.Is(err, ErrTooManyRecipients) {
		t.Fatalf("limite excedido: %v", err)
	}
}

func TestMixingClassicAndHybridRejected(t *testing.T) {
	rc, _ := classicPair(t)
	rh, _ := hybridPair(t)
	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, strings.NewReader("x"), []age.Recipient{rc, rh}, false); err == nil {
		t.Fatal("a lib exige rótulos iguais: mistura clássico e híbrido deveria falhar")
	}
}

func TestInspectHeaderCountsWithoutKey(t *testing.T) {
	r1, _ := hybridPair(t)
	r2, _ := hybridPair(t)
	var ct bytes.Buffer
	if err := EncryptToRecipients(&ct, strings.NewReader("x"), []age.Recipient{r1, r2}, false); err != nil {
		t.Fatal(err)
	}
	h, err := InspectHeader(&ct)
	if err != nil {
		t.Fatal(err)
	}
	if h.Hybrid != 2 || h.Classic != 0 || h.Scrypt || h.Other != 0 {
		t.Fatalf("contagem errada: %+v", h)
	}
}

func TestInspectHeaderOfPassphraseFile(t *testing.T) {
	pass := pw(t, testPass)
	var ct bytes.Buffer
	fastParams(t, 10, 22)
	if err := EncryptStream(&ct, strings.NewReader("x"), pass, false); err != nil {
		t.Fatal(err)
	}
	h, err := InspectHeader(&ct)
	if err != nil {
		t.Fatal(err)
	}
	if !h.Scrypt {
		t.Fatal("arquivo com senha deveria mostrar scrypt")
	}
}

func TestInspectHeaderRejectsNonAge(t *testing.T) {
	if _, err := InspectHeader(strings.NewReader("isto não é age")); !errors.Is(err, ErrNotAge) {
		t.Fatalf("esperado ErrNotAge, veio %v", err)
	}
}

// FuzzInspectHeader: entrada arbitrária nunca pode causar pânico.
func FuzzInspectHeader(f *testing.F) {
	f.Add([]byte("age-encryption.org/v1\n-> X25519 abc\n--- mac\n"))
	f.Add([]byte("-> \n---"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = InspectHeader(bytes.NewReader(data))
	})
}

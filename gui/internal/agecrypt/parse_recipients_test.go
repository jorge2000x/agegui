package agecrypt

import (
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
)

// Uma chave pública válida de cada tipo, geradas em tempo de teste.
func pubKeys(t *testing.T) (classic, hybrid string) {
	t.Helper()
	x, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	h, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return x.Recipient().String(), h.Recipient().String()
}

func TestParseRecipientsTextAcceptsPQAndCountsClassic(t *testing.T) {
	_, hyb := pubKeys(t)
	cls, _ := pubKeys(t)
	text := "# comentário\n\n" + hyb + "\n  " + cls + "  \n"
	// Mistura clássico com híbrido é recusada (ver o próximo teste); aqui só
	// usamos dois do mesmo tipo.
	_, err := ParseRecipientsText(text)
	if !errors.Is(err, ErrMixedRecipients) {
		t.Fatalf("mistura deveria ser recusada, veio %v", err)
	}

	rs, classic, err := ParseRecipientsText(hyb + "\n" + hyb)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || classic != 0 {
		t.Fatalf("esperados 2 híbridos, veio %d (clássicos %d)", len(rs), classic)
	}
}

func TestParseRecipientsTextCountsClassicOnly(t *testing.T) {
	cls, _ := pubKeys(t)
	rs, classic, err := ParseRecipientsText(cls)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || classic != 1 {
		t.Fatalf("esperado 1 clássico, veio %d (clássicos %d)", len(rs), classic)
	}
}

func TestParseRecipientsTextRejectsMixing(t *testing.T) {
	cls, hyb := pubKeys(t)
	if _, _, err := ParseRecipientsText(cls + "\n" + hyb); !errors.Is(err, ErrMixedRecipients) {
		t.Fatalf("esperado ErrMixedRecipients, veio %v", err)
	}
}

// Colar a chave privada no campo de destinatários é o erro mais perigoso: a
// mensagem avisa, mas não repete o segredo.
func TestParseRecipientsTextRejectsPrivateKeyWithoutEcho(t *testing.T) {
	secret := "AGE-SECRET-KEY-1SEGREDOSEGREDO"
	_, _, err := ParseRecipientsText(secret)
	if !errors.Is(err, ErrPrivateKeyInRecipients) {
		t.Fatalf("esperado ErrPrivateKeyInRecipients, veio %v", err)
	}
	if strings.Contains(err.Error(), "SEGREDO") {
		t.Fatal("o erro não pode repetir a chave")
	}
}

func TestParseRecipientsTextRejectsGarbageWithoutEcho(t *testing.T) {
	_, _, err := ParseRecipientsText("lixo-digitado-aqui")
	if !errors.Is(err, ErrInvalidRecipient) {
		t.Fatalf("esperado ErrInvalidRecipient, veio %v", err)
	}
	if strings.Contains(err.Error(), "lixo") {
		t.Fatal("o erro não pode repetir o que foi digitado")
	}
}

func TestParseRecipientsTextEmptyAndTooLarge(t *testing.T) {
	if _, _, err := ParseRecipientsText("  \n# só comentário\n"); !errors.Is(err, ErrNoRecipients) {
		t.Fatalf("esperado ErrNoRecipients, veio %v", err)
	}
	big := strings.Repeat("a", maxRecipientsText+1)
	if _, _, err := ParseRecipientsText(big); !errors.Is(err, ErrRecipientsTextTooLarge) {
		t.Fatalf("esperado ErrRecipientsTextTooLarge, veio %v", err)
	}
}

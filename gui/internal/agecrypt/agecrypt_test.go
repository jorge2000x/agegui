package agecrypt

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	msg := []byte("segredo do agegui")

	enc, err := EncryptWithPassphrase(msg, "senha-de-teste")
	if err != nil {
		t.Fatalf("EncryptWithPassphrase: %v", err)
	}
	if !bytes.HasPrefix(enc, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
		t.Fatalf("saída não está em armadura age: %q", enc[:min(len(enc), 40)])
	}

	dec, err := DecryptWithPassphrase(enc, "senha-de-teste")
	if err != nil {
		t.Fatalf("DecryptWithPassphrase: %v", err)
	}
	if !bytes.Equal(dec, msg) {
		t.Fatalf("round-trip: got %q, want %q", dec, msg)
	}
}

func TestWrongPassphrase(t *testing.T) {
	enc, err := EncryptWithPassphrase([]byte("x"), "certa")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptWithPassphrase(enc, "errada"); err == nil {
		t.Fatal("esperava erro com senha errada")
	}
}

package keys

import (
	"regexp"
	"testing"
)

// O formato é sempre XXXX-XXXX em hexadecimal maiúsculo.
func TestFingerprintFormat(t *testing.T) {
	fp := Fingerprint(pubOf(t))
	if !regexp.MustCompile(`^[0-9A-F]{4}-[0-9A-F]{4}$`).MatchString(fp) {
		t.Fatalf("formato inesperado: %q", fp)
	}
}

// A mesma chave dá sempre o mesmo fingerprint; chaves diferentes dão fingerprints diferentes
// (com 32 bits a colisão é improvável para os poucos contatos de uma lista).
func TestFingerprintDeterministicAndDistinct(t *testing.T) {
	a, b := pubOf(t), pubOf(t)
	if Fingerprint(a) != Fingerprint(a) {
		t.Fatal("fingerprint não é determinístico")
	}
	if Fingerprint(a) == Fingerprint(b) {
		t.Fatal("chaves diferentes com o mesmo fingerprint")
	}
}

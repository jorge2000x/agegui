package agecrypt

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/awnumar/memguard"
)

// secEncryptLowCost cifra com senha usando work factor baixo (10), para o teste ser
// rápido. O arquivo resultante é um arquivo age válido; só o custo é baixo.
func secEncryptLowCost(t *testing.T, password string, plain []byte) []byte {
	t.Helper()
	rec, err := age.NewScryptRecipient(password)
	if err != nil {
		t.Fatal(err)
	}
	rec.SetWorkFactor(10)
	var out bytes.Buffer
	w, err := age.Encrypt(&out, rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func secLocked(s string) *memguard.LockedBuffer {
	return memguard.NewBufferFromBytes([]byte(s))
}

// Vulnerabilidade: um arquivo que declara work factor acima do teto de decifragem
// (22) poderia forçar uma derivação de memória enorme antes de ser recusado. O
// teto é conferido antes da derivação; por isso a recusa tem que ser rápida e não
// alocar. Adulteramos só o número no cabeçalho (o MAC fica inválido de propósito):
// o age recusa pelo custo antes de derivar, então o tempo tem que ser curto.
// Mutação que detecta: remover SetMaxWorkFactor, que deixaria derivar com N=2^23.
func TestSecScryptWorkFactorAboveCeilingRefusedFast(t *testing.T) {
	const pw = "senha de teste longa"
	ct := secEncryptLowCost(t, pw, []byte("conteudo"))

	start := bytes.Index(ct, []byte("-> scrypt "))
	if start < 0 {
		t.Fatal("cabeçalho scrypt não encontrado")
	}
	end := start + bytes.IndexByte(ct[start:], '\n')
	sp := start + bytes.LastIndexByte(ct[start:end], ' ')
	tampered := append(append(append([]byte{}, ct[:sp+1]...), []byte("23")...), ct[end:]...)

	pass := secLocked(pw)
	defer pass.Destroy()
	var out bytes.Buffer
	t0 := time.Now()
	err := DecryptStream(&out, bytes.NewReader(tampered), pass)
	elapsed := time.Since(t0)

	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("esperado ErrDecrypt, veio %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("recusa levou %v: a derivação pode ter começado", elapsed)
	}
	if out.Len() != 0 {
		t.Fatal("saída produzida com cabeçalho recusado")
	}
}

// Anti-oráculo: senha errada, arquivo truncado e um byte alterado precisam dar o
// MESMO erro (ErrDecrypt, mesma mensagem). Se a mensagem mudar conforme a causa, a
// GUI revela ao atacante por que a tentativa falhou.
// Mutação que detecta: trocar ErrDecrypt por erros específicos em decryptCore.
func TestSecDecryptFailuresAreIndistinguishable(t *testing.T) {
	const pw = "senha de teste longa"
	ct := secEncryptLowCost(t, pw, []byte("conteudo secreto de teste"))

	flipped := append([]byte{}, ct...)
	flipped[len(flipped)-5] ^= 0x01
	truncated := ct[:len(ct)-7]

	cases := map[string]struct {
		data []byte
		pass string
	}{
		"senha errada":  {ct, "outra senha bem diferente"},
		"truncado":      {truncated, pw},
		"byte alterado": {flipped, pw},
	}

	var msgs []string
	for name, c := range cases {
		p := secLocked(c.pass)
		var out bytes.Buffer
		err := DecryptStream(&out, bytes.NewReader(c.data), p)
		p.Destroy()
		if !errors.Is(err, ErrDecrypt) {
			t.Fatalf("%s: esperado ErrDecrypt, veio %v", name, err)
		}
		msgs = append(msgs, err.Error())
		if out.Len() != 0 {
			t.Fatalf("%s: texto claro produzido em falha de autenticação", name)
		}
	}
	for _, m := range msgs[1:] {
		if m != msgs[0] {
			t.Fatalf("mensagens diferentes para causas diferentes: %q x %q", msgs[0], m)
		}
	}
}

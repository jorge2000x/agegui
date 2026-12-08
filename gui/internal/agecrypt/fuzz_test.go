package agecrypt

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/awnumar/memguard"
)

// secPass é a senha fixa dos testes deste arquivo. Prefixo sec evita colisão com
// os helpers dos outros arquivos de teste do pacote.
const secPass = "senha-fixa-de-seguranca"

// secBuf cria o buffer da senha como a GUI faz (memguard) e o destrói quando o
// teste termina.
func secBuf(tb testing.TB, s string) *memguard.LockedBuffer {
	tb.Helper()
	b := memguard.NewBufferFromBytes([]byte(s))
	tb.Cleanup(b.Destroy)
	return b
}

// secEncrypt cifra plain com secPass usando o custo atual de encryptWorkFactor.
// Quem chama define o custo (os testes usam 10; o produto usa 18).
func secEncrypt(tb testing.TB, plain []byte, armored bool) []byte {
	tb.Helper()
	var out bytes.Buffer
	if err := EncryptStream(&out, bytes.NewReader(plain), secBuf(tb, secPass), armored); err != nil {
		tb.Fatalf("criptografando: %v", err)
	}
	return out.Bytes()
}

// secPatchWorkFactor troca o log2(N) gravado na stanza scrypt do cabeçalho por
// newN, sem mexer em mais nada. Devolve uma cópia. newN deve ter o mesmo número
// de caracteres do original, para não mudar o comprimento da linha.
//
// Por que não criar o arquivo com SetWorkFactor(23): criptografar com N=2^23
// exige cerca de 8 GiB de RAM (1 KiB × N). Isso não cabe num CI. Alterar o
// número no cabeçalho produz o mesmo arquivo que o age recebe de um atacante, e
// o teto é checado antes de qualquer derivação.
func secPatchWorkFactor(tb testing.TB, ct []byte, newN string) []byte {
	tb.Helper()
	out := append([]byte(nil), ct...)
	i := bytes.Index(out, []byte("-> scrypt "))
	if i < 0 {
		tb.Fatal("sem stanza scrypt no cabeçalho")
	}
	end := bytes.IndexByte(out[i:], '\n')
	if end < 0 {
		tb.Fatal("cabeçalho sem fim de linha")
	}
	line := out[i : i+end]
	sp := bytes.LastIndexByte(line, ' ')
	digits := line[sp+1:]
	if len(digits) != len(newN) {
		tb.Fatalf("work factor de tamanho diferente: %q", digits)
	}
	copy(digits, newN)
	return out
}

// secIsDecryptErr diz se err é o erro genérico de descriptografia. Com memória
// (bytes.Reader e bytes.Buffer) não há falha de E/S, então é o único erro aceito.
func secIsDecryptErr(err error) bool {
	return errors.Is(err, ErrDecrypt)
}

// FuzzDecryptStream alimenta a descriptografia com entrada arbitrária. Detecta
// pânico (índice fora do limite, nil) e erro que não seja o genérico: um erro
// específico revelaria a causa (anti-oráculo). Sem o fuzz, roda só as sementes,
// como no CI.
func FuzzDecryptStream(f *testing.F) {
	// Custo baixo para as sementes (o CI só as executa) e teto baixo para o fuzz
	// não alocar GiBs por entrada mutada. Os valores voltam ao fim.
	oldEnc, oldMax := encryptWorkFactor, maxDecryptWorkFactor
	encryptWorkFactor, maxDecryptWorkFactor = 10, 14
	defer func() { encryptWorkFactor, maxDecryptWorkFactor = oldEnc, oldMax }()

	bin := secEncrypt(f, []byte("semente binaria"), false)
	arm := secEncrypt(f, []byte("semente armadura"), true)
	f.Add(bin)
	f.Add(arm)
	f.Add(bin[:len(bin)/2])
	f.Add(secPatchWorkFactor(f, bin, "23")) // acima do teto: deve recusar sem derivar
	f.Add([]byte{})
	f.Add([]byte("-----BEGIN AGE ENCRYPTED FILE-----\n"))
	f.Add([]byte("age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 10\n--- AAAA\n"))
	f.Add([]byte("age-encryption.org/v1\n-> X25519 abc\n--- mac\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		err := DecryptStream(&out, bytes.NewReader(data), secBuf(t, secPass))
		if err != nil && !secIsDecryptErr(err) {
			t.Fatalf("erro fora do genérico (vaza a causa): %v", err)
		}
	})
}

// secIsParseErr diz se err é um dos erros que ParseRecipientsText pode devolver.
func secIsParseErr(err error) bool {
	for _, e := range []error{
		ErrRecipientsTextTooLarge,
		ErrInvalidRecipient,
		ErrPrivateKeyInRecipients,
		ErrMixedRecipients,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// FuzzParseRecipientsText alimenta o analisador de destinatários com texto
// arbitrário colado pelo usuário. Detecta pânico em age.Parse*Recipient, erro
// que ecoe chave privada (AGE-SECRET-KEY) e erro fora da lista permitida.
func FuzzParseRecipientsText(f *testing.F) {
	cid, err := age.GenerateX25519Identity()
	if err != nil {
		f.Fatal(err)
	}
	hid, err := age.GenerateHybridIdentity()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(cid.Recipient().String())
	f.Add(hid.Recipient().String())
	f.Add(cid.String()) // chave PRIVADA clássica: deve ser recusada sem eco
	f.Add(hid.String()) // chave PRIVADA híbrida
	f.Add("# comentário\n" + cid.Recipient().String() + "\n")
	f.Add(cid.Recipient().String() + "\n" + hid.Recipient().String())
	f.Add("")
	f.Add("age1")
	f.Add("age1pq1")
	f.Add("AGE-SECRET-KEY-")
	f.Add("\x00\xff age1")
	f.Add(strings.Repeat("age1", 20000)) // acima de maxRecipientsText

	f.Fuzz(func(t *testing.T, text string) {
		rs, classic, err := ParseRecipientsText(text)
		if err != nil {
			if strings.Contains(err.Error(), "AGE-SECRET-KEY") {
				t.Fatalf("mensagem de erro ecoa chave privada")
			}
			if !secIsParseErr(err) {
				t.Fatalf("erro fora da lista permitida: %v", err)
			}
			return
		}
		if classic < 0 || classic > len(rs) {
			t.Fatalf("contagem clássica inconsistente: %d de %d", classic, len(rs))
		}
		for i, r := range rs {
			if r == nil {
				t.Fatalf("destinatário nulo na posição %d", i)
			}
		}
	})
}

// Mutação: o teto de custo do scrypt deixa de valer antes da derivação (ou some).
// O arquivo tem N=2^23 (cerca de 8 GiB). Com o teto de 22, a descriptografia deve
// recusar em menos de 2 s, com ErrDecrypt e sem saída. Se o teto faltar, o teste
// tenta a derivação grande (ver o relatório: pode consumir muita RAM no CI).
func TestSecScryptWorkFactorAboveCapRefusedFast(t *testing.T) {
	fastParams(t, 10, maxDecryptWorkFactor)
	enc := secEncrypt(t, []byte("x"), false)
	patched := secPatchWorkFactor(t, enc, "23")

	var out bytes.Buffer
	start := time.Now()
	err := DecryptStream(&out, bytes.NewReader(patched), secBuf(t, secPass))
	elapsed := time.Since(start)

	if !errors.Is(err, ErrDecrypt) {
		t.Errorf("trabalho 2^23 acima do teto: erro %v, esperado ErrDecrypt", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("recusa levou %v; o teto deve agir antes da derivação", elapsed)
	}
	if out.Len() != 0 {
		t.Errorf("saída com %d bytes num arquivo recusado", out.Len())
	}
}

// Mutação: um erro específico por causa (MAC inválido, truncado, senha errada,
// trecho do cabeçalho inválido) ou alteração aceita sem autenticação. Para cada
// alteração, a descriptografia deve falhar com o mesmo erro genérico, ou, se
// passar (ex.: base64 não canônico que decodifica no mesmo valor), devolver o
// texto original. Qualquer texto diferente é falha de integridade.
func TestSecAnyTamperGivesSameGenericError(t *testing.T) {
	fastParams(t, 10, maxDecryptWorkFactor)
	plain := []byte("texto de teste do anti-oraculo, com tamanho suficiente")
	ct := secEncrypt(t, plain, false)

	check := func(what string, data []byte, pass string) {
		t.Helper()
		// Buffer destruído ao fim de cada caso: centenas de buffers travados
		// de uma vez podem estourar RLIMIT_MEMLOCK.
		pb := memguard.NewBufferFromBytes([]byte(pass))
		defer pb.Destroy()

		var out bytes.Buffer
		err := DecryptStream(&out, bytes.NewReader(data), pb)
		if err == nil {
			if !bytes.Equal(out.Bytes(), plain) {
				t.Errorf("%s: arquivo alterado foi aceito com texto diferente", what)
			}
			return
		}
		if !secIsDecryptErr(err) || err.Error() != ErrDecrypt.Error() {
			t.Errorf("%s: erro diferente do genérico: %v", what, err)
		}
	}

	check("senha errada", ct, "senha-errada-xyz-123")

	for n := 0; n < len(ct); n++ {
		check(fmt.Sprintf("truncado em %d de %d bytes", n, len(ct)), ct[:n], secPass)
	}

	for i := range ct {
		mut := append([]byte(nil), ct...)
		mut[i] ^= 0x01
		check(fmt.Sprintf("bit 0 invertido no byte %d", i), mut, secPass)
	}

	// Mutação pseudoaleatória com semente fixa: a mesma sequência em todo CI.
	rng := rand.New(rand.NewSource(20260101))
	for k := 0; k < 300; k++ {
		i := rng.Intn(len(ct))
		mask := byte(1 + rng.Intn(255))
		mut := append([]byte(nil), ct...)
		mut[i] ^= mask
		check(fmt.Sprintf("máscara %#x no byte %d", mask, i), mut, secPass)
	}
}

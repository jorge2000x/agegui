package agecrypt

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/age/armor"

	"github.com/awnumar/memguard"
)

// testPass é a senha padrão dos testes. Use esta quando o teste não trata de senha.
const testPass = "senha-de-teste-longa"

// pw cria o buffer da senha do mesmo jeito que a GUI faz: memguard, que já sai
// congelado (somente leitura). O buffer é destruído quando o teste termina, mesmo
// que ele falhe.
func pw(t *testing.T, s string) *memguard.LockedBuffer {
	t.Helper()
	b := memguard.NewBufferFromBytes([]byte(s))
	if b.Size() == 0 {
		t.Fatal("memguard.NewBufferFromBytes falhou")
	}
	t.Cleanup(b.Destroy)
	return b
}

// encryptBytes e decryptBytes são atalhos só para os testes, sobre
// EncryptStream e DecryptStream. Não existem no pacote de produção: o app usa
// sempre o caminho por fluxo. Os atalhos deixam os testes curtos.
// Em caso de erro, decryptBytes devolve nil, para o teste conferir que não há
// texto claro.
func encryptBytes(plain []byte, pass *memguard.LockedBuffer) ([]byte, error) {
	var out bytes.Buffer
	if err := encTest(&out, bytes.NewReader(plain), pass, true); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decryptBytes(ciphertext []byte, pass *memguard.LockedBuffer) ([]byte, error) {
	var out bytes.Buffer
	if err := decTest(&out, bytes.NewReader(ciphertext), pass); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// fastParams baixa o custo do scrypt só durante este teste.
// Sem isso, cada criptografia usaria o custo real: dezenas a centenas de MiB
// de RAM e segundos de CPU. Os valores anteriores voltam no fim do teste.
func fastParams(t *testing.T, enc, maxDec int) {
	t.Helper()
	oldEnc, oldMax := testCost.enc, testCost.maxDec
	testCost.enc, testCost.maxDec = enc, maxDec
	t.Cleanup(func() { testCost.enc, testCost.maxDec = oldEnc, oldMax })
}

// TestRoundTripArmored criptografa um texto em armadura (ASCII), descriptografa
// e confere se a mensagem volta igual. Também confere o cabeçalho da armadura.
// É o teste básico de ida e volta.
func TestRoundTripArmored(t *testing.T) {
	fastParams(t, 10, 20)
	msg := []byte("segredo do agegui")

	enc, err := encryptBytes(msg, pw(t, testPass))
	if err != nil {
		t.Fatalf("encryptBytes: %v", err)
	}
	if !bytes.HasPrefix(enc, []byte(armor.Header)) {
		t.Fatalf("saída sem armadura age: %q", enc[:min(len(enc), 40)])
	}

	dec, err := decryptBytes(enc, pw(t, testPass))
	if err != nil {
		t.Fatalf("decryptBytes: %v", err)
	}
	if !bytes.Equal(dec, msg) {
		t.Fatalf("round-trip: got %q, want %q", dec, msg)
	}
}

// TestRoundTripBinaryStream faz ida e volta de dados binários, em modo stream
// e sem armadura. A mensagem tem vários blocos, então testa mais de um bloco.
// Confere que a saída não tem cabeçalho de armadura e que o texto volta igual.
func TestRoundTripBinaryStream(t *testing.T) {
	fastParams(t, 10, 20)
	msg := bytes.Repeat([]byte("dados binários\x00\xff"), 50000) // cerca de 850 KB: vários blocos de 64 KiB

	var enc bytes.Buffer
	if err := encTest(&enc, bytes.NewReader(msg), pw(t, testPass), false); err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if bytes.HasPrefix(enc.Bytes(), []byte(armor.Header)) {
		t.Fatal("saída binária não deveria estar em armadura")
	}

	var dec bytes.Buffer
	if err := decTest(&dec, bytes.NewReader(enc.Bytes()), pw(t, testPass)); err != nil {
		t.Fatalf("DecryptStream: %v", err)
	}
	if !bytes.Equal(dec.Bytes(), msg) {
		t.Fatal("round-trip de stream binário falhou")
	}
}

// TestEncryptionIsRandomized criptografa a mesma mensagem duas vezes e espera
// saídas diferentes. Se faltasse sal ou nonce aleatório, as saídas seriam iguais.
// Isso mostraria, para quem vê o arquivo, que a mensagem se repete.
func TestEncryptionIsRandomized(t *testing.T) {
	fastParams(t, 10, 20)
	a, _ := encryptBytes([]byte("mesma mensagem"), pw(t, testPass))
	b, _ := encryptBytes([]byte("mesma mensagem"), pw(t, testPass))
	if bytes.Equal(a, b) {
		t.Fatal("duas criptografias idênticas: falta aleatoriedade (salt/nonce)")
	}
}

// TestPassphraseRules confere as regras de senha. Senha vazia e senha curta
// são recusadas com erro próprio. A regra de vazio vale ao criptografar e ao
// descriptografar. O mínimo vale só ao criptografar (ver TestShortPassphraseOnDecryptIsGeneric).
func TestPassphraseRules(t *testing.T) {
	fastParams(t, 10, 20)

	if _, err := encryptBytes([]byte("x"), nil); !errors.Is(err, ErrEmptyPassphrase) {
		t.Errorf("senha vazia ao criptografar: got %v", err)
	}
	if _, err := encryptBytes([]byte("x"), pw(t, "curta")); !errors.Is(err, ErrPassphraseTooShort) {
		t.Errorf("senha curta ao criptografar: got %v", err)
	}
	// Mínimo conta caracteres, não bytes: 12 caracteres acentuados passam.
	if _, err := encryptBytes([]byte("x"), pw(t, "ação-çãõéèêà")); err != nil {
		t.Errorf("senha de 12 caracteres (multibyte) recusada: %v", err)
	}
	if _, err := decryptBytes([]byte("x"), nil); !errors.Is(err, ErrEmptyPassphrase) {
		t.Errorf("senha vazia ao descriptografar: got %v", err)
	}
}

// TestShortPassphraseOnDecryptIsGeneric confere que, ao descriptografar, senha
// curta não vira erro de tamanho. Recebe ErrDecrypt, o mesmo erro de uma senha
// errada. Assim quem tenta adivinhar não ganha pistas sobre a regra.
func TestShortPassphraseOnDecryptIsGeneric(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := encryptBytes([]byte("x"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decryptBytes(enc, pw(t, "curta")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("senha curta ao descriptografar: got %v, want ErrDecrypt", err)
	}
}

// TestLongPassphraseOnDecryptIsGeneric confere que, ao descriptografar, senha
// acima do limite de criação (4096 bytes) também cai em ErrDecrypt. Na criação,
// esse limite dá ErrPassphraseTooLong. Ao abrir um arquivo, a regra não vale.
func TestLongPassphraseOnDecryptIsGeneric(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := encryptBytes([]byte("x"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", MaxPassphraseLength+1)
	if _, err := decryptBytes(enc, pw(t, long)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("senha longa ao descriptografar: got %v, want ErrDecrypt", err)
	}
}

// TestWrongPassphraseIsGeneric confere que senha errada dá o erro genérico
// ErrDecrypt e não devolve texto claro. A mensagem não diz se a senha ou o
// arquivo está errado. Assim não se dão pistas a quem tenta adivinhar a senha.
func TestWrongPassphraseIsGeneric(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := encryptBytes([]byte("x"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	dec, err := decryptBytes(enc, pw(t, "senha-errada-123"))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("senha errada: got %v, want ErrDecrypt", err)
	}
	if dec != nil {
		t.Fatal("senha errada não deve devolver texto claro")
	}
}

// TestTamperedCiphertextRejected troca um bit do conteúdo cifrado, perto do fim.
// A descriptografia só devolve texto se o arquivo inteiro for autenticado.
// Sem essa checagem, um arquivo alterado poderia passar como válido.
func TestTamperedCiphertextRejected(t *testing.T) {
	fastParams(t, 10, 20)
	msg := bytes.Repeat([]byte("a"), 200000)

	var enc bytes.Buffer
	if err := encTest(&enc, bytes.NewReader(msg), pw(t, testPass), false); err != nil {
		t.Fatal(err)
	}
	ct := append([]byte(nil), enc.Bytes()...)
	ct[len(ct)-100] ^= 0x01 // um bit no payload

	dec, err := decryptBytes(ct, pw(t, testPass))
	if !errors.Is(err, ErrDecrypt) {
		t.Fatalf("payload adulterado: got %v, want ErrDecrypt", err)
	}
	if dec != nil {
		t.Fatal("texto claro não autenticado foi devolvido")
	}
}

// TestTruncatedCiphertextRejected confere que um arquivo cortado pela metade
// dá ErrDecrypt. Um arquivo cortado não pode ser aceito como se estivesse completo.
func TestTruncatedCiphertextRejected(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := encryptBytes(bytes.Repeat([]byte("b"), 200000), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	// Corta no meio da armadura: sem o último chunk autenticado.
	cut := enc[:len(enc)/2]
	if _, err := decryptBytes(cut, pw(t, testPass)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("arquivo truncado: got %v, want ErrDecrypt", err)
	}
}

// TestWorkFactorCapOnDecrypt confere o teto de custo do scrypt na descriptografia.
// Um arquivo com custo acima do teto deve ser recusado antes de derivar a chave.
// Assim um arquivo com custo alto demais não trava a máquina.
func TestWorkFactorCapOnDecrypt(t *testing.T) {
	// Criptografa com trabalho 12 e aceita no máximo 11: deve recusar antes de derivar a chave.
	fastParams(t, 12, 11)
	enc, err := encryptBytes([]byte("x"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decryptBytes(enc, pw(t, testPass)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("trabalho acima do teto: got %v, want ErrDecrypt", err)
	}
}

// TestErrorsDoNotLeakPassphrase confere que a mensagem de erro não contém a senha.
// Mensagens de erro costumam ir para log ou para a tela. A senha não pode sair por ali.
func TestErrorsDoNotLeakPassphrase(t *testing.T) {
	fastParams(t, 10, 20)
	pass := "senha-super-secreta-xyz"
	_, err := decryptBytes([]byte("lixo qualquer"), pw(t, pass))
	if err == nil {
		t.Fatal("esperava erro com lixo")
	}
	if strings.Contains(err.Error(), pass) {
		t.Fatalf("mensagem de erro contém a senha: %v", err)
	}
}

// TestPassphraseBorrowedNotChanged confere que a senha emprestada não muda.
// A senha é emprestada: quem a criou é quem a destrói.
// O teste compara o conteúdo antes e depois de criptografar e de descriptografar.
func TestPassphraseBorrowedNotChanged(t *testing.T) {
	fastParams(t, 10, 20)
	pass := pw(t, testPass)
	enc, err := encryptBytes([]byte("x"), pass)
	if err != nil {
		t.Fatal(err)
	}
	if string(pass.Bytes()) != testPass {
		t.Fatal("encryptBytes alterou a senha emprestada")
	}
	if _, err := decryptBytes(enc, pass); err != nil {
		t.Fatal(err)
	}
	if string(pass.Bytes()) != testPass {
		t.Fatal("decryptBytes alterou a senha emprestada")
	}
}

// TestPassphraseBorrowedNotChangedOnError é a mesma regra de senha emprestada,
// mas com erro. A senha curta e a senha errada devem continuar iguais após a falha.
func TestPassphraseBorrowedNotChangedOnError(t *testing.T) {
	fastParams(t, 10, 20)
	short := pw(t, "curta")
	if _, err := encryptBytes([]byte("x"), short); !errors.Is(err, ErrPassphraseTooShort) {
		t.Fatalf("got %v", err)
	}
	if string(short.Bytes()) != "curta" {
		t.Fatal("senha curta alterada após erro")
	}

	wrong := pw(t, "senha-errada-123")
	if _, err := decryptBytes([]byte("lixo"), wrong); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v", err)
	}
	if string(wrong.Bytes()) != "senha-errada-123" {
		t.Fatal("senha alterada após erro de descriptografia")
	}
}

// TestFrozenBufferFromMemguardWorks é uma regressão.
// O buffer do memguard sai congelado (somente leitura). Antes, o pacote tentava
// zerá-lo, e o processo morria com SIGSEGV. Este teste garante que criptografar
// e descriptografar funcionam com esse buffer, sem tentar escrever nele.
func TestFrozenBufferFromMemguardWorks(t *testing.T) {
	fastParams(t, 10, 20)
	pass := pw(t, testPass)
	enc, err := encryptBytes([]byte("regressao"), pass)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := decryptBytes(enc, pass)
	if err != nil {
		t.Fatal(err)
	}
	if string(dec) != "regressao" {
		t.Fatalf("texto claro incorreto: %q", dec)
	}
}

// TestArmoredWithLeadingWhitespace confere que a armadura é lida mesmo com
// linhas em branco e espaços antes dela. O age aceita esse formato.
func TestArmoredWithLeadingWhitespace(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := encryptBytes([]byte("colado com espaços"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}
	padded := append([]byte("\n   \t\n\r\n"), enc...) // linhas só de espaço, como o age aceita
	dec, err := decryptBytes(padded, pw(t, testPass))
	if err != nil {
		t.Fatalf("armadura com espaços iniciais: %v", err)
	}
	if string(dec) != "colado com espaços" {
		t.Fatalf("got %q", dec)
	}
}

// TestBlankAndLongPassphraseRejected confere duas recusas de senha na criação.
// Senha só de espaços dá ErrBlankPassphrase. Senha acima do limite dá
// ErrPassphraseTooLong. A senha longa tem MaxPassphraseLength + 1 bytes.
func TestBlankAndLongPassphraseRejected(t *testing.T) {
	fastParams(t, 10, 20)
	blank := pw(t, "            ") // 12 espaços
	if _, err := encryptBytes([]byte("x"), blank); !errors.Is(err, ErrBlankPassphrase) {
		t.Fatalf("senha só de espaços: got %v", err)
	}
	long := bytes.Repeat([]byte("a"), MaxPassphraseLength+1)
	if _, err := encryptBytes([]byte("x"), pw(t, string(long))); !errors.Is(err, ErrPassphraseTooLong) {
		t.Fatalf("senha longa: got %v", err)
	}
}

// failWriter e failReader são auxiliares de teste. Eles simulam falhas de E/S,
// como disco cheio (failWriter) ou erro de leitura (failReader). Assim o teste
// força a falha sem precisar de um disco real com problema.
type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

type failReader struct{ err error }

func (r failReader) Read([]byte) (int, error) { return 0, r.err }

// TestIOErrorsNotMaskedAsWrongPassphrase é uma regressão do item 2.1.
// Antes, erro de disco ou de leitura aparecia como "senha incorreta".
// Agora o erro real deve chegar a quem chamou, e não pode virar ErrDecrypt.
// O teste cobre os dois casos: falha ao gravar e falha ao ler.
func TestIOErrorsNotMaskedAsWrongPassphrase(t *testing.T) {
	fastParams(t, 10, 20)
	enc, err := encryptBytes([]byte("conteudo"), pw(t, testPass))
	if err != nil {
		t.Fatal(err)
	}

	diskFull := errors.New("disco cheio (teste)")
	err = decTest(failWriter{diskFull}, bytes.NewReader(enc), pw(t, testPass))
	if !errors.Is(err, diskFull) || errors.Is(err, ErrDecrypt) {
		t.Fatalf("erro de gravação mascarado: %v", err)
	}

	readErr := errors.New("erro de leitura (teste)")
	err = decTest(io.Discard, failReader{readErr}, pw(t, testPass))
	if !errors.Is(err, readErr) || errors.Is(err, ErrDecrypt) {
		t.Fatalf("erro de leitura mascarado: %v", err)
	}
}

// testCost é o custo do scrypt usado pelos testes. Fica só em arquivo de teste:
// o pacote de produção não tem variável que mude o custo.
var testCost = struct{ enc, maxDec int }{encryptWorkFactor, maxDecryptWorkFactor}

// encTest e decTest chamam as formas com custo, usando testCost.
func encTest(dst io.Writer, src io.Reader, pass *memguard.LockedBuffer, armored bool) error {
	return encryptStreamCost(dst, src, pass, armored, testCost.enc)
}

func decTest(dst io.Writer, src io.Reader, pass *memguard.LockedBuffer) error {
	return decryptStreamCost(dst, src, pass, testCost.maxDec)
}

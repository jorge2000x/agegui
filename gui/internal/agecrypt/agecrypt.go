// Package agecrypt é uma camada fina sobre a biblioteca oficial do age
// (filippo.io/age), voltada para criptografia por senha com foco em segurança.
//
// Garantias e limites:
//   - a senha fica numa região travada (secmem: mmap, mlock, PROT_READ, páginas
//     de guarda) e é destruída ao fim da operação;
//   - a senha é um *secmem.Buffer emprestado: o pacote só lê; quem o criou o destrói;
//   - senhas têm tamanho mínimo/máximo e não podem ser apenas espaços ao criptografar;
//   - operações scrypt são serializadas (uma por vez) para limitar o uso de RAM;
//   - buffers temporários de streaming são zerados ao término da operação;
//   - DecryptBytes só devolve texto claro depois de autenticar o arquivo inteiro.
//
// Limitação conhecida: a biblioteca age copia a senha e aloca estado do scrypt
// no heap do Go; essas cópias não podem ser zeradas por este pacote.
package agecrypt

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"unicode/utf8"
	"unsafe"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/jorge2000x/agegui/gui/internal/secmem"
)

const (
	// MinPassphraseLength é o número mínimo de caracteres (runas) para criptografar.
	MinPassphraseLength = 12

	// MaxPassphraseLength limita o tamanho da senha em bytes.
	MaxPassphraseLength = 4096

	// streamCopyBufSize acompanha o tamanho de chunk STREAM do age (64 KiB).
	streamCopyBufSize = 64 * 1024

	// maxArmorLeadingWhitespace acompanha o limite de espaços iniciais do age/armor.
	maxArmorLeadingWhitespace = 1024
)

var (
	// encryptWorkFactor é log2(N) do scrypt ao criptografar.
	// Memória usada: aproximadamente 1 KiB × 2^N (1 GiB com N=20, 256 MiB com N=18).
	encryptWorkFactor = 18

	// maxDecryptWorkFactor é o maior log2(N) aceito ao descriptografar.
	maxDecryptWorkFactor = 22

	// scryptSem garante uma derivação scrypt por vez no processo.
	scryptSem = make(chan struct{}, 1)
)

var (
	ErrEmptyPassphrase    = errors.New("a senha não pode estar vazia")
	ErrBlankPassphrase    = errors.New("a senha não pode conter apenas espaços")
	ErrPassphraseTooShort = fmt.Errorf("a senha precisa ter pelo menos %d caracteres", MinPassphraseLength)
	ErrPassphraseTooLong  = fmt.Errorf("a senha excede o limite de %d bytes", MaxPassphraseLength)

	// ErrDecrypt cobre todas as falhas de descriptografia: senha incorreta,
	// arquivo adulterado, truncado, em formato inválido ou com trabalho acima do teto.
	ErrDecrypt = errors.New("não foi possível descriptografar: senha incorreta ou arquivo inválido")
)

// passphraseBytes valida a senha emprestada e devolve seus bytes. Não zera nada:
// o buffer pertence ao chamador, que o destrói.
func passphraseBytes(pass *secmem.Buffer, encrypting bool) ([]byte, error) {
	b := pass.Bytes() // aceita nil: Bytes() de um buffer nil devolve nil
	if err := checkPassphrase(b, encrypting); err != nil {
		return nil, err
	}
	return b, nil
}

func checkPassphrase(pass []byte, encrypting bool) error {
	if len(pass) == 0 {
		return ErrEmptyPassphrase
	}
	if len(pass) > MaxPassphraseLength {
		return ErrPassphraseTooLong
	}
	if encrypting {
		if len(bytes.TrimSpace(pass)) == 0 {
			return ErrBlankPassphrase
		}
		if utf8.RuneCount(pass) < MinPassphraseLength {
			return ErrPassphraseTooShort
		}
	}
	return nil
}

// passString devolve a senha como string sem copiar, apontando para a memória
// travada. O chamador deve manter buf vivo até o age copiar o valor.
func passString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// hasArmorHeader verifica o cabeçalho ASCII ignorando espaços iniciais, como o age faz.
func hasArmorHeader(head []byte) bool {
	trimmed := bytes.TrimLeft(head, " \t\r\n")
	return bytes.HasPrefix(trimmed, []byte(armor.Header))
}

// EncryptStream lê src até o fim, criptografa com a senha e escreve em dst.
// Se armored for true, a saída é texto ASCII (armadura do age).
// pass é emprestado: quem o criou o destrói.
func EncryptStream(dst io.Writer, src io.Reader, pass *secmem.Buffer, armored bool) error {
	b, err := passphraseBytes(pass, true)
	if err != nil {
		return err
	}

	scryptSem <- struct{}{}
	defer func() { <-scryptSem }()

	recipient, err := age.NewScryptRecipient(passString(b))
	runtime.KeepAlive(pass)
	if err != nil {
		return fmt.Errorf("configurando destinatário: %w", err)
	}
	recipient.SetWorkFactor(encryptWorkFactor)

	var out io.Writer = dst
	var armorW io.WriteCloser
	if armored {
		armorW = armor.NewWriter(dst)
		out = armorW
	}

	w, err := age.Encrypt(out, recipient)
	if err != nil {
		return fmt.Errorf("iniciando criptografia: %w", err)
	}

	scratch := make([]byte, streamCopyBufSize)
	defer secmem.WipeSlice(scratch)

	if _, err := io.CopyBuffer(w, src, scratch); err != nil {
		return fmt.Errorf("criptografando: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("finalizando criptografia: %w", err)
	}
	if armorW != nil {
		if err := armorW.Close(); err != nil {
			return fmt.Errorf("finalizando armadura: %w", err)
		}
	}
	return nil
}

// DecryptStream descriptografa src (binário ou em armadura) e escreve o texto
// claro em dst. pass é emprestado: quem o criou o destrói.
//
// Atenção: em caso de erro durante a leitura do payload (ex.: arquivo truncado),
// dst pode já ter recebido blocos anteriores. Para arquivos em disco, escreva
// em um arquivo temporário e só renomeie ao final.
func DecryptStream(dst io.Writer, src io.Reader, pass *secmem.Buffer) error {
	b, err := passphraseBytes(pass, false)
	if err != nil {
		return err
	}

	scryptSem <- struct{}{}
	defer func() { <-scryptSem }()

	identity, err := age.NewScryptIdentity(passString(b))
	runtime.KeepAlive(pass)
	if err != nil {
		return fmt.Errorf("configurando identidade: %w", err)
	}
	identity.SetMaxWorkFactor(maxDecryptWorkFactor)

	rt := &trackingReader{r: src}
	wt := &trackingWriter{w: dst}

	br := bufio.NewReaderSize(rt, maxArmorLeadingWhitespace+len(armor.Header)+64)
	head, _ := br.Peek(maxArmorLeadingWhitespace + len(armor.Header))
	var in io.Reader = br
	if hasArmorHeader(head) {
		in = armor.NewReader(br)
	}

	r, err := age.Decrypt(in, identity)
	if err != nil {
		return decryptFailure(rt, wt)
	}

	scratch := make([]byte, streamCopyBufSize)
	defer secmem.WipeSlice(scratch)

	if _, err := io.CopyBuffer(wt, r, scratch); err != nil {
		return decryptFailure(rt, wt)
	}
	return nil
}

// decryptFailure separa falhas de E/S (leitura ou gravação) de falhas do arquivo
// ou da senha, que continuam genéricas (ErrDecrypt).
func decryptFailure(rt *trackingReader, wt *trackingWriter) error {
	if rt.err != nil {
		return fmt.Errorf("lendo o arquivo: %w", rt.err)
	}
	if wt.err != nil {
		return fmt.Errorf("gravando o resultado: %w", wt.err)
	}
	return ErrDecrypt
}

// trackingReader e trackingWriter guardam o primeiro erro real de E/S.
type trackingReader struct {
	r   io.Reader
	err error
}

func (t *trackingReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && err != io.EOF && t.err == nil {
		t.err = err
	}
	return n, err
}

type trackingWriter struct {
	w   io.Writer
	err error
}

func (t *trackingWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil && t.err == nil {
		t.err = err
	}
	return n, err
}

// EncryptBytes criptografa plain com a senha e devolve o resultado em armadura
// ASCII. pass é emprestado: quem o criou o destrói.
func EncryptBytes(plain []byte, pass *secmem.Buffer) ([]byte, error) {
	var out bytes.Buffer
	if err := EncryptStream(&out, bytes.NewReader(plain), pass, true); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// lazyPreallocBuffer pré-aloca a capacidade na primeira escrita, evitando
// realocações (que deixariam cópias do texto claro no heap).
type lazyPreallocBuffer struct {
	buf     bytes.Buffer
	hint    int
	started bool
}

func (l *lazyPreallocBuffer) Write(p []byte) (int, error) {
	if !l.started {
		l.started = true
		if l.hint > len(p) {
			l.buf.Grow(l.hint)
		}
	}
	return l.buf.Write(p)
}

// DecryptBytes descriptografa ciphertext (binário ou em armadura).
// Só devolve o texto claro se o arquivo inteiro foi autenticado; em qualquer
// erro, nenhum texto claro é retornado e o buffer interno é zerado até cap.
// O chamador deve zerar o slice retornado (secmem.WipeSlice) quando terminar.
// pass é emprestado: quem o criou o destrói.
func DecryptBytes(ciphertext []byte, pass *secmem.Buffer) ([]byte, error) {
	out := &lazyPreallocBuffer{hint: len(ciphertext)}
	if err := DecryptStream(out, bytes.NewReader(ciphertext), pass); err != nil {
		secmem.WipeSlice(out.buf.Bytes())
		return nil, err
	}
	return out.buf.Bytes(), nil
}

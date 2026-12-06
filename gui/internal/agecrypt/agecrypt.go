// Package agecrypt é uma camada fina sobre a biblioteca oficial do age
// (filippo.io/age), voltada para criptografia por senha com foco em segurança:
//
//   - a senha fica numa região de memória travada (secmem: fora do heap do Go,
//     sem swap, com páginas de guarda) e é destruída ao fim da operação;
//   - a senha passada é ZERADA pelo pacote, mesmo em caso de erro: o chamador
//     não deve reutilizar o slice;
//   - senhas com tamanho mínimo ao criptografar;
//   - scrypt com fator de trabalho alto ao criptografar e teto ao descriptografar;
//   - erros genéricos na descriptografia, sem distinguir senha errada de
//     arquivo adulterado ou corrompido, e sem incluir a senha nas mensagens;
//   - DecryptBytes só devolve texto claro depois de autenticar o arquivo inteiro.
//
// Limitação conhecida: a biblioteca age copia a senha para um slice próprio
// dentro de NewScryptRecipient/NewScryptIdentity. Essa cópia fica no heap do
// Go e não pode ser zerada daqui. O pacote só controla as cópias que cria.
package agecrypt

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
	"unsafe"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/jorge2000x/agegui/gui/internal/secmem"
)

// MinPassphraseLength é o número mínimo de caracteres (runas) para criptografar.
const MinPassphraseLength = 12

var (
	// encryptWorkFactor é log2(N) do scrypt ao criptografar.
	// Memória usada: aproximadamente 1 KiB × 2^N, ou seja 1 GiB com N = 20.
	encryptWorkFactor = 20

	// maxDecryptWorkFactor é o maior log2(N) aceito ao descriptografar.
	// Arquivos que peçam mais trabalho são rejeitados antes de qualquer derivação.
	maxDecryptWorkFactor = 20
)

var (
	// ErrEmptyPassphrase indica que a senha está vazia.
	ErrEmptyPassphrase = errors.New("a senha não pode estar vazia")

	// ErrPassphraseTooShort indica que a senha é menor que MinPassphraseLength.
	ErrPassphraseTooShort = fmt.Errorf("a senha precisa ter pelo menos %d caracteres", MinPassphraseLength)

	// ErrDecrypt cobre todas as falhas de descriptografia: senha incorreta,
	// arquivo adulterado, truncado, em formato inválido ou com trabalho acima do teto.
	ErrDecrypt = errors.New("não foi possível descriptografar: senha incorreta ou arquivo inválido")
)

const armorHeader = "-----BEGIN AGE ENCRYPTED FILE-----"

// takePassphrase valida a senha, copia para memória travada e ZERA a origem.
// A origem é zerada também em caso de erro.
func takePassphrase(pass []byte, encrypting bool) (*secmem.Buffer, error) {
	if err := checkPassphrase(pass, encrypting); err != nil {
		clear(pass)
		return nil, err
	}
	buf, err := secmem.FromBytes(pass) // zera pass
	if err != nil {
		return nil, fmt.Errorf("protegendo a senha: %w", err)
	}
	return buf, nil
}

func checkPassphrase(pass []byte, encrypting bool) error {
	if len(pass) == 0 {
		return ErrEmptyPassphrase
	}
	if encrypting && utf8.RuneCount(pass) < MinPassphraseLength {
		return ErrPassphraseTooShort
	}
	return nil
}

// passString devolve a senha como string SEM copiar: aponta para a memória
// travada. É seguro porque age copia a senha (`[]byte(password)`) dentro de
// NewScryptRecipient/NewScryptIdentity, então a string não sobrevive à chamada.
func passString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// EncryptStream lê src até o fim, criptografa com a senha e escreve em dst.
// Se armored for true, a saída é texto ASCII (armadura do age).
// pass é zerado pelo pacote.
func EncryptStream(dst io.Writer, src io.Reader, pass []byte, armored bool) error {
	buf, err := takePassphrase(pass, true)
	if err != nil {
		return err
	}
	defer buf.Destroy()

	recipient, err := age.NewScryptRecipient(passString(buf.Bytes()))
	if err != nil {
		return ErrEmptyPassphrase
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
	if _, err := io.Copy(w, src); err != nil {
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
// claro em dst. pass é zerado pelo pacote.
//
// Atenção: em caso de erro, dst pode já ter recebido parte do texto claro,
// que NÃO foi autenticada até o fim. O chamador deve descartar a saída quando
// houver erro. Para bytes em memória, use DecryptBytes, que nunca faz isso.
func DecryptStream(dst io.Writer, src io.Reader, pass []byte) error {
	buf, err := takePassphrase(pass, false)
	if err != nil {
		return err
	}
	defer buf.Destroy()

	identity, err := age.NewScryptIdentity(passString(buf.Bytes()))
	if err != nil {
		return ErrEmptyPassphrase
	}
	identity.SetMaxWorkFactor(maxDecryptWorkFactor)

	// Detecta armadura pelo cabeçalho sem consumir a entrada.
	br := bufio.NewReader(src)
	head, _ := br.Peek(len(armorHeader))
	var in io.Reader = br
	if bytes.HasPrefix(head, []byte(armorHeader)) {
		in = armor.NewReader(br)
	}

	r, err := age.Decrypt(in, identity)
	if err != nil {
		return ErrDecrypt
	}
	if _, err := io.Copy(dst, r); err != nil {
		return ErrDecrypt
	}
	return nil
}

// EncryptBytes criptografa plain com a senha e devolve o resultado em armadura
// ASCII. pass é zerado pelo pacote.
func EncryptBytes(plain, pass []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := EncryptStream(&out, bytes.NewReader(plain), pass, true); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// DecryptBytes descriptografa ciphertext (binário ou em armadura).
// Só devolve o texto claro se o arquivo inteiro foi autenticado; em qualquer
// erro, nenhum texto claro é retornado e o buffer interno é zerado.
// pass é zerado pelo pacote.
func DecryptBytes(ciphertext, pass []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := DecryptStream(&out, bytes.NewReader(ciphertext), pass); err != nil {
		clear(out.Bytes())
		return nil, err
	}
	return out.Bytes(), nil
}

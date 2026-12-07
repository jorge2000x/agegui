// Package agecrypt criptografa e descriptografa arquivos com senha, usando a
// biblioteca oficial do age (filippo.io/age).
//
// Por que a biblioteca oficial: copiar o código do age daria código para manter
// por conta própria. Com a biblioteca, correções entram com uma troca de versão.
//
// Por que o modo scrypt do age: o formato precisa ser compatível com o CLI do age.
// Um KDF próprio (como argon2) exigiria um formato novo, e criptografia feita à
// mão é arriscada.
//
// A senha fica em memória protegida (memguard). Quem cria o buffer da senha é
// quem o destrói; este pacote só lê. Alternativa rejeitada: receber []byte e
// zerar. Isso causou um crash (SIGSEGV) quando o buffer era somente leitura.
//
// Os atalhos para dados já em memória (EncryptBytes e DecryptBytes) não existem
// aqui. Em produção, só o caminho por fluxo (EncryptStream e DecryptStream) é
// usado. Os testes têm os seus próprios atalhos.
//
// Limite: o age copia a senha no heap do Go, e essa cópia não pode ser apagada.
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

	"github.com/awnumar/memguard"
)

const (
	// MinPassphraseLength é o número mínimo de caracteres (runas) para criptografar.
	// A força do age depende da senha. Alternativa não feita: medidor de entropia.
	// Por isso a regra é só de tamanho. Vale apenas ao criptografar.
	MinPassphraseLength = 12

	// MaxPassphraseLength limita o tamanho da senha em bytes (não em caracteres).
	// Evita entradas enormes. Vale só ao criptografar: ao descriptografar, uma
	// senha longa cai em ErrDecrypt, como uma senha errada qualquer.
	MaxPassphraseLength = 4096

	// streamCopyBufSize é o tamanho do buffer de cópia em streaming.
	// Acompanha o tamanho de chunk STREAM do age (64 KiB). Assim o arquivo não
	// precisa caber inteiro na RAM. O buffer é zerado ao fim (ver EncryptStream).
	streamCopyBufSize = 64 * 1024

	// maxArmorLeadingWhitespace é quantos bytes iniciais são olhados para achar o
	// cabeçalho da armadura, além do próprio cabeçalho. Acompanha o limite de
	// espaços iniciais do age/armor.
	maxArmorLeadingWhitespace = 1024
)

var (
	// encryptWorkFactor é log2(N) do scrypt ao criptografar.
	// Memória usada: aproximadamente 1 KiB × 2^N (1 GiB com N=20, 256 MiB com N=18).
	// 18 é o padrão do CLI do age.
	// Trade-off: N maior dá mais força contra força bruta, mas usa mais RAM e mais
	// tempo. N menor faz o contrário.
	encryptWorkFactor = 18

	// maxDecryptWorkFactor é o maior log2(N) aceito ao descriptografar.
	// O N fica gravado no próprio arquivo. Sem teto, um arquivo malicioso poderia
	// escolher um custo enorme e forçar uso grande de memória. Com o valor 22, o
	// teto é cerca de 4 GiB de RAM. Trade-off: teto alto aceita mais arquivos;
	// teto baixo protege mais, mas recusa arquivos criados com custo maior.
	maxDecryptWorkFactor = 22

	// scryptSem garante uma derivação scrypt por vez no processo.
	// scrypt usa muita RAM; duas ao mesmo tempo dobrariam o pico. O custo é que
	// operações com senha ficam em fila.
	scryptSem = make(chan struct{}, 1)
)

var (
	ErrEmptyPassphrase    = errors.New("a senha não pode estar vazia")
	ErrBlankPassphrase    = errors.New("a senha não pode conter apenas espaços")
	ErrPassphraseTooShort = fmt.Errorf("a senha precisa ter pelo menos %d caracteres", MinPassphraseLength)
	ErrPassphraseTooLong  = fmt.Errorf("a senha excede o limite de %d bytes", MaxPassphraseLength)

	// ErrDecrypt cobre todas as falhas de descriptografia: senha incorreta,
	// arquivo adulterado, truncado, em formato inválido ou com trabalho acima do teto.
	// É genérico de propósito: não revela se a senha estava errada nem se o arquivo
	// foi alterado. Uma mensagem diferente para cada caso ajudaria um atacante, que
	// usaria o erro como oráculo. Erros de E/S são outro caso (ver decryptFailure).
	ErrDecrypt = errors.New("não foi possível descriptografar: senha incorreta ou arquivo inválido")
)

// passphraseBytes valida a senha emprestada e devolve seus bytes. Não zera nada:
// o buffer pertence ao chamador, que o destrói. As regras extras (mínimo, só
// espaços, limite máximo) valem só ao criptografar. Buffer nil conta como senha vazia.
func passphraseBytes(pass *memguard.LockedBuffer, encrypting bool) ([]byte, error) {
	if pass == nil {
		return nil, ErrEmptyPassphrase
	}
	b := pass.Bytes() // buffer destruído dá slice vazio, que cai em ErrEmptyPassphrase
	if err := checkPassphrase(b, encrypting); err != nil {
		return nil, err
	}
	return b, nil
}

// checkPassphrase aplica as regras da senha.
//
// Ao descriptografar, só checa vazio. As regras de criação (mínimo, espaços, teto
// de tamanho) servem para criar arquivos novos, não para abrir os existentes.
// Uma senha que não passaria na criação recebe o mesmo ErrDecrypt de uma senha
// errada, sem revelar o motivo.
func checkPassphrase(pass []byte, encrypting bool) error {
	if len(pass) == 0 {
		return ErrEmptyPassphrase
	}
	if encrypting {
		if len(pass) > MaxPassphraseLength {
			return ErrPassphraseTooLong
		}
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
// travada. Por que não copiar: uma cópia comum não poderia ser zerada depois.
// Risco: a string aponta para memória protegida, então só vale enquanto o buffer
// de origem existir. O age copia a senha dentro da chamada. Os chamadores usam
// runtime.KeepAlive(pass) logo depois, para o buffer não ser coletado antes.
func passString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

// hasArmorHeader diz se o início do arquivo é a armadura ASCII do age.
// Ignora espaços e quebras de linha iniciais, como o age faz. Só olha o trecho
// recebido em head; não lê o resto do arquivo.
func hasArmorHeader(head []byte) bool {
	trimmed := bytes.TrimLeft(head, " \t\r\n")
	return bytes.HasPrefix(trimmed, []byte(armor.Header))
}

// EncryptStream lê src até o fim, criptografa com a senha e escreve em dst.
// Se armored for true, a saída é texto ASCII (armadura do age).
// pass é emprestado: quem o criou o destrói.
//
// Usa streaming: a entrada não é lida inteira para a RAM. A senha é validada
// antes de tudo, então senha inválida não grava nada em dst. Um erro no meio
// da operação pode deixar bytes parciais em dst. Quem grava em arquivo deve
// usar temporário (ver service).
//
// scryptSem limita a uma derivação por vez. O custo vem de encryptWorkFactor.
func EncryptStream(dst io.Writer, src io.Reader, pass *memguard.LockedBuffer, armored bool) error {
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
	return encryptWith(dst, src, []age.Recipient{recipient}, armored)
}

// encryptWith é o núcleo da criptografia: serve à senha e às chaves públicas.
// Os destinatários são públicos, então não há buffer a proteger aqui.
func encryptWith(dst io.Writer, src io.Reader, rs []age.Recipient, armored bool) error {
	var out io.Writer = dst
	var armorW io.WriteCloser
	if armored {
		armorW = armor.NewWriter(dst)
		out = armorW
	}

	w, err := age.Encrypt(out, rs...)
	if err != nil {
		return fmt.Errorf("iniciando criptografia: %w", err)
	}

	scratch := make([]byte, streamCopyBufSize)
	defer memguard.WipeBytes(scratch)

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
// A armadura é detectada sozinha, pelo início do arquivo.
//
// O age autentica por blocos de 64 KiB. Um bloco já verificado pode sair antes
// de o arquivo inteiro ser lido. Por isso, em caso de erro (ex.: arquivo
// truncado no meio), dst pode já ter recebido dados parciais. Para arquivos em
// disco, escreva em um temporário e só renomeie ao final.
//
// O teto de custo é maxDecryptWorkFactor. Erros de E/S e erros de senha ou
// arquivo são separados por decryptFailure.
func DecryptStream(dst io.Writer, src io.Reader, pass *memguard.LockedBuffer) error {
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
	return decryptWith(dst, src, []age.Identity{identity}, false)
}

// DecryptWithIdentities descriptografa src com chaves privadas (AGE-SECRET-KEY-1
// ou AGE-SECRET-KEY-PQ-1). Diferente da senha, aqui o erro "nenhuma chave casa"
// é específico: não revela segredo, porque a chave é do próprio usuário.
func DecryptWithIdentities(dst io.Writer, src io.Reader, ids []age.Identity) error {
	if len(ids) == 0 {
		return ErrNoIdentities
	}
	return decryptWith(dst, src, ids, true)
}

// decryptWith é o núcleo da descriptografia. Com identityMode false (senha),
// toda falha de autenticação vira ErrDecrypt, sem distinguir a causa, porque
// "nenhuma identidade casou" com scrypt significa senha errada.
func decryptWith(dst io.Writer, src io.Reader, ids []age.Identity, identityMode bool) error {
	rt := &trackingReader{r: src}
	wt := &trackingWriter{w: dst}

	br := bufio.NewReaderSize(rt, maxArmorLeadingWhitespace+len(armor.Header)+64)
	// Espia o começo sem consumir: serve para decidir se é armadura.
	head, _ := br.Peek(maxArmorLeadingWhitespace + len(armor.Header))
	var in io.Reader = br
	if hasArmorHeader(head) {
		in = armor.NewReader(br)
	}

	r, err := age.Decrypt(in, ids...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if identityMode && errors.As(err, &nm) && rt.err == nil {
			return ErrNoMatchingKey
		}
		return decryptFailure(rt, wt)
	}

	scratch := make([]byte, streamCopyBufSize)
	defer memguard.WipeBytes(scratch)

	if _, err := io.CopyBuffer(wt, r, scratch); err != nil {
		return decryptFailure(rt, wt)
	}
	return nil
}

// decryptFailure escolhe o erro devolvido após uma falha de descriptografia.
// Se a leitura ou a gravação falhou, devolve a causa real: erro de disco não é
// segredo. Senão, devolve ErrDecrypt, que é genérico de propósito.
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
// Servem para decryptFailure distinguir erro de disco de erro de senha ou arquivo.
// io.EOF não conta como erro, pois é o fim normal da leitura.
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

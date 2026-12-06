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
// A senha fica em memória protegida (secmem). Quem cria o buffer da senha é quem
// o destrói; este pacote só lê. Alternativa rejeitada: receber []byte e zerar.
// Isso causou um crash (SIGSEGV) quando o buffer era somente leitura.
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

	"github.com/jorge2000x/agegui/gui/internal/secmem"
)

const (
	// MinPassphraseLength é o número mínimo de caracteres (runas) para criptografar.
	// A força do age depende da senha. Alternativa não feita: medidor de entropia.
	// Por isso a regra é só de tamanho. Vale apenas ao criptografar.
	MinPassphraseLength = 12

	// MaxPassphraseLength limita o tamanho da senha em bytes (não em caracteres).
	// Evita entradas enormes. Vale ao criptografar e ao descriptografar.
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

// SetWorkFactorsForTesting troca os fatores de custo do scrypt e devolve a função
// que restaura os valores anteriores. Use somente em testes: em produção, mantenha
// os padrões.
//
// Por que existe: os testes ficam no pacote tests/, que é outro pacote e não
// enxerga variáveis internas. Alternativa: manter os testes dentro do pacote.
// Foi rejeitada, porque o pedido foi uma pasta exclusiva para testes.
//
// Risco: a função é exportada, então código de produção também pode chamá-la.
// Ela mexe em variáveis globais sem trava. Não chame enquanto houver criptografia
// rodando.
func SetWorkFactorsForTesting(enc, maxDec int) (restore func()) {
	oldEnc, oldMax := encryptWorkFactor, maxDecryptWorkFactor
	encryptWorkFactor, maxDecryptWorkFactor = enc, maxDec
	return func() { encryptWorkFactor, maxDecryptWorkFactor = oldEnc, oldMax }
}

// passphraseBytes valida a senha emprestada e devolve seus bytes. Não zera nada:
// o buffer pertence ao chamador, que o destrói. As regras extras (mínimo, só
// espaços) valem só ao criptografar.
func passphraseBytes(pass *secmem.Buffer, encrypting bool) ([]byte, error) {
	b := pass.Bytes() // aceita nil: Bytes() de um buffer nil devolve nil
	if err := checkPassphrase(b, encrypting); err != nil {
		return nil, err
	}
	return b, nil
}

// checkPassphrase aplica as regras da senha.
// Ao descriptografar, só checa vazio e tamanho máximo. A regra de mínimo serve
// para criar arquivos novos, não para abrir os existentes.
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
// A armadura é detectada sozinha, pelo início do arquivo.
//
// O age autentica por blocos de 64 KiB. Um bloco já verificado pode sair antes
// de o arquivo inteiro ser lido. Por isso, em caso de erro (ex.: arquivo
// truncado no meio), dst pode já ter recebido dados parciais. Para arquivos em
// disco, escreva em um temporário e só renomeie ao final.
//
// O teto de custo é maxDecryptWorkFactor. Erros de E/S e erros de senha ou
// arquivo são separados por decryptFailure.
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
	// Espia o começo sem consumir: serve para decidir se é armadura.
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

// EncryptBytes criptografa plain com a senha e devolve o resultado em armadura
// ASCII. pass é emprestado: quem o criou o destrói.
//
// Atalho para dados que já estão em memória. A saída inteira fica na RAM. Para
// arquivos grandes, use EncryptStream.
func EncryptBytes(plain []byte, pass *secmem.Buffer) ([]byte, error) {
	var out bytes.Buffer
	if err := EncryptStream(&out, bytes.NewReader(plain), pass, true); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// lazyPreallocBuffer é um bytes.Buffer que reserva espaço na primeira escrita.
// Por que: sem reserva, cada crescimento copia o texto claro para outro lugar do
// heap, e essas cópias não podem ser apagadas. hint é o tamanho esperado. O texto
// claro é menor que o cifrado, então hint = tamanho do cifrado basta.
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
//
// Usa lazyPreallocBuffer para evitar cópias do texto claro. Atalho para dados
// em memória: para arquivos grandes, use DecryptStream.
func DecryptBytes(ciphertext []byte, pass *secmem.Buffer) ([]byte, error) {
	out := &lazyPreallocBuffer{hint: len(ciphertext)}
	if err := DecryptStream(out, bytes.NewReader(ciphertext), pass); err != nil {
		secmem.WipeSlice(out.buf.Bytes())
		return nil, err
	}
	return out.buf.Bytes(), nil
}

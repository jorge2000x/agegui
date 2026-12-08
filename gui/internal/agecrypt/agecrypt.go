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

const (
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
)

var (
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
// o buffer pertence ao chamador, que o destrói. Buffer nil ou destruído conta
// como senha vazia.
//
// As regras de criação (mínimo, só espaços, teto de tamanho) valem só com
// encrypting true. Ao descriptografar, só checa vazio: uma senha que não passaria
// na criação recebe o mesmo ErrDecrypt de uma senha errada, sem revelar o motivo.
func passphraseBytes(pass *memguard.LockedBuffer, encrypting bool) ([]byte, error) {
	if pass == nil {
		return nil, ErrEmptyPassphrase
	}
	b := pass.Bytes()
	if len(b) == 0 {
		return nil, ErrEmptyPassphrase
	}
	if encrypting {
		if len(b) > MaxPassphraseLength {
			return nil, ErrPassphraseTooLong
		}
		if len(bytes.TrimSpace(b)) == 0 {
			return nil, ErrBlankPassphrase
		}
		if utf8.RuneCount(b) < MinPassphraseLength {
			return nil, ErrPassphraseTooShort
		}
	}
	return b, nil
}

// passString devolve a senha como string sem copiar, apontando para a memória
// travada (unsafe.String). Por que manter unsafe: uma conversão comum
// (string(b)) criaria uma cópia não travada no heap, que nunca seria zerada.
// Esta versão só cria o cabeçalho da string, sem cópia.
//
// Limite importante: o age copia a senha internamente
// (ScryptRecipient.password = []byte(senha)) e essa cópia NÃO é zerada pela
// biblioteca. Não há como evitar isso sem fork do age. Por isso o app protege o
// que controla (buffer travado, zerado ao fim) e documenta o resto em
// SECURITY.md. A string só vale enquanto o buffer de origem existe; os chamadores
// usam runtime.KeepAlive(pass) logo depois, para o buffer não ser coletado antes.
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

// ageInput devolve src pronto para o age: o próprio fluxo, ou a armadura
// decodificada quando o arquivo começa com o cabeçalho ASCII.
//
// Por que um helper: a regra "o que é armadura?" existia em dois lugares
// (decryptWith e InspectHeader). Agora vive num lugar só. Quando o age mudar o
// formato, há um ponto de atualização.
func ageInput(src io.Reader) io.Reader {
	br := bufio.NewReaderSize(src, maxArmorLeadingWhitespace+len(armor.Header)+64)
	// Espia sem consumir: decide o formato sem perder bytes.
	head, _ := br.Peek(maxArmorLeadingWhitespace + len(armor.Header))
	if hasArmorHeader(head) {
		return armor.NewReader(br)
	}
	return br
}

// readerOnly embrulha um io.Reader e esconde qualquer outro método dele (como
// WriteTo). Serve para forçar io.CopyBuffer a usar o buffer informado, e não
// delegar a cópia ao próprio src. Ver encryptWith.
type readerOnly struct{ io.Reader }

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
	return encryptStreamCost(dst, src, pass, armored, encryptWorkFactor)
}

// encryptStreamCost é EncryptStream com o custo do scrypt passado por parâmetro.
// Só os testes chamam esta forma, com custo baixo para ficarem rápidos. A produção
// usa EncryptStream, que passa a constante encryptWorkFactor: não há como um
// caminho de código mudar o custo em tempo de execução.
func encryptStreamCost(dst io.Writer, src io.Reader, pass *memguard.LockedBuffer, armored bool, enc int) error {
	return withScrypt(pass, true, func(password string) error {
		recipient, err := age.NewScryptRecipient(password)
		if err != nil {
			return fmt.Errorf("configurando destinatário: %w", err)
		}
		recipient.SetWorkFactor(enc)
		return encryptWith(dst, src, []age.Recipient{recipient}, armored)
	})
}

// withScrypt é o único lugar que toca a senha antes do age. Faz três coisas, na
// mesma ordem para criptografia e descriptografia:
//  1. valida a senha (regras de criação só ao criptografar);
//  2. pega o semáforo do scrypt, para uma derivação por vez;
//  3. entrega a senha como string a use, e mantém pass vivo até use terminar.
//
// Por que um helper: a sequência estava copiada em EncryptStream e DecryptStream.
// Uma mudança de ordem em uma das cópias passaria despercebida. Agora a
// auditoria da proteção (semáforo e KeepAlive) é feita uma vez.
//
// Por que KeepAlive no defer: o buffer precisa estar vivo enquanto a string
// aponta para ele. Com KeepAlive logo após NewScryptRecipient, a string usada
// depois (no SetWorkFactor ou na cifra) ficaria sem o buffer garantido.
//
// Alternativa rejeitada: passar o buffer para cada função sem helper. Mais
// código repetido e mais lugares para esquecer o semáforo.
func withScrypt(pass *memguard.LockedBuffer, encrypting bool, use func(password string) error) error {
	b, err := passphraseBytes(pass, encrypting)
	if err != nil {
		return err
	}

	scryptSem <- struct{}{}
	defer func() { <-scryptSem }()
	defer runtime.KeepAlive(pass)

	return use(passString(b))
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

	// readerOnly esconde o WriteTo de src. Sem isso, com src sendo *os.File (Go 1.22+
	// implementa WriteTo), io.CopyBuffer delega ao próprio arquivo e ignora scratch:
	// o texto claro passa por um buffer do runtime que não zeramos. Ver readerOnly.
	if _, err := io.CopyBuffer(w, readerOnly{src}, scratch); err != nil {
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
	return decryptStreamCost(dst, src, pass, maxDecryptWorkFactor)
}

// decryptStreamCost é DecryptStream com o teto de custo passado por parâmetro.
// Mesma regra de EncryptStream: a produção usa a constante maxDecryptWorkFactor.
func decryptStreamCost(dst io.Writer, src io.Reader, pass *memguard.LockedBuffer, maxDec int) error {
	return withScrypt(pass, false, func(password string) error {
		identity, err := age.NewScryptIdentity(password)
		if err != nil {
			return fmt.Errorf("configurando identidade: %w", err)
		}
		identity.SetMaxWorkFactor(maxDec)

		// Com senha, "nenhuma identidade casou" significa senha errada. Por isso a
		// troca é ErrDecrypt, a mesma mensagem genérica de qualquer outra falha.
		if err := decryptCore(dst, src, []age.Identity{identity}); err != nil {
			if errors.Is(err, errNoMatch) {
				return ErrDecrypt
			}
			return err
		}
		return nil
	})
}

// DecryptWithIdentities descriptografa src com chaves privadas (AGE-SECRET-KEY-1
// ou AGE-SECRET-KEY-PQ-1). Aqui "nenhuma chave casa" é uma mensagem própria: não
// revela segredo, porque a chave é do próprio usuário.
func DecryptWithIdentities(dst io.Writer, src io.Reader, ids []age.Identity) error {
	if len(ids) == 0 {
		return ErrNoIdentities
	}
	if err := decryptCore(dst, src, ids); err != nil {
		if errors.Is(err, errNoMatch) {
			return ErrNoMatchingKey
		}
		return err
	}
	return nil
}

// errNoMatch sinaliza, só internamente, que nenhuma identidade abriu o arquivo.
// Cada chamador traduz para o erro público dele (ErrDecrypt com senha,
// ErrNoMatchingKey com chaves). Um sentinela em vez de um bool evita inverter o
// significado por engano.
var errNoMatch = errors.New("nenhuma identidade abriu o arquivo")

// decryptCore é o núcleo da descriptografia, compartilhado por senha e chaves.
//
// Como funciona: o age autentica e descriptografa em blocos, e o texto claro
// passa por scratch (zerado no fim) até dst. Erros de E/S e de autenticação são
// separados por decryptFailure: erro de disco nunca vira "senha incorreta".
func decryptCore(dst io.Writer, src io.Reader, ids []age.Identity) error {
	rt := &trackingReader{r: src}
	wt := &trackingWriter{w: dst}

	r, err := age.Decrypt(ageInput(rt), ids...)
	if err != nil {
		var nm *age.NoIdentityMatchError
		if errors.As(err, &nm) && rt.err == nil {
			return errNoMatch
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

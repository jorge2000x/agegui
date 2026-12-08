package service

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/awnumar/memguard"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
)

// critRecipient cria um par X25519. Usa destinatário de chave e não senha de
// propósito: a senha passa por scrypt com custo de produção (N=2^18), caro demais
// para repetir em cada teste.
func critRecipient(t *testing.T) (age.Recipient, age.Identity) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient(), id
}

// critWrite grava data em path com permissão 0600.
func critWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// critRequireOnly confere que dir tem exatamente os nomes dados. Usado para
// garantir que não sobrou temporário nem arquivo parcial na pasta.
func critRequireOnly(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		t.Fatalf("pasta com %d entradas, want %d: %v", len(entries), len(want), want)
	}
	set := make(map[string]bool, len(want))
	for _, w := range want {
		set[w] = true
	}
	for _, e := range entries {
		if !set[e.Name()] {
			t.Fatalf("entrada inesperada na pasta: %q (esperados %v)", e.Name(), want)
		}
	}
}

// critActiveCount conta os temporários que ainda estão registrados como ativos.
// Depois de qualquer operação, inclusive com falha, deve ser zero.
func critActiveCount() int {
	activeMu.Lock()
	defer activeMu.Unlock()
	return len(activeTemps)
}

// TestCritRecipientsRoundTripArmored confere a ida e volta por destinatário com
// armadura: a saída começa com o cabeçalho ASCII, e a chave privada devolve o
// texto original. Falharia se Options.Armored fosse ignorado ou se a chave não
// abrisse o arquivo gravado pelo service.
func TestCritRecipientsRoundTripArmored(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, []byte("mensagem"))
	r, id := critRecipient(t)

	enc := filepath.Join(dir, "p.age")
	if err := EncryptFileTo(src, enc, []age.Recipient{r}, Options{Armored: true}); err != nil {
		t.Fatalf("EncryptFileTo: %v", err)
	}
	raw, err := os.ReadFile(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
		t.Fatal("Options.Armored=true, mas a saída não está em armadura")
	}

	out := filepath.Join(dir, "saida.txt")
	if err := DecryptFileWith(enc, out, []age.Identity{id}, Options{}); err != nil {
		t.Fatalf("DecryptFileWith: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "mensagem" {
		t.Fatalf("texto claro diferente: %q", got)
	}
}

// TestCritFailedTransformLeavesNothing confere que uma falha no meio da gravação
// (fn escreve e depois devolve erro) não cria o destino, não deixa temporário na
// pasta e tira o temporário do registro de ativos. Falharia se o Cleanup fosse
// removido de transform, ou se o destino fosse escrito direto.
func TestCritFailedTransformLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, []byte("abc"))
	dst := filepath.Join(dir, "saida.age")

	boom := errors.New("falha no meio da cifragem (teste)")
	err := transform(src, dst, Options{}, func(out io.Writer, _ io.Reader) error {
		_, _ = out.Write([]byte("parcial"))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want a causa original", err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destino existe após falha: %v", err)
	}
	critRequireOnly(t, dir, "p.txt")
	if n := critActiveCount(); n != 0 {
		t.Fatalf("%d temporário(s) ainda registrado(s) como ativo(s)", n)
	}
}

// TestCritFailedWriteNewLeavesNothing é o mesmo caso para WriteNew, usado pelo
// keys.WriteFile. Falharia se WriteNew deixasse dst parcial ou temporário.
func TestCritFailedWriteNewLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "chave.txt")

	boom := errors.New("falha ao gerar o conteúdo (teste)")
	err := WriteNew(dst, func(out io.Writer) error {
		_, _ = out.Write([]byte("parcial"))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want a causa original", err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destino existe após falha: %v", err)
	}
	critRequireOnly(t, dir)
	if n := critActiveCount(); n != 0 {
		t.Fatalf("%d temporário(s) ainda registrado(s) como ativo(s)", n)
	}
}

// TestCritFailedDecryptKeepsExistingDestination confere que, com Overwrite, um
// arquivo truncado não substitui o destino antigo: o conteúdo anterior continua
// igual e não sobra temporário. Falharia se a descriptografia gravasse o texto
// claro parcial direto no destino, em vez de no temporário.
func TestCritFailedDecryptKeepsExistingDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, bytes.Repeat([]byte("h"), 200000))
	r, id := critRecipient(t)

	enc := filepath.Join(dir, "p.age")
	if err := EncryptFileTo(src, enc, []age.Recipient{r}, Options{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(enc)
	if err != nil {
		t.Fatal(err)
	}
	// Corta ao meio. O age já autenticou e liberou os primeiros blocos, então o
	// texto claro parcial existe dentro de transform, mas não deve chegar ao destino.
	critWrite(t, enc, raw[:len(raw)/2])

	dst := filepath.Join(dir, "saida.txt")
	critWrite(t, dst, []byte("antigo"))

	err = DecryptFileWith(enc, dst, []age.Identity{id}, Options{Overwrite: true})
	if !errors.Is(err, agecrypt.ErrDecrypt) {
		t.Fatalf("arquivo truncado: got %v, want agecrypt.ErrDecrypt", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "antigo" {
		t.Fatalf("destino antigo alterado por uma falha: %d bytes", len(got))
	}
	critRequireOnly(t, dir, "p.txt", "p.age", "saida.txt")
	if n := critActiveCount(); n != 0 {
		t.Fatalf("%d temporário(s) ainda registrado(s) como ativo(s)", n)
	}
}

// TestCritExistingDestinationRefusedWithoutTemp confere que, sem Overwrite, um
// destino existente gera ErrExists, mantém o conteúdo antigo e não deixa
// temporário. Falharia se a recusa fosse trocada por uma gravação por cima do
// destino (ex.: rename simples), ou se o temporário criado antes da recusa
// ficasse na pasta.
func TestCritExistingDestinationRefusedWithoutTemp(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, []byte("texto"))
	r, _ := critRecipient(t)

	dst := filepath.Join(dir, "saida.age")
	critWrite(t, dst, []byte("original"))

	err := EncryptFileTo(src, dst, []age.Recipient{r}, Options{})
	if !errors.Is(err, ErrExists) {
		t.Fatalf("got %v, want ErrExists", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Fatal("destino existente alterado sem Overwrite")
	}
	critRequireOnly(t, dir, "p.txt", "saida.age")
}

// TestCritOverwriteReplacesDestination confere que, com Overwrite, o destino
// antigo é substituído pelo novo resultado, que pode ser aberto de volta com a
// chave. Falharia se Options.Overwrite fosse ignorado (o caso 'destino existe'
// acima viraria ErrExists sempre).
func TestCritOverwriteReplacesDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, []byte("novo conteudo"))
	r, id := critRecipient(t)

	dst := filepath.Join(dir, "saida.age")
	critWrite(t, dst, []byte("antigo"))

	if err := EncryptFileTo(src, dst, []age.Recipient{r}, Options{Overwrite: true}); err != nil {
		t.Fatalf("Overwrite=true: %v", err)
	}
	back := filepath.Join(dir, "volta.txt")
	if err := DecryptFileWith(dst, back, []age.Identity{id}, Options{}); err != nil {
		t.Fatalf("destino substituído não abre: %v", err)
	}
	got, err := os.ReadFile(back)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "novo conteudo" {
		t.Fatalf("conteúdo após Overwrite: %q", got)
	}
	critRequireOnly(t, dir, "p.txt", "saida.age", "volta.txt")
}

// TestCritSameFileRefusedAndSourceIntact confere que origem igual ao destino
// (pelo mesmo caminho e por link simbólico) gera ErrSameFile mesmo com Overwrite,
// e que a origem continua com o conteúdo original. Falharia se a checagem
// os.SameFile fosse removida: a origem seria trocada pelo texto cifrado.
func TestCritSameFileRefusedAndSourceIntact(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, []byte("fonte-intacta"))
	r, _ := critRecipient(t)

	err := EncryptFileTo(src, src, []age.Recipient{r}, Options{Overwrite: true})
	if !errors.Is(err, ErrSameFile) {
		t.Fatalf("mesmo caminho: got %v, want ErrSameFile", err)
	}

	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(src, link); err != nil {
		t.Fatal(err)
	}
	err = EncryptFileTo(src, link, []age.Recipient{r}, Options{Overwrite: true})
	if !errors.Is(err, ErrSameFile) {
		t.Fatalf("link simbólico para a origem: got %v, want ErrSameFile", err)
	}

	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "fonte-intacta" {
		t.Fatalf("origem alterada: %q", got)
	}
	critRequireOnly(t, dir, "p.txt", "link.txt")
}

// TestCritWriteNewNeverOverwrites confere que WriteNew recusa destino existente
// (arquivo comum e link simbólico quebrado) com ErrExists, sem tocar no conteúdo
// e sem criar nada no lugar. Falharia se publish usasse rename simples em vez de
// NOREPLACE (o link quebrado seria trocado).
func TestCritWriteNewNeverOverwrites(t *testing.T) {
	t.Run("arquivo existente", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "chave.txt")
		critWrite(t, dst, []byte("guardado"))

		err := WriteNew(dst, func(out io.Writer) error {
			_, err := out.Write([]byte("novo"))
			return err
		})
		if !errors.Is(err, ErrExists) {
			t.Fatalf("got %v, want ErrExists", err)
		}
		if got, _ := os.ReadFile(dst); string(got) != "guardado" {
			t.Fatalf("arquivo existente alterado: %q", got)
		}
		critRequireOnly(t, dir, "chave.txt")
	})

	t.Run("link simbólico quebrado", func(t *testing.T) {
		dir := t.TempDir()
		dst := filepath.Join(dir, "chave.txt")
		if err := os.Symlink(filepath.Join(dir, "nao-existe"), dst); err != nil {
			t.Fatal(err)
		}

		err := WriteNew(dst, func(out io.Writer) error {
			_, err := out.Write([]byte("novo"))
			return err
		})
		if !errors.Is(err, ErrExists) {
			t.Fatalf("link quebrado: got %v, want ErrExists", err)
		}
		info, err := os.Lstat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			t.Fatal("o link simbólico foi substituído")
		}
		critRequireOnly(t, dir, "chave.txt")
	})
}

// TestCritInspectFileCountsAndRejectsDirectory confere que InspectFile devolve a
// contagem de destinatários de um arquivo real, e recusa um diretório com
// ErrNotRegular. Falharia se a checagem de arquivo comum fosse removida.
func TestCritInspectFileCountsAndRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, []byte("dois"))
	r1, _ := critRecipient(t)
	r2, _ := critRecipient(t)

	enc := filepath.Join(dir, "p.age")
	if err := EncryptFileTo(src, enc, []age.Recipient{r1, r2}, Options{}); err != nil {
		t.Fatal(err)
	}
	h, err := InspectFile(enc)
	if err != nil {
		t.Fatalf("InspectFile: %v", err)
	}
	if h.Classic != 2 || h.Hybrid != 0 || h.Scrypt {
		t.Fatalf("contagem errada: %+v", h)
	}

	if _, err := InspectFile(dir); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("diretório: got %v, want ErrNotRegular", err)
	}
}

// TestCritNoRecipientsNoOutput confere que zero destinatários falha antes de
// criar o destino e não deixa temporário. Falharia se a validação de quantidade
// fosse movida para depois da criação do arquivo.
func TestCritNoRecipientsNoOutput(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, []byte("x"))
	dst := filepath.Join(dir, "saida.age")

	err := EncryptFileTo(src, dst, nil, Options{})
	if !errors.Is(err, agecrypt.ErrNoRecipients) {
		t.Fatalf("got %v, want agecrypt.ErrNoRecipients", err)
	}
	critRequireOnly(t, dir, "p.txt")
}

// TestCritShortPassphraseNoOutput confere que senha curta falha na validação,
// antes do scrypt, e não cria o destino nem temporário. A senha emprestada
// continua com o mesmo conteúdo. Falharia se a validação de senha ocorresse
// depois da criação do temporário, ou se a senha fosse alterada na falha.
func TestCritShortPassphraseNoOutput(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.txt")
	critWrite(t, src, []byte("x"))
	dst := filepath.Join(dir, "saida.age")

	pass := memguard.NewBufferFromBytes([]byte("curta"))
	defer pass.Destroy()

	err := EncryptFile(src, dst, pass, Options{})
	if !errors.Is(err, agecrypt.ErrPassphraseTooShort) {
		t.Fatalf("got %v, want agecrypt.ErrPassphraseTooShort", err)
	}
	if string(pass.Bytes()) != "curta" {
		t.Fatal("senha emprestada alterada após erro de validação")
	}
	critRequireOnly(t, dir, "p.txt")
}

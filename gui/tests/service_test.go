package tests

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/awnumar/memguard"

	"github.com/jorge2000x/agegui/gui/internal/service"
)

// pass é a senha usada pelos testes do service e pela fixture.
const pass = "senha-do-teste-123"

// fixture cria, uma única vez, um arquivo criptografado para os testes.
// scrypt é caro, então criar o arquivo em cada teste deixaria a suíte lenta.
// Os testes leem esse arquivo. Nenhum teste deve gravar nele.
// fixOnce garante que a criação roda só uma vez.
var (
	fixOnce  sync.Once
	fixDir   string
	fixEnc   string
	fixPlain []byte
	fixErr   error
)

func fixture(t *testing.T) (enc string, plain []byte) {
	t.Helper()
	fixOnce.Do(func() {
		fixDir, fixErr = os.MkdirTemp("", "service-fixture-")
		if fixErr != nil {
			return
		}
		fixPlain = []byte("conteúdo do arquivo de teste\n")
		src := filepath.Join(fixDir, "plain.txt")
		if fixErr = os.WriteFile(src, fixPlain, 0o600); fixErr != nil {
			return
		}
		fixEnc = filepath.Join(fixDir, "plain.txt.age")
		p := memguard.NewBufferFromBytes([]byte(pass))
		if p.Size() == 0 {
			fixErr = errors.New("memguard.NewBufferFromBytes falhou")
			return
		}
		fixErr = service.EncryptFile(src, fixEnc, p, service.Options{})
		p.Destroy()
	})
	if fixErr != nil {
		t.Fatalf("fixture: %v", fixErr)
	}
	return fixEnc, fixPlain
}

// pwBuf tem o mesmo papel de pw (agecrypt_test.go): cria um buffer memguard com a senha.
// O buffer é destruído quando o teste termina.
func pwBuf(t *testing.T, s string) *memguard.LockedBuffer {
	t.Helper()
	b := memguard.NewBufferFromBytes([]byte(s))
	if b.Size() == 0 {
		t.Fatal("memguard.NewBufferFromBytes falhou")
	}
	t.Cleanup(b.Destroy)
	return b
}

// TestMain roda todos os testes e apaga a pasta da fixture no fim.
// A limpeza acontece mesmo se algum teste falhar.
func TestMain(m *testing.M) {
	code := m.Run()
	if fixDir != "" {
		_ = os.RemoveAll(fixDir)
	}
	os.Exit(code)
}

// TestRoundTripFile descriptografa o arquivo da fixture e confere o conteúdo original.
// Também confere a permissão 0600. O arquivo decifrado tem dados secretos,
// então só o dono pode ler.
func TestRoundTripFile(t *testing.T) {
	enc, plain := fixture(t)
	dst := filepath.Join(t.TempDir(), "saida.txt")
	if err := service.DecryptFile(enc, dst, pwBuf(t, pass), service.Options{}); err != nil {
		t.Fatalf("service.DecryptFile: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("conteúdo diferente: %q", got)
	}
	info, _ := os.Stat(dst)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissão do destino = %v, want 0600", info.Mode().Perm())
	}
}

// TestNoTempLeftAfterSuccess confere que, após um sucesso, a pasta de destino
// tem só o arquivo final. O temporário do renameio não pode sobrar.
func TestNoTempLeftAfterSuccess(t *testing.T) {
	enc, _ := fixture(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "saida.txt")
	if err := service.DecryptFile(enc, dst, pwBuf(t, pass), service.Options{}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "saida.txt" {
		t.Fatalf("pasta de destino após sucesso: %v, want só saida.txt", entries)
	}
}

// TestWrongPassphraseLeavesNoFile confere que senha errada falha e não deixa arquivo.
// Uma falha não pode deixar lixo na pasta de destino.
func TestWrongPassphraseLeavesNoFile(t *testing.T) {
	enc, _ := fixture(t)
	dir := t.TempDir()
	dst := filepath.Join(dir, "saida.txt")
	if err := service.DecryptFile(enc, dst, pwBuf(t, "senha-errada-xyz"), service.Options{}); err == nil {
		t.Fatal("senha errada deveria falhar")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("sobrou arquivo após falha: %v", entries)
	}
}

// TestSameFileRejectedBeforeCrypto confere que origem igual ao destino é recusada
// com ErrSameFile, antes de qualquer criptografia. O teste usa Overwrite: true de propósito.
// Mesmo com permissão de sobrescrever, a origem não pode ser gravada por cima de si mesma.
// Sem essa checagem, o arquivo de origem poderia ser perdido.
func TestSameFileRejectedBeforeCrypto(t *testing.T) {
	enc, _ := fixture(t)
	err := service.DecryptFile(enc, enc, pwBuf(t, pass), service.Options{Overwrite: true})
	if !errors.Is(err, service.ErrSameFile) {
		t.Fatalf("got %v, want service.ErrSameFile", err)
	}
}

// TestExistingDestinationNeedsOverwrite confere que um destino que já existe não é
// sobrescrito sem Overwrite. O erro deve ser ErrExists, e o conteúdo antigo deve continuar igual.
func TestExistingDestinationNeedsOverwrite(t *testing.T) {
	enc, _ := fixture(t)
	dst := filepath.Join(t.TempDir(), "existe.txt")
	if err := os.WriteFile(dst, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := service.DecryptFile(enc, dst, pwBuf(t, pass), service.Options{})
	if !errors.Is(err, service.ErrExists) {
		t.Fatalf("got %v, want service.ErrExists", err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "original" {
		t.Fatal("destino existente foi alterado sem confirmação")
	}
}

// TestDirectoryAsSourceRejected confere que uma pasta como origem é recusada com
// ErrNotRegular. O serviço só aceita arquivo comum.
func TestDirectoryAsSourceRejected(t *testing.T) {
	dir := t.TempDir()
	err := service.DecryptFile(dir, filepath.Join(t.TempDir(), "x"), pwBuf(t, pass), service.Options{})
	if !errors.Is(err, service.ErrNotRegular) {
		t.Fatalf("got %v, want service.ErrNotRegular", err)
	}
}

// TestPassphraseNotChangedOnServiceError confere que um erro logo no início não altera
// a senha emprestada. A origem não existe, então a falha vem antes da criptografia.
// O teste ignora o erro de propósito: o que importa aqui é a senha.
func TestPassphraseNotChangedOnServiceError(t *testing.T) {
	p := pwBuf(t, "senha-que-nao-deve-mudar")
	_ = service.DecryptFile(filepath.Join(t.TempDir(), "nao-existe"), "x", p, service.Options{})
	if string(p.Bytes()) != "senha-que-nao-deve-mudar" {
		t.Fatal("service alterou a senha emprestada em erro antecipado")
	}
}

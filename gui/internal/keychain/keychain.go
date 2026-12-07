// Package keychain guarda a chave privada no keychain do sistema (Secret Service:
// KWallet ou GNOME Keyring), por meio do utilitário secret-tool (libsecret).
//
// Por que secret-tool e não uma biblioteca Go: evita uma dependência nova que não
// podia ser verificada ao escrever este código. Dá para trocar depois por
// github.com/zalando/go-keyring, mantendo esta API.
//
// Segurança: o segredo entra pelo stdin do secret-tool e sai pelo stdout, nunca
// pela linha de comando (que fica visível em /proc e no ps). A saída é copiada
// para memória protegida e o buffer original é zerado.
//
// Só Linux. macOS e Windows não são suportados nesta versão (ver SECURITY.md).
package keychain

import (
	"bytes"
	"errors"
	"os/exec"

	"github.com/awnumar/memguard"
)

const attrService = "agegui"

var (
	// ErrUnavailable: secret-tool não está instalado ou o serviço de senhas não responde.
	ErrUnavailable = errors.New("keychain do sistema indisponível (instale libsecret-tools e tenha um serviço de senhas ativo)")
	// ErrNotFound: nenhuma chave guardada para esta chave pública.
	ErrNotFound = errors.New("chave não encontrada no keychain")
)

// tool devolve o caminho absoluto do secret-tool, resolvido pelo PATH.
func tool() (string, error) {
	p, err := exec.LookPath("secret-tool")
	if err != nil {
		return "", ErrUnavailable
	}
	return p, nil
}

// Save guarda o conteúdo do arquivo de chave (secret) no keychain, indexado pela
// chave pública pub. O conteúdo passa pelo stdin. Erros não incluem a saída do
// comando, porque ela pode citar o segredo.
func Save(pub string, secret []byte) error {
	t, err := tool()
	if err != nil {
		return err
	}
	cmd := exec.Command(t, "store", "--label=agegui "+pub,
		"service", attrService, "public-key", pub)
	cmd.Stdin = bytes.NewReader(secret)
	if err := cmd.Run(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// Load devolve o conteúdo da chave guardada para pub, em memória protegida. Quem
// chama deve destruir o buffer com Destroy.
func Load(pub string) (*memguard.LockedBuffer, error) {
	t, err := tool()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	cmd := exec.Command(t, "lookup", "service", attrService, "public-key", pub)
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		// secret-tool sai com erro quando não acha o item.
		memguard.WipeBytes(out.Bytes())
		return nil, ErrNotFound
	}
	data := out.Bytes()
	buf := memguard.NewBufferFromBytes(data)
	memguard.WipeBytes(data)
	if buf.Size() == 0 {
		buf.Destroy()
		return nil, ErrNotFound
	}
	return buf, nil
}

// Delete remove a chave guardada para pub.
func Delete(pub string) error {
	t, err := tool()
	if err != nil {
		return err
	}
	if err := exec.Command(t, "clear", "service", attrService, "public-key", pub).Run(); err != nil {
		return ErrNotFound
	}
	return nil
}

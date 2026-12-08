// Package keystore guarda o índice das chaves que o app conhece: quais chaves
// privadas o usuário tem (guardadas no keychain) e quais chaves públicas de outras
// pessoas foram importadas como contatos.
//
// O índice NÃO guarda segredos. Só chave pública e rótulo. A chave privada fica no
// keychain do sistema (pacote keychain). Por isso o índice pode ser lido e
// mostrado na tela sem risco; o pior que um índice adulterado faz é apontar para
// uma chave que não existe, e nesse caso a leitura falha com erro claro.
package keystore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"

	"github.com/google/renameio/v2"

	"github.com/jorge2000x/agegui/gui/internal/keys"
)

// MaxLabel é o tamanho máximo de um rótulo, em caracteres. Rótulo é texto livre
// da interface; o limite evita um índice enorme e uma tela quebrada.
const MaxLabel = 64

// Entry é uma chave pública com seu rótulo.
type Entry struct {
	Pub   string `json:"pub"`
	Label string `json:"label"`
}

// Index é o conteúdo do arquivo de índice.
type Index struct {
	// Private: chaves privadas do usuário que estão no keychain. A chave privada não
	// aparece aqui, só a pública e o rótulo.
	Private []Entry `json:"private"`
	// Contacts: chaves públicas de outras pessoas, para cifrar para elas.
	Contacts []Entry `json:"contacts"`
}

// ErrCorrupt: o arquivo de índice não é um JSON válido ou tem chave pública inválida.
var ErrCorrupt = errors.New("o índice de chaves está corrompido")

// Store lê e grava o índice em um arquivo. As operações são serializadas por um
// mutex, para duas gravações concorrentes não perderem uma a outra.
type Store struct {
	path string
	mu   sync.Mutex
}

// Open cria um Store para o arquivo path. Não cria nem lê o arquivo ainda.
func Open(path string) *Store {
	return &Store{path: path}
}

// DefaultPath devolve o caminho padrão do índice: ~/.config/agegui/keys.json (ou
// o equivalente de XDG_CONFIG_HOME).
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("localizando a pasta de configuração: %w", err)
	}
	return filepath.Join(dir, "agegui", "keys.json"), nil
}

// Clean prepara um rótulo vindo da interface: tira espaços das pontas, remove
// caracteres de controle (quebra de linha, tab, ESC que alteraria o terminal ou a
// tela), corta em MaxLabel caracteres e usa um nome padrão se ficar vazio.
func Clean(label string) string {
	var b strings.Builder
	for _, r := range label {
		if !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	runes := []rune(strings.TrimSpace(b.String()))
	if len(runes) > MaxLabel {
		runes = runes[:MaxLabel]
	}
	if len(runes) == 0 {
		return "(sem nome)"
	}
	return string(runes)
}

// read lê o índice. Arquivo inexistente é índice vazio, não erro: é o primeiro uso.
// Toda chave pública lida é validada de novo; um índice adulterado com texto
// inválido é recusado como ErrCorrupt.
func (s *Store) read() (Index, error) {
	var idx Index
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		return idx, fmt.Errorf("lendo o índice de chaves: %w", err)
	}
	if err := json.Unmarshal(data, &idx); err != nil {
		return Index{}, ErrCorrupt
	}
	for _, e := range append(append([]Entry{}, idx.Private...), idx.Contacts...) {
		if err := keys.ValidPublicKey(e.Pub); err != nil {
			return Index{}, ErrCorrupt
		}
	}
	return idx, nil
}

// write grava o índice de forma atômica, com permissão 0600 no arquivo e 0700 na
// pasta. Usa temporário no mesmo diretório e troca o arquivo de uma vez, então uma
// queda de energia no meio não deixa o índice pela metade.
func (s *Store) write(idx Index) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("criando a pasta do índice: %w", err)
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return fmt.Errorf("gerando o índice: %w", err)
	}
	tmp, err := renameio.TempFile(filepath.Dir(s.path), s.path)
	if err != nil {
		return fmt.Errorf("criando o temporário do índice: %w", err)
	}
	defer tmp.Cleanup()
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("gravando o índice: %w", err)
	}
	if err := tmp.CloseAtomicallyReplace(); err != nil {
		return fmt.Errorf("finalizando o índice: %w", err)
	}
	return nil
}

// List devolve uma cópia do índice atual.
func (s *Store) List() (Index, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

// AddPrivate registra uma chave privada do usuário (já guardada no keychain).
// Se a chave pública já existe, troca o rótulo em vez de duplicar.
func (s *Store) AddPrivate(pub, label string) error {
	if err := keys.ValidPublicKey(pub); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.read()
	if err != nil {
		return err
	}
	idx.Private = upsert(idx.Private, Entry{Pub: pub, Label: Clean(label)})
	return s.write(idx)
}

// RemovePrivate tira a chave privada do índice. Não mexe no keychain. Chave que
// não está no índice não é erro: a remoção é idempotente.
func (s *Store) RemovePrivate(pub string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.read()
	if err != nil {
		return err
	}
	idx.Private = remove(idx.Private, pub)
	return s.write(idx)
}

// AddContact registra a chave pública de outra pessoa. Mesmo critério de AddPrivate.
func (s *Store) AddContact(pub, label string) error {
	if err := keys.ValidPublicKey(pub); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.read()
	if err != nil {
		return err
	}
	idx.Contacts = upsert(idx.Contacts, Entry{Pub: pub, Label: Clean(label)})
	return s.write(idx)
}

// RemoveContact tira um contato do índice. Idempotente.
func (s *Store) RemoveContact(pub string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, err := s.read()
	if err != nil {
		return err
	}
	idx.Contacts = remove(idx.Contacts, pub)
	return s.write(idx)
}

// upsert troca a entrada de mesma chave pública ou acrescenta uma nova.
func upsert(list []Entry, e Entry) []Entry {
	for i := range list {
		if list[i].Pub == e.Pub {
			list[i] = e
			return list
		}
	}
	return append(list, e)
}

// remove tira a entrada de mesma chave pública. Lista sem ela sai igual.
func remove(list []Entry, pub string) []Entry {
	out := list[:0]
	for _, e := range list {
		if e.Pub != pub {
			out = append(out, e)
		}
	}
	return out
}

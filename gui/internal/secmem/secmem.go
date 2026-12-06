//go:build unix

// Package secmem guarda segredos (senhas) fora do heap do Go, em páginas de
// memória travadas na RAM, com páginas de guarda e zeragem explícita.
//
// Motivação, resumida das práticas recomendadas:
//   - memória alocada pelo Go pode ser copiada pelo runtime e nunca é zerada
//     pelo GC; aqui a memória vem direto do kernel (mmap) e só é liberada
//     depois de zerada;
//   - mlock impede que as páginas sejam jogadas no swap;
//   - páginas de guarda (PROT_NONE) geram falha imediata em estouro de buffer;
//   - o chamador deve destruir o buffer assim que terminar de usá-lo.
//
// Plataformas: Unix (Linux e macOS). Em outras plataformas o pacote não compila;
// agecrypt depende dele e, portanto, também só compila em Unix.
//
// Limitações: o pacote não consegue apagar cópias feitas por outras bibliotecas
// (ex.: a senha copiada internamente pelo age). Ver SECURITY.md.

package secmem

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

var (
	// ErrNotLocked indica que mlock falhou (ex.: limite RLIMIT_MEMLOCK baixo).
	// A alocação é recusada: falha fechada, em vez de guardar segredo no swap.
	ErrNotLocked = errors.New("secmem: não foi possível travar a memória (mlock); verifique RLIMIT_MEMLOCK (ulimit -l)")

	// ErrSize indica tamanho inválido.
	ErrSize = errors.New("secmem: tamanho inválido")
)

// Buffer é uma região de memória travada que guarda um segredo.
// Não é seguro para uso concorrente.
type Buffer struct {
	mapping []byte // região inteira mapeada (inclui páginas de guarda)
	data    []byte // fatia utilizável, dentro da região travada
	locked  bool
}

// New aloca size bytes em páginas travadas (mlock), cercadas por páginas de guarda.
func New(size int) (*Buffer, error) {
	if size <= 0 {
		return nil, ErrSize
	}
	page := os.Getpagesize()
	dataLen := (size + page - 1) / page * page

	total := dataLen + 2*page
	mapping, err := unix.Mmap(-1, 0, total, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("secmem: mmap: %w", err)
	}

	// Páginas de guarda: qualquer acesso fora da região útil causa falha imediata.
	if err := unix.Mprotect(mapping[:page], unix.PROT_NONE); err != nil {
		_ = unix.Munmap(mapping)
		return nil, fmt.Errorf("secmem: guarda inicial: %w", err)
	}
	if err := unix.Mprotect(mapping[total-page:], unix.PROT_NONE); err != nil {
		_ = unix.Munmap(mapping)
		return nil, fmt.Errorf("secmem: guarda final: %w", err)
	}

	data := mapping[page : page+dataLen]
	if err := unix.Mlock(data); err != nil {
		_ = unix.Munmap(mapping)
		return nil, fmt.Errorf("%w: %v", ErrNotLocked, err)
	}

	return &Buffer{
		mapping: mapping,
		data:    data[:size],
		locked:  true,
	}, nil
}

// FromBytes copia src para um novo Buffer travado e ZERA src, para que o
// chamador não deixe uma cópia do segredo para trás.
func FromBytes(src []byte) (*Buffer, error) {
	b, err := New(len(src))
	if err != nil {
		clear(src)
		return nil, err
	}
	copy(b.data, src)
	clear(src)
	return b, nil
}

// Bytes devolve a fatia do segredo. Fica inválida após Destroy.
func (b *Buffer) Bytes() []byte {
	if b == nil {
		return nil
	}
	return b.data
}

// Len devolve o tamanho do segredo.
func (b *Buffer) Len() int {
	if b == nil {
		return 0
	}
	return len(b.data)
}

// Wipe zera o conteúdo sem liberar a memória.
func (b *Buffer) Wipe() {
	if b != nil {
		clear(b.data)
	}
}

// Destroy zera, destrava e libera a memória. Chamadas repetidas são seguras.
func (b *Buffer) Destroy() {
	if b == nil || b.mapping == nil {
		return
	}
	page := os.Getpagesize()
	region := b.mapping[page : len(b.mapping)-page] // inclui o padding da última página
	clear(region)
	if b.locked {
		_ = unix.Munlock(region)
	}
	_ = unix.Munmap(b.mapping)
	b.mapping = nil
	b.data = nil
	b.locked = false
}

// Locked informa se a memória está travada (mlock) e fora do swap.
func (b *Buffer) Locked() bool {
	return b != nil && b.locked
}

// Harden reduz a exposição do processo: desativa core dumps (RLIMIT_CORE = 0).
// Deve ser chamado cedo, no início do programa. Não impede que outros processos
// do mesmo usuário leiam a memória via ptrace, nem que root leia qualquer
// memória. Ver SECURITY.md.
func Harden() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("secmem: desativando core dumps: %w", err)
	}
	return nil
}

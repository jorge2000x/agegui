//go:build unix

package secmem

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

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

// Harden reduz a exposição do processo: desativa core dumps e impede que
// outros processos leiam a memória via ptrace/proc (dumpable = 0 no Linux).
// Deve ser chamado cedo, no início do programa. Não substitui permissões do
// sistema: um processo com root continua conseguindo ler a memória.
func Harden() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("secmem: desativando core dumps: %w", err)
	}
	return hardenPlatform()
}

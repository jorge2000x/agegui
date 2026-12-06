//go:build unix

// Package secmem guarda segredos (senhas) fora do heap do Go, em páginas de
// memória travadas na RAM, com páginas de guarda, imutabilidade após a cópia
// e zeragem explícita de todo o backing array.
//
// Plataformas: Unix. O código comum fica aqui; as proteções específicas de
// cada sistema ficam em secmem_linux.go e secmem_darwin.go.
//
// Limitações: o pacote não consegue apagar cópias feitas por outras bibliotecas
// (ex.: a senha copiada internamente pelo age). Ver SECURITY.md.
package secmem

import (
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

var (
	// ErrNotLocked indica que mlock falhou (ex.: limite RLIMIT_MEMLOCK baixo).
	// A alocação é recusada: falha fechada, em vez de guardar segredo no swap.
	ErrNotLocked = errors.New("secmem: não foi possível travar a memória (mlock); verifique RLIMIT_MEMLOCK (ulimit -l)")

	// ErrSize indica tamanho inválido ou excessivo.
	ErrSize = errors.New("secmem: tamanho inválido")
)

// Buffer é uma região de memória travada que guarda um segredo.
// Não é seguro para uso concorrente.
type Buffer struct {
	mapping []byte // região inteira mapeada (inclui páginas de guarda)
	data    []byte // fatia utilizável, dentro da região travada
	locked  bool
	frozen  bool // true quando as páginas estão em PROT_READ
}

// New aloca size bytes em páginas travadas (mlock), cercadas por páginas de guarda.
func New(size int) (*Buffer, error) {
	page := os.Getpagesize()
	if size <= 0 || page <= 0 || size > math.MaxInt-3*page {
		return nil, ErrSize
	}

	dataLen := ((size + page - 1) / page) * page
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
	if err := protectPages(data); err != nil {
		_ = unix.Munlock(data)
		_ = unix.Munmap(mapping)
		return nil, err
	}

	b := &Buffer{
		mapping: mapping,
		data:    data[:size],
		locked:  true,
	}
	// Rede de segurança: se o Buffer for coletado sem Destroy, a região é liberada.
	// Não substitui Destroy. Atenção: o slice de Bytes() não mantém o Buffer vivo;
	// use runtime.KeepAlive(buf) enquanto o slice estiver em uso.
	runtime.SetFinalizer(b, (*Buffer).Destroy)
	return b, nil
}

// FromBytes copia src para um novo Buffer travado, torna o buffer somente leitura
// (PROT_READ) e zera TODO o backing array de src (até cap(src)), mesmo em erro.
func FromBytes(src []byte) (*Buffer, error) {
	defer WipeSlice(src)

	b, err := New(len(src))
	if err != nil {
		return nil, err
	}
	copy(b.data, src)
	if err := b.Freeze(); err != nil {
		b.Destroy()
		return nil, err
	}
	return b, nil
}

// Freeze torna as páginas do segredo somente leitura (PROT_READ), impedindo
// escrita acidental. Wipe e Destroy restauram a escrita quando necessário.
func (b *Buffer) Freeze() error {
	if b == nil || b.mapping == nil {
		return nil
	}
	page := os.Getpagesize()
	region := b.mapping[page : len(b.mapping)-page]
	if err := unix.Mprotect(region, unix.PROT_READ); err != nil {
		return fmt.Errorf("secmem: mprotect(PROT_READ): %w", err)
	}
	b.frozen = true
	return nil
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

// Wipe zera o conteúdo sem liberar a memória. Se as páginas não puderem voltar
// a ser graváveis, devolve erro e não escreve nelas (escrever em página
// somente leitura derruba o processo).
func (b *Buffer) Wipe() error {
	if b == nil || b.mapping == nil {
		return nil
	}
	if err := b.unfreeze(); err != nil {
		return err
	}
	clear(b.data)
	runtime.KeepAlive(b.data)
	return nil
}

// Destroy zera, destrava e libera a memória. Chamadas repetidas são seguras.
// Se não for possível reabrir as páginas para escrita, o zeramento é pulado
// (escrever aborta o processo) e a região é liberada mesmo assim.
func (b *Buffer) Destroy() {
	if b == nil || b.mapping == nil {
		return
	}
	runtime.SetFinalizer(b, nil)
	page := os.Getpagesize()
	region := b.mapping[page : len(b.mapping)-page] // inclui o padding da última página
	if err := b.unfreeze(); err == nil {
		clear(region)
		runtime.KeepAlive(region)
	}
	if b.locked {
		_ = unix.Munlock(region)
	}
	_ = unix.Munmap(b.mapping)
	b.mapping = nil
	b.data = nil
	b.locked = false
	b.frozen = false
}

// unfreeze restaura a escrita nas páginas, se estavam em PROT_READ.
func (b *Buffer) unfreeze() error {
	if !b.frozen {
		return nil
	}
	page := os.Getpagesize()
	region := b.mapping[page : len(b.mapping)-page]
	if err := unix.Mprotect(region, unix.PROT_READ|unix.PROT_WRITE); err != nil {
		return fmt.Errorf("secmem: mprotect(leitura e escrita): %w", err)
	}
	b.frozen = false
	return nil
}

// Locked informa se a memória está travada (mlock) e fora do swap.
func (b *Buffer) Locked() bool {
	return b != nil && b.locked
}

// WipeSlice zera todo o backing array acessível de b (de 0 até cap(b)).
// Use em vez de clear(b) quando o slice pode ter sido aparado (b = b[:n]).
func WipeSlice(b []byte) {
	if cap(b) == 0 {
		return
	}
	full := b[:cap(b)]
	clear(full)
	runtime.KeepAlive(full)
}

// Harden reduz a exposição do processo: desativa core dumps (RLIMIT_CORE = 0)
// e aplica as proteções do sistema operacional (ver secmem_linux.go e
// secmem_darwin.go). Deve ser chamado no início de main(). Não impede que root
// leia qualquer memória.
func Harden() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("secmem: desativando core dumps: %w", err)
	}
	return hardenOS()
}

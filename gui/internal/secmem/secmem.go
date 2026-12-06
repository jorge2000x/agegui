//go:build unix

// Package secmem guarda segredos (senhas, chaves) fora do heap do Go.
//
// Cada segredo vai para uma região de memória própria, criada com mmap. Essa
// região fica travada na RAM (mlock), então não vai para o swap. Tem páginas de
// guarda nas bordas e é zerada ao final.
//
// Por que fora do heap: o coletor de lixo do Go pode mover ou copiar objetos.
// Um segredo no heap pode então existir em cópias que não controlamos. Uma
// região mmap não é movida, e sabemos onde ela está.
//
// Alternativas: a biblioteca memguard foi descartada, porque preferimos código
// pequeno e explícito. O pacote runtime/secret do Go 1.26 é experimental, só
// existe em Linux amd64/arm64 e não foi adotado.
//
// Funciona só em Unix (Windows não é suportado). As proteções extras de cada
// sistema ficam em secmem_linux.go e secmem_darwin.go. Em outros Unix elas não
// existem (ver secmem_other.go).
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
	// ErrNotLocked indica que mlock falhou, por exemplo porque RLIMIT_MEMLOCK é baixo.
	// New recusa a alocação. É falha fechada: melhor não criar o segredo do que
	// arriscar que ele vá para o swap. A alternativa rejeitada era seguir sem lock.
	ErrNotLocked = errors.New("secmem: não foi possível travar a memória (mlock); verifique RLIMIT_MEMLOCK (ulimit -l)")

	// ErrSize indica tamanho zero, negativo ou grande demais para o cálculo de páginas.
	ErrSize = errors.New("secmem: tamanho inválido")
)

// Buffer é uma região de memória travada que guarda um segredo.
// Use New ou FromBytes para criar e Destroy para liberar.
// Não é seguro para uso concorrente.
type Buffer struct {
	mapping []byte // região inteira mapeada, incluindo as páginas de guarda
	data    []byte // trecho útil, dentro da região travada
	locked  bool
	frozen  bool // true quando as páginas estão em PROT_READ
}

// New cria um Buffer de size bytes travado na RAM.
//
// O que faz: arredonda size para páginas inteiras e mapeia a região com uma
// página de guarda antes e outra depois. Trava a parte útil com mlock e aplica
// as proteções do sistema (protectPages).
//
// Por que: as páginas de guarda fazem um acesso fora dos limites falhar na hora,
// em vez de corromper memória sem aviso. O mlock impede que o segredo vá para o
// swap.
//
// Limites: cada Buffer ocupa pelo menos três páginas. O RLIMIT_MEMLOCK conta a
// parte travada da região.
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

	// Páginas de guarda (PROT_NONE): qualquer acesso fora da região útil causa falha imediata.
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
	// Finalizer: rede de segurança. Se o Buffer for coletado sem Destroy, o GC chama
	// Destroy. Não substitui Destroy. A fatia de Bytes() não mantém o Buffer vivo,
	// então use runtime.KeepAlive(b) enquanto a fatia estiver em uso.
	runtime.SetFinalizer(b, (*Buffer).Destroy)
	return b, nil
}

// FromBytes copia src para um Buffer novo, torna o Buffer somente leitura e apaga src.
//
// Por que: quem chama já tem o segredo num slice comum. Esta função move o
// conteúdo para a memória protegida e zera a cópia original.
//
// O zeramento vai até cap(src), não só até len(src). Um slice cortado (src[:n])
// ainda tem bytes úteis atrás do fim. O zeramento acontece também em caso de erro.
//
// Limite: cópias feitas antes desta chamada (por exemplo, pelo código que leu a
// entrada) não são apagadas aqui.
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

// Freeze torna as páginas do segredo somente leitura (PROT_READ).
//
// Por que: evita escrita acidental no segredo. Escrever numa página somente
// leitura derruba o processo. Wipe e Destroy reabrem a escrita antes de zerar.
// Sem Buffer ou sem região, não faz nada.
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

// Bytes devolve a fatia do segredo, sem copiar.
//
// A fatia aponta para a memória protegida. Ela fica inválida depois de Destroy.
// Não copie a fatia para outro lugar sem necessidade. Enquanto ela estiver em
// uso, mantenha o Buffer vivo com runtime.KeepAlive(b).
func (b *Buffer) Bytes() []byte {
	if b == nil {
		return nil
	}
	return b.data
}

// Len devolve o tamanho pedido em New, em bytes. Não é o tamanho arredondado para páginas.
func (b *Buffer) Len() int {
	if b == nil {
		return 0
	}
	return len(b.data)
}

// Wipe zera o segredo, mas mantém a memória alocada.
//
// Por que: útil quando o Buffer ainda vai ser usado. Antes de zerar, reabre a
// escrita nas páginas.
//
// Se não conseguir reabrir a escrita, devolve erro e não escreve nada. Escrever
// em página somente leitura derruba o processo. Essa checagem evita um SIGSEGV
// nesse caso.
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

// Destroy zera o segredo, destrava a memória (munlock) e libera a região (munmap).
//
// Por que zerar antes de liberar: munmap sozinho deixaria o conteúdo nas páginas
// até elas serem reutilizadas.
//
// Chamadas repetidas são seguras. Depois de Destroy, Bytes devolve nil e Len
// devolve 0. Destroy também remove o finalizer.
//
// Se não conseguir reabrir a escrita, pula o zeramento, porque escrever aborta o
// processo. Mesmo assim a região é liberada.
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

// unfreeze reabre a escrita nas páginas, se elas estiverem em PROT_READ.
// Se não estiverem congeladas, não faz nada. Wipe e Destroy usam esta função.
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

// Locked informa se a região está travada (mlock), ou seja, fora do swap.
// Um Buffer criado por New já está travado, porque New recusa a alocação se o mlock falhar.
// O valor vira false só depois de Destroy.
func (b *Buffer) Locked() bool {
	return b != nil && b.locked
}

// WipeSlice zera todo o backing array de b, do índice 0 até cap(b).
//
// Por que cap e não len: um slice cortado (b = b[:n]) ainda tem bytes úteis
// atrás do fim. Por isso use WipeSlice em vez de clear(b) quando o slice pode
// ter sido cortado. Slice nil ou com cap zero não faz nada.
func WipeSlice(b []byte) {
	if cap(b) == 0 {
		return
	}
	full := b[:cap(b)]
	clear(full)
	runtime.KeepAlive(full)
}

// Harden reduz a exposição do processo. Deve ser chamado no início de main(),
// antes de qualquer senha ser lida.
//
// O que faz:
//   - RLIMIT_CORE = 0: sem core dump, que poderia conter segredos.
//   - hardenOS: proteções do sistema operacional (ver secmem_linux.go e
//     secmem_darwin.go).
//
// Limite: não impede que root leia a memória do processo.
func Harden() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("secmem: desativando core dumps: %w", err)
	}
	return hardenOS()
}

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
// Limitações: a zeragem usa clear(), que o compilador não pode eliminar
// neste uso, mas o pacote não consegue apagar cópias feitas por outras
// bibliotecas (ex.: a senha copiada internamente pelo age). Ver README.
package secmem

import "errors"

var (
	// ErrUnsupported indica que a plataforma não tem mmap/mlock neste pacote.
	ErrUnsupported = errors.New("secmem: plataforma sem suporte a memória travada")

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

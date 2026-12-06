//go:build !unix

package secmem

// New não é suportado fora de sistemas Unix: falha fechada.
func New(size int) (*Buffer, error) {
	return nil, ErrUnsupported
}

// Destroy zera o conteúdo (não há memória travada a liberar).
func (b *Buffer) Destroy() {
	if b != nil {
		clear(b.data)
		b.data = nil
	}
}

// Locked é sempre falso nesta plataforma.
func (b *Buffer) Locked() bool { return false }

// Harden não é suportado nesta plataforma.
func Harden() error { return ErrUnsupported }

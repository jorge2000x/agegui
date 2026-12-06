//go:build unix

package tests

import (
	"bytes"
	"errors"
	"github.com/jorge2000x/agegui/gui/internal/secmem"
	"math"
	"testing"

	"golang.org/x/sys/unix"
)

// TestNewIsLockedAndZeroed confere um buffer novo: ele deve estar travado (mlock)
// e com todos os bytes em zero. O travamento impede que a memória vá para a swap, em disco.
func TestNewIsLockedAndZeroed(t *testing.T) {
	b, err := secmem.New(100)
	if err != nil {
		t.Fatalf("secmem.New: %v", err)
	}
	defer b.Destroy()

	if !b.Locked() {
		t.Fatal("buffer não está travado (mlock)")
	}
	if b.Len() != 100 {
		t.Fatalf("Len = %d, want 100", b.Len())
	}
	for i, v := range b.Bytes() {
		if v != 0 {
			t.Fatalf("byte %d não zerado na criação", i)
		}
	}
}

// TestWipeAndDestroy confere que Wipe zera o conteúdo e que Destroy invalida o buffer.
// Depois de Destroy, Bytes() devolve nil e o buffer deixa de estar travado.
// Chamar Destroy duas vezes não pode causar erro.
func TestWipeAndDestroy(t *testing.T) {
	b, err := secmem.New(64)
	if err != nil {
		t.Fatal(err)
	}
	copy(b.Bytes(), bytes.Repeat([]byte{0xAA}, 64))

	b.Wipe()
	for i, v := range b.Bytes() {
		if v != 0 {
			t.Fatalf("Wipe não zerou o byte %d", i)
		}
	}

	b.Destroy()
	if b.Bytes() != nil || b.Locked() {
		t.Fatal("Destroy deveria invalidar o buffer")
	}
	b.Destroy() // segunda chamada deve ser segura
}

// TestFromBytesZeroesSource confere que FromBytes copia a senha para o buffer seguro
// e zera o slice de origem. Assim não sobra cópia da senha fora do buffer.
func TestFromBytesZeroesSource(t *testing.T) {
	src := []byte("senha-que-sera-movida")
	b, err := secmem.FromBytes(src)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Destroy()

	if string(b.Bytes()) != "senha-que-sera-movida" {
		t.Fatalf("conteúdo copiado errado: %q", b.Bytes())
	}
	for i, v := range src {
		if v != 0 {
			t.Fatalf("origem não zerada no byte %d", i)
		}
	}
}

// TestInvalidSize confere que tamanho zero ou negativo é recusado com ErrSize.
func TestInvalidSize(t *testing.T) {
	if _, err := secmem.New(0); !errors.Is(err, secmem.ErrSize) {
		t.Fatalf("secmem.New(0): got %v, want secmem.ErrSize", err)
	}
	if _, err := secmem.New(-5); !errors.Is(err, secmem.ErrSize) {
		t.Fatalf("secmem.New(-5): got %v, want secmem.ErrSize", err)
	}
}

// TestHardenDisablesCoreDumps confere que Harden zera o limite de core dump (RLIMIT_CORE).
// Um core dump gravaria a memória do processo, e a senha poderia estar nela.
func TestHardenDisablesCoreDumps(t *testing.T) {
	if err := secmem.Harden(); err != nil {
		t.Fatalf("secmem.Harden: %v", err)
	}
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil {
		t.Fatal(err)
	}
	if rl.Cur != 0 {
		t.Fatalf("RLIMIT_CORE = %d, want 0", rl.Cur)
	}
}

// TestWipeSliceClearsBeyondLen confere WipeSlice em um slice aparado.
// Ao aparar um slice (b = b[:2]), os bytes antigos continuam no array.
// WipeSlice deve zerar até cap, e não só até len. Senão a senha sobra na memória.
func TestWipeSliceClearsBeyondLen(t *testing.T) {
	b := make([]byte, 4, 16)
	copy(b[:16], bytes.Repeat([]byte{0x7F}, 16))
	b = b[:2] // simula aparar a senha
	secmem.WipeSlice(b)
	full := b[:cap(b)]
	for i, v := range full {
		if v != 0 {
			t.Fatalf("byte %d além de len não foi zerado", i)
		}
	}
}

// TestFreezeAllowsReadAndWipe confere o buffer depois de FromBytes, que o deixa
// somente leitura. Ler deve funcionar. Wipe deve voltar a permitir escrita e zerar.
func TestFreezeAllowsReadAndWipe(t *testing.T) {
	b, err := secmem.FromBytes([]byte("senha-congelada-123"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b.Bytes()) != "senha-congelada-123" {
		t.Fatal("leitura após Freeze falhou")
	}
	b.Wipe() // deve restaurar escrita e zerar
	for _, v := range b.Bytes() {
		if v != 0 {
			t.Fatal("Wipe após Freeze não zerou")
		}
	}
	b.Destroy()
}

// TestHugeSizeRejected confere que um tamanho absurdo (math.MaxInt) é recusado com ErrSize.
func TestHugeSizeRejected(t *testing.T) {
	if _, err := secmem.New(math.MaxInt); !errors.Is(err, secmem.ErrSize) {
		t.Fatalf("secmem.New(MaxInt): got %v, want secmem.ErrSize", err)
	}
}

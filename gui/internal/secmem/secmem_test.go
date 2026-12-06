//go:build unix

package secmem

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNewIsLockedAndZeroed(t *testing.T) {
	b, err := New(100)
	if err != nil {
		t.Fatalf("New: %v", err)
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

func TestWipeAndDestroy(t *testing.T) {
	b, err := New(64)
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

func TestFromBytesZeroesSource(t *testing.T) {
	src := []byte("senha-que-sera-movida")
	b, err := FromBytes(src)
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

func TestInvalidSize(t *testing.T) {
	if _, err := New(0); !errors.Is(err, ErrSize) {
		t.Fatalf("New(0): got %v, want ErrSize", err)
	}
	if _, err := New(-5); !errors.Is(err, ErrSize) {
		t.Fatalf("New(-5): got %v, want ErrSize", err)
	}
}

func TestHardenDisablesCoreDumps(t *testing.T) {
	if err := Harden(); err != nil {
		t.Fatalf("Harden: %v", err)
	}
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil {
		t.Fatal(err)
	}
	if rl.Cur != 0 {
		t.Fatalf("RLIMIT_CORE = %d, want 0", rl.Cur)
	}
}

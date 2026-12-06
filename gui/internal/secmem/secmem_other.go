//go:build unix && !linux && !darwin

package secmem

// protectPages não tem proteções extras neste sistema Unix.
func protectPages(_ []byte) error { return nil }

// hardenOS não tem proteções extras neste sistema Unix.
func hardenOS() error { return nil }

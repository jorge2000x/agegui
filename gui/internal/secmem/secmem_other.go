//go:build unix && !linux && !darwin

package secmem

// protectPages não faz nada neste sistema Unix (ex.: BSD).
//
// Atenção: a proteção aqui é menor que em Linux e macOS. Valem só o mlock, as
// páginas de guarda, o freeze e a zeragem.
func protectPages(_ []byte) error { return nil }

// hardenOS não faz nada neste sistema Unix. Só o RLIMIT_CORE de Harden se aplica.
func hardenOS() error { return nil }

//go:build unix && !linux

package secmem

func hardenPlatform() error { return nil }

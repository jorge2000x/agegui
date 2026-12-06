// Package agecrypt é uma camada fina sobre a biblioteca oficial do age
// (filippo.io/age). Expõe apenas as operações que a GUI precisa, com
// criptografia por senha (scrypt) e saída em armadura ASCII.
package agecrypt

import (
	"bytes"
	"fmt"
	"io"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// EncryptWithPassphrase criptografa data com uma senha e devolve o texto
// em armadura ASCII do age.
func EncryptWithPassphrase(data []byte, passphrase string) ([]byte, error) {
	recipient, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, fmt.Errorf("criando destinatário scrypt: %w", err)
	}

	var out bytes.Buffer
	armored := armor.NewWriter(&out)
	w, err := age.Encrypt(armored, recipient)
	if err != nil {
		return nil, fmt.Errorf("iniciando criptografia: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return nil, fmt.Errorf("escrevendo dados: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("finalizando criptografia: %w", err)
	}
	if err := armored.Close(); err != nil {
		return nil, fmt.Errorf("finalizando armadura: %w", err)
	}
	return out.Bytes(), nil
}

// DecryptWithPassphrase descriptografa um arquivo age (binário ou em
// armadura) criptografado com uma senha.
func DecryptWithPassphrase(data []byte, passphrase string) ([]byte, error) {
	identity, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, fmt.Errorf("criando identidade scrypt: %w", err)
	}

	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), identity)
	if err != nil {
		return nil, fmt.Errorf("descriptografando: %w", err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("lendo dados descriptografados: %w", err)
	}
	return plain, nil
}

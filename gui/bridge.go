package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	qt "github.com/mappu/miqt/qt6"
	"github.com/mappu/miqt/qt6/mainthread"
	"github.com/mappu/miqt/qt6/qml"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
	"github.com/jorge2000x/agegui/gui/internal/fileurl"
	"github.com/jorge2000x/agegui/gui/internal/secmem"
	"github.com/jorge2000x/agegui/gui/internal/service"
)

// Chaves do QQmlPropertyMap "bridge".
//
// QML escreve: src, dst, overwrite, armored, pass, op ("encrypt" | "decrypt").
// Go escreve:  busy, state ("idle" | "working" | "ok" | "error"), message.
//
// A senha chega numa única escrita de "pass". O Go a move para memória travada
// (secmem) no mesmo instante e limpa a chave. Só depois disso o QML escreve "op".
// Qualquer string Go/QML que contenha a senha é uma cópia que não podemos zerar;
// ver SECURITY.md.
const (
	keySrc       = "src"
	keyDst       = "dst"
	keyOverwrite = "overwrite"
	keyArmored   = "armored"
	keyPass      = "pass"
	keyOp        = "op"
	keyBusy      = "busy"
	keyState     = "state"
	keyMessage   = "message"
)

type bridge struct {
	props   *qml.QQmlPropertyMap
	pending *secmem.Buffer // senha recebida do QML, aguardando "op"
}

// newBridge cria a ponte e publica o estado inicial.
func newBridge() *bridge {
	b := &bridge{props: qml.NewQQmlPropertyMap()}
	b.setStatus(false, "idle", "")
	b.props.Insert(keyOverwrite, qt.NewQVariant8(false))
	b.props.Insert(keyArmored, qt.NewQVariant8(false))
	b.props.OnValueChanged(b.onValueChanged)
	return b
}

// Close destrói a senha pendente, se houver.
func (b *bridge) Close() {
	if b.pending != nil {
		b.pending.Destroy()
		b.pending = nil
	}
}

func (b *bridge) setStatus(busy bool, state, message string) {
	b.props.Insert(keyBusy, qt.NewQVariant8(busy))
	b.props.Insert(keyState, qt.NewQVariant14(state))
	b.props.Insert(keyMessage, qt.NewQVariant14(message))
}

// onValueChanged roda na thread principal do Qt, sempre que o QML escreve uma chave.
func (b *bridge) onValueChanged(key string, value *qt.QVariant) {
	switch key {
	case keyPass:
		// Uma única leitura: cada ToString cria uma cópia que não podemos zerar.
		s := value.ToString()
		if s == "" {
			return // limpeza feita por nós mesmos; não reentrar
		}
		b.receivePassphrase(s)
	case keyOp:
		op := value.ToString()
		if op == "" {
			return // escrita vazia usada para forçar a próxima mudança de "op"
		}
		b.startOperation(op)
	}
}

// receivePassphrase move a senha para memória travada e limpa a chave do mapa.
func (b *bridge) receivePassphrase(s string) {
	// Limpa a cópia do QML/mapa antes de qualquer outra coisa.
	b.props.Insert(keyPass, qt.NewQVariant14(""))
	buf, err := secmem.FromBytes([]byte(s))
	if err != nil {
		b.setStatus(false, "error", "Não foi possível proteger a senha na memória.")
		return
	}
	if b.pending != nil {
		b.pending.Destroy()
	}
	b.pending = buf
}

func (b *bridge) startOperation(op string) {
	pass := b.pending
	b.pending = nil
	if pass == nil {
		b.setStatus(false, "error", "Digite a senha antes de continuar.")
		return
	}
	if op != "encrypt" && op != "decrypt" {
		pass.Destroy()
		b.setStatus(false, "error", "Operação desconhecida.")
		return
	}

	src, err := fileurl.ToPath(b.props.Value(keySrc).ToString())
	if err != nil || src == "" {
		pass.Destroy()
		b.setStatus(false, "error", pathMessage(err, "Escolha o arquivo de origem."))
		return
	}
	dst, err := fileurl.ToPath(b.props.Value(keyDst).ToString())
	if err != nil || dst == "" {
		pass.Destroy()
		b.setStatus(false, "error", pathMessage(err, "Escolha o arquivo de destino."))
		return
	}
	opts := service.Options{
		Overwrite: b.props.Value(keyOverwrite).ToBool(),
		Armored:   b.props.Value(keyArmored).ToBool(),
	}

	b.setStatus(true, "working", "Processando…")

	// A goroutine usa "pass" emprestado (só leitura) e o destrói ao terminar. Quem mexe no Qt volta
	// para a thread principal com mainthread.Wait.
	go func() {
		var opErr error
		if op == "encrypt" {
			opErr = service.EncryptFile(src, dst, pass, opts)
		} else {
			opErr = service.DecryptFile(src, dst, pass, opts)
		}
		pass.Destroy()

		mainthread.Wait(func() {
			if opErr != nil {
				b.setStatus(false, "error", describe(opErr))
				return
			}
			verb := "Criptografado"
			if op == "decrypt" {
				verb = "Descriptografado"
			}
			b.setStatus(false, "ok", fmt.Sprintf("%s: %s", verb, filepath.Base(dst)))
		})
	}()
}

// pathMessage escolhe a mensagem para um caminho inválido ou ausente.
func pathMessage(err error, vazio string) string {
	if err != nil {
		return "Apenas arquivos locais são suportados."
	}
	return vazio
}

// describe traduz erros para mensagens da UI sem vazar senha nem conteúdo.
func describe(err error) string {
	switch {
	case errors.Is(err, service.ErrExists):
		return "O destino já existe. Marque “Sobrescrever” para substituí-lo."
	case errors.Is(err, service.ErrSameFile):
		return "Origem e destino são o mesmo arquivo."
	case errors.Is(err, service.ErrNotRegular):
		return "A origem não é um arquivo comum."
	case errors.Is(err, agecrypt.ErrDecrypt):
		return "Senha incorreta ou arquivo inválido."
	case errors.Is(err, agecrypt.ErrPassphraseTooShort),
		errors.Is(err, agecrypt.ErrBlankPassphrase),
		errors.Is(err, agecrypt.ErrPassphraseTooLong),
		errors.Is(err, agecrypt.ErrEmptyPassphrase):
		return err.Error()
	case errors.Is(err, os.ErrPermission):
		return "Permissão negada no arquivo ou no diretório."
	case errors.Is(err, syscall.ENOSPC):
		return "Não há espaço em disco suficiente."
	default:
		return "A operação falhou."
	}
}

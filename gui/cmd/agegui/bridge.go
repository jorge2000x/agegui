package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/awnumar/memguard"
	qt "github.com/mappu/miqt/qt6"
	"github.com/mappu/miqt/qt6/mainthread"
	"github.com/mappu/miqt/qt6/qml"

	"github.com/jorge2000x/agegui/gui/internal/agecrypt"
	"github.com/jorge2000x/agegui/gui/internal/service"
)

// Chaves do QQmlPropertyMap "bridge", usadas pelo QML e pelo Go.
//
// Quem escreve o quê:
//   - QML escreve: src, dst, overwrite, armored, pass e op.
//   - Go escreve: busy, state e message.
//
// A operação vai em "op" (antes da senha) e a senha vem numa única escrita de
// "pass". O Go limpa a chave "pass" logo em seguida, protege a senha e inicia
// a operação na hora, sem guardar senha pendente entre chamadas.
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

// errNotLocal é devolvido para URLs que não apontam para arquivo local.
var errNotLocal = errors.New("apenas arquivos locais são suportados")

// bridge liga a tela QML ao código Go.
//
// Por que QQmlPropertyMap? O miqt não expõe métodos Go que o QML possa chamar
// (o equivalente ao Q_INVOKABLE do Qt). Alternativas consideradas:
//   - Shim em C++: rejeitado, porque complica o build.
//   - Sinais diretos: não atendem do jeito necessário.
//
// O mapa é o canal mais simples. O QML escreve uma chave e o Go reage em
// OnValueChanged.
//
// Campos:
//   - props: o mapa que o QML enxerga como "bridge".
//   - busy: true enquanto uma operação roda em goroutine. Só é lido e escrito na
//     thread principal do Qt, então não precisa de trava. Impede duas operações
//     ao mesmo tempo, mesmo se o QML for burlado.
type bridge struct {
	props *qml.QQmlPropertyMap
	busy  bool
}

// newBridge cria a ponte e publica o estado inicial.
//
// Define op, overwrite e armored para que as chaves existam desde o começo.
// Liga onValueChanged: a partir daqui, cada escrita do QML chega ao Go.
func newBridge() *bridge {
	b := &bridge{props: qml.NewQQmlPropertyMap()}
	b.setStatus(false, "idle", "")
	b.props.Insert(keyOp, qt.NewQVariant14("encrypt"))
	b.props.Insert(keyOverwrite, qt.NewQVariant8(false))
	b.props.Insert(keyArmored, qt.NewQVariant8(false))
	b.props.OnValueChanged(b.onValueChanged)
	return b
}

// setStatus publica o estado para o QML (busy, state e message).
//
// Só pode rodar na thread principal do Qt, porque mexe em objetos Qt.
func (b *bridge) setStatus(busy bool, state, message string) {
	b.props.Insert(keyBusy, qt.NewQVariant8(busy))
	b.props.Insert(keyState, qt.NewQVariant14(state))
	b.props.Insert(keyMessage, qt.NewQVariant14(message))
}

// onValueChanged roda na thread principal do Qt, sempre que o QML escreve uma chave.
//
// Apenas "pass" dispara ação imediata. As demais chaves ("op", "src", "dst",
// "overwrite", "armored") são lidas na hora de iniciar a operação.
func (b *bridge) onValueChanged(key string, value *qt.QVariant) {
	if key != keyPass {
		return
	}
	// Uma única leitura: cada ToString cria uma cópia que não podemos zerar.
	s := value.ToString()
	if s == "" {
		return // limpeza feita por nós mesmos; não reentrar
	}
	b.handlePassphrase(s)
}

// handlePassphrase limpa a chave "pass", protege a senha em memória travada e
// inicia a operação imediatamente.
//
// A chave é limpa primeiro, antes de qualquer outra coisa. Se já houver outra
// operação em andamento (b.busy), a senha é descartada sem ser guardada.
//
// Limite: a string s não é zerada. O coletor de lixo do Go pode deixá-la na
// memória por algum tempo. Essa é uma cópia que o Go não controla. A única
// cópia que o Go controla é a do memguard.
func (b *bridge) handlePassphrase(s string) {
	// Limpa a cópia do QML/mapa antes de qualquer outra coisa.
	b.props.Insert(keyPass, qt.NewQVariant14(""))

	if b.busy {
		b.setStatus(true, "working", "Aguarde a operação atual terminar.")
		return
	}

	pass, err := protectPassphrase([]byte(s))
	if err != nil {
		b.setStatus(false, "error", "Não foi possível proteger a senha na memória.")
		return
	}
	b.startOperation(pass)
}

// startOperation começa a criptografia ou a descriptografia pedida pelo QML.
//
// A senha já chega protegida (memguard.LockedBuffer) e é destruída em todos os
// caminhos: erro de validação ou término da goroutine.
//
// Por que goroutine? A operação pode demorar. Rodar na thread do Qt travaria
// a janela. Por que mainthread.Wait? Objetos Qt só podem ser mexidos na thread
// principal.
func (b *bridge) startOperation(pass *memguard.LockedBuffer) {
	if pass == nil {
		b.setStatus(false, "error", "Digite a senha antes de continuar.")
		return
	}
	op := b.props.Value(keyOp).ToString()
	if op != "encrypt" && op != "decrypt" {
		pass.Destroy()
		b.setStatus(false, "error", "Operação desconhecida.")
		return
	}

	src, err := toLocalPath(b.props.Value(keySrc).ToString())
	if err != nil || src == "" {
		pass.Destroy()
		b.setStatus(false, "error", pathMessage(err, "Escolha o arquivo de origem."))
		return
	}
	dst, err := toLocalPath(b.props.Value(keyDst).ToString())
	if err != nil || dst == "" {
		pass.Destroy()
		b.setStatus(false, "error", pathMessage(err, "Escolha o arquivo de destino."))
		return
	}
	opts := service.Options{
		Overwrite: b.props.Value(keyOverwrite).ToBool(),
		Armored:   b.props.Value(keyArmored).ToBool(),
	}

	b.busy = true
	b.setStatus(true, "working", "Processando…")

	// A goroutine usa a senha e a destrói no fim. Para mexer no Qt, volta à thread principal.
	go func() {
		var opErr error
		if op == "encrypt" {
			opErr = service.EncryptFile(src, dst, pass, opts)
		} else {
			opErr = service.DecryptFile(src, dst, pass, opts)
		}
		pass.Destroy()

		mainthread.Wait(func() {
			b.busy = false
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

// toLocalPath converte a URL que o FileDialog devolve (file://...) em caminho local.
//
// Vazio devolve "" sem erro. Para o resto, usamos QUrl do Qt, que é o parser que
// o FileDialog espera. Alternativa rejeitada: url.Parse do Go. Ela não conhece
// as regras de caminho do Qt.
//
// Regra de host (item 1.4): QUrl.isLocalFile aceita file://servidor/caminho,
// porque considera o host como local. Por isso conferimos Host() à mão. Só
// vazio ou "localhost" passa. Um caminho remoto lido como local daria
// comportamento inesperado.
func toLocalPath(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	u := qt.QUrl_FromUserInput(s)
	defer u.Delete()
	if !u.IsLocalFile() {
		return "", errNotLocal
	}
	if h := u.Host(); h != "" && h != "localhost" {
		return "", errNotLocal
	}
	p := u.ToLocalFile()
	if p == "" {
		return "", errNotLocal
	}
	return filepath.Clean(p), nil
}

// pathMessage escolhe a mensagem para um caminho inválido ou ausente.
//
// Se a conversão da URL falhou (err != nil), a mensagem diz que só há suporte a
// arquivos locais. Se a conversão deu certo, mas o caminho veio vazio, a
// mensagem pede para escolher o arquivo.
func pathMessage(err error, vazio string) string {
	if err != nil {
		return "Apenas arquivos locais são suportados."
	}
	return vazio
}

// describe traduz o erro em uma mensagem curta para a tela.
//
// Regras:
//   - Mensagens em português. Sem caminhos e sem conteúdo do arquivo.
//   - errors.Is, porque o erro pode vir embrulhado (wrapped) por outra camada.
//   - Senha curta, vazia ou longa usa err.Error(). Esse texto vem de agecrypt e
//     precisa ser seguro, sem a senha.
//   - Senha errada e arquivo inválido usam a mesma mensagem. Ela cobre os dois casos.
//   - Erro não listado cai em "A operação falhou.". Isso esconde a causa real.
//
// Alternativa rejeitada: mostrar o erro bruto. Ele pode vazar detalhes do
// sistema de arquivos ou do conteúdo.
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

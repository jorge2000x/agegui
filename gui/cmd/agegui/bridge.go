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
// A senha vem numa única escrita de "pass". O Go a guarda em memória protegida e
// limpa a chave logo em seguida. Depois disso, o QML escreve "op" para começar.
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
//   - pending: a senha recebida, esperando a escrita de "op". Fica em memória
//     protegida (memguard) e é usada uma única vez.
type bridge struct {
	props   *qml.QQmlPropertyMap
	pending *memguard.LockedBuffer // senha recebida do QML, aguardando "op"
	// busy é true enquanto uma operação roda em goroutine. Só é lido e escrito na thread
	// principal do Qt, então não precisa de trava. Impede duas operações ao mesmo tempo
	// (item 2.3 da revisão), mesmo se o QML for burlado.
	busy bool
}

// newBridge cria a ponte e publica o estado inicial.
//
// Define overwrite e armored como false, para que as chaves existam desde o
// começo. Liga onValueChanged: a partir daqui, cada escrita do QML chega ao Go.
func newBridge() *bridge {
	b := &bridge{props: qml.NewQQmlPropertyMap()}
	b.setStatus(false, "idle", "")
	b.props.Insert(keyOverwrite, qt.NewQVariant8(false))
	b.props.Insert(keyArmored, qt.NewQVariant8(false))
	b.props.OnValueChanged(b.onValueChanged)
	return b
}

// Close destrói a senha pendente, se houver.
//
// Chamado por main ao sair. Ver a nota sobre os.Exit em main.
func (b *bridge) Close() {
	if b.pending != nil {
		b.pending.Destroy()
		b.pending = nil
	}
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
// Só duas chaves importam para o Go: "pass" e "op". As outras o Go lê na hora
// de rodar a operação.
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

// receivePassphrase move a senha para memória protegida e limpa a chave "pass".
//
// A chave é limpa primeiro, antes de qualquer outra coisa. Assim a cópia do
// mapa some mesmo se a proteção falhar.
//
// memguard.NewBufferFromBytes zera o []byte de origem depois de copiar. Se a
// proteção falha, ele não zera, então zeramos aqui (WipeBytes).
//
// Se a proteção falhar, a senha nova é descartada e o estado vira erro. Uma
// senha pendente antiga, se houver, continua guardada. Se der certo, a senha
// pendente antiga é destruída antes de guardar a nova.
//
// Limite: a string s não é zerada. O coletor de lixo do Go pode deixá-la na
// memória por algum tempo. Essa é uma cópia que o Go não controla. A única
// cópia que o Go controla é a do memguard.
func (b *bridge) receivePassphrase(s string) {
	// Limpa a cópia do QML/mapa antes de qualquer outra coisa.
	b.props.Insert(keyPass, qt.NewQVariant14(""))

	buf, err := protectPassphrase([]byte(s))
	if err != nil {
		// O memguard fez Purge antes do pânico: a senha pendente antiga, se houver, já foi
		// destruída. Só descartamos o ponteiro, sem chamar Destroy de novo.
		b.pending = nil
		b.setStatus(false, "error", "Não foi possível proteger a senha na memória.")
		return
	}
	if b.pending != nil {
		b.pending.Destroy()
	}
	b.pending = buf
}

// startOperation começa a criptografia ou a descriptografia pedida pelo QML.
//
// Passos:
//  1. Pega a senha pendente e a tira de b.pending. Assim ela serve para uma só operação.
//  2. Valida a senha, a operação e os caminhos. Em erro, destrói a senha.
//  3. Lê os caminhos e as opções na thread principal, onde o Qt pode ser lido.
//  4. Marca o estado como "working" e roda o trabalho numa goroutine.
//  5. A goroutine faz o trabalho, destrói a senha e volta à thread principal
//     (mainthread.Wait) para atualizar o estado.
//
// Por que goroutine? A operação pode demorar. Rodar na thread do Qt travaria
// a janela. Por que mainthread.Wait? Objetos Qt só podem ser mexidos na thread
// principal.
//
// A senha é destruída no fim da goroutine, com sucesso ou com erro.
//
// Trava: b.busy impede duas operações ao mesmo tempo. Só o Go decide isso; o QML
// desabilita os botões, mas não é a garantia.
//
// Limite: Close não espera a goroutine terminar. Esperar com sync.WaitGroup
// travaria: a goroutine precisa da thread principal (mainthread.Wait), e Close
// roda nela. O app só fecha quando não há operação (QML recusa fechar), então o
// caso fica coberto pela checagem de fechamento.
func (b *bridge) startOperation(op string) {
	if b.busy {
		// Outra operação ainda usa a senha dela. A senha nova, se chegou, fica em
		// pending até o usuário repetir a ação.
		b.setStatus(true, "working", "Aguarde a operação atual terminar.")
		return
	}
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
